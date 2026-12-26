//! Response assembly for resident files and capability-opened streams.
//!
//! Both kinds of file answer through one evaluation of the request's
//! preconditions and range ([`evaluate`]), so a file answers the same status
//! whether it is held in memory or streamed off disk; only where the bytes come
//! from differs.
//!
//! Resident responses are pure: the headers were rendered when the file was
//! loaded and the body is a slice of an already-owned buffer, so answering a
//! request - including a ranged or conditional one - costs no syscalls and no
//! copies. A streamed file renders the same headers from the metadata of the
//! handle it streams, so its headers and bytes come from the same open file.

use crate::utils::cache::FileNode;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// Bytes read per chunk of a streamed body. 64 KiB halved what a 1 MiB range
/// could reach; past 256 KiB nothing repeatable was gained. See
/// `BENCHMARKING.md`.
const STREAM_CHUNK: usize = 256 * 1024;

/// What a response says about the file it carries, rendered once.
pub struct Representation {
    pub len: u64,
    /// Truncated to whole seconds so it compares cleanly against an
    /// `If-Modified-Since`, which only has second granularity.
    pub modified: Option<std::time::SystemTime>,
    pub content_type: HeaderValue,
    pub last_modified: Option<HeaderValue>,
    pub etag: Option<HeaderValue>,
}

impl Representation {
    /// The headers for a file of `len` bytes at `path`, as its metadata
    /// describes it.
    ///
    /// The entity tag is a strong validator over the two things that change
    /// when the bytes do, spelled as tower-http's file service spelled it, so a
    /// file kept its tag across the change and a client can check a range
    /// against the size and time a listing gave it.
    /// `a_file_carries_one_entity_tag_resident_or_streamed` pins it, and the
    /// driver's `HttpParseFileVersion` parses it.
    pub fn of(path: &std::path::Path, metadata: &std::fs::Metadata, len: u64) -> Self {
        let modified = metadata.modified().ok().map(truncate_to_seconds);

        let content_type =
            HeaderValue::from_str(mime_guess::from_path(path).first_or_octet_stream().as_ref())
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));

        let last_modified = modified
            .map(httpdate::fmt_http_date)
            .and_then(|date| HeaderValue::from_str(&date).ok());

        let etag = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| {
                let (seconds, nanos) = (since.as_secs(), since.subsec_nanos());
                HeaderValue::from_str(&format!("\"{seconds:x}.{nanos:08x}-{len:x}\"")).ok()
            });

        Self {
            len,
            modified,
            content_type,
            last_modified,
            etag,
        }
    }
}

fn truncate_to_seconds(time: std::time::SystemTime) -> std::time::SystemTime {
    time.duration_since(std::time::UNIX_EPOCH)
        .map_or(time, |since| {
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(since.as_secs())
        })
}

/// What a request gets, decided from the file's validators and size alone.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    NotModified,
    PreconditionFailed,
    Unsatisfiable,
    Full,
    Partial(std::ops::RangeInclusive<u64>),
}

/// Preconditions in the order RFC 9110 section 13.2.2 evaluates them, then the
/// range.
///
/// `If-Match` compares strongly and `If-None-Match` weakly; a date is
/// consulted only when the tag header that outranks it is absent, and ignored
/// when it does not parse. A file with no tag fails any `If-Match` and passes
/// any `If-None-Match`; one with no time passes `If-Unmodified-Since` and
/// fails `If-Modified-Since`.
///
/// A `Range` that does not parse, cannot be satisfied, or asks for more than
/// one range is answered `416`: nothing sends a multipart range here, and
/// refusing one is cheaper than assembling `multipart/byteranges`.
fn evaluate(representation: &Representation, headers: &HeaderMap) -> Answer {
    let etag = representation.etag.as_ref().map(HeaderValue::as_bytes);

    if let Some(wanted) = header_bytes(headers, &header::IF_MATCH) {
        if !etag.is_some_and(|etag| wanted == b"*" || any_tag(wanted, |tag| tag == etag)) {
            return Answer::PreconditionFailed;
        }
    } else if let Some(since) = header_date(headers, &header::IF_UNMODIFIED_SINCE)
        && representation
            .modified
            .is_some_and(|modified| modified > since)
    {
        return Answer::PreconditionFailed;
    }

    if let Some(unwanted) = header_bytes(headers, &header::IF_NONE_MATCH) {
        if etag.is_some_and(|etag| {
            unwanted == b"*" || any_tag(unwanted, |tag| weak(tag) == weak(etag))
        }) {
            return Answer::NotModified;
        }
    } else if let Some(since) = header_date(headers, &header::IF_MODIFIED_SINCE)
        && representation
            .modified
            .is_some_and(|modified| modified <= since)
    {
        return Answer::NotModified;
    }

    let Some(raw) = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
    else {
        return Answer::Full;
    };

    let Ok(ranges) = http_range_header::parse_range_header(raw)
        .and_then(|parsed| parsed.validate(representation.len))
    else {
        return Answer::Unsatisfiable;
    };

    match ranges.as_slice() {
        [range] => Answer::Partial(range.clone()),
        _ => Answer::Unsatisfiable,
    }
}

/// A header's value, unless it is absent or empty.
fn header_bytes<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a [u8]> {
    headers
        .get(name)
        .map(HeaderValue::as_bytes)
        .filter(|value| !value.is_empty())
}

fn header_date(headers: &HeaderMap, name: &header::HeaderName) -> Option<std::time::SystemTime> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| httpdate::parse_http_date(value).ok())
}

/// Whether any entity tag in a comma-separated list satisfies `matches`.
/// Commas inside a quoted tag do not separate.
fn any_tag(list: &[u8], mut matches: impl FnMut(&[u8]) -> bool) -> bool {
    let mut quoted = false;
    let mut start = 0;

    for (index, byte) in list.iter().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                let tag = list.get(start..index).unwrap_or_default().trim_ascii();
                if !tag.is_empty() && matches(tag) {
                    return true;
                }
                start = index + 1;
            }
            _ => {}
        }
    }

    let tag = list.get(start..).unwrap_or_default().trim_ascii();
    !tag.is_empty() && matches(tag)
}

/// A tag without its weakness marker, for weak comparison.
fn weak(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

/// Build the response for a file we are holding in memory.
pub fn resident_response(node: &FileNode, method: &Method, headers: &HeaderMap) -> Response {
    let representation = &node.representation;

    respond(
        representation,
        method,
        evaluate(representation, headers),
        |range| {
            // `validate` already proved the range sits inside the buffer; the clamp
            // just keeps the slice infallible without an unwrap.
            let from = usize::try_from(*range.start())
                .unwrap_or(usize::MAX)
                .min(node.data.len());
            let to = usize::try_from(range.end().saturating_add(1))
                .unwrap_or(usize::MAX)
                .min(node.data.len());

            Body::from(node.data.slice(from..to.max(from)))
        },
    )
}

/// Build the response for a file streamed off the handle the router opened.
///
/// The headers come from that handle's metadata and the bytes from the handle
/// itself, so replacing the path after the open changes neither.
///
/// # Errors
///
/// The handle names a directory, or cannot be read or positioned.
pub fn streamed_response(
    mut file: std::fs::File,
    path: &std::path::Path,
    method: &Method,
    headers: &HeaderMap,
) -> std::io::Result<Response> {
    use std::io::Seek as _;

    let metadata = file.metadata()?;
    if metadata.is_dir() {
        return Err(std::io::ErrorKind::NotFound.into());
    }

    let representation = Representation::of(path, &metadata, metadata.len());
    let answer = evaluate(&representation, headers);

    let range = match &answer {
        Answer::Full if representation.len > 0 => Some(0..=representation.len - 1),
        Answer::Partial(range) => Some(range.clone()),
        _ => None,
    };

    let body = match range {
        Some(range) if *method != Method::HEAD => {
            file.seek(std::io::SeekFrom::Start(*range.start()))?;
            stream(file, range.end() - range.start() + 1)
        }
        _ => Body::empty(),
    };

    Ok(respond(&representation, method, answer, |_| body))
}

/// Chunk buffers no response is using, kept so that streaming allocates none
/// once as many exist as are in flight at the busiest.
static IDLE_CHUNKS: std::sync::Mutex<Vec<Box<[u8]>>> = std::sync::Mutex::new(Vec::new());

/// Buffers kept idle, 16 MiB of them. A burst past this frees what it added.
const MAX_IDLE_CHUNKS: usize = 64;

/// A chunk of a streamed body. Its buffer goes back to `IDLE_CHUNKS` once the
/// connection has sent it or gone away.
struct Chunk {
    buffer: Box<[u8]>,
    filled: usize,
}

impl Chunk {
    fn take() -> Self {
        let idle = IDLE_CHUNKS.lock().ok().and_then(|mut idle| idle.pop());

        Self {
            buffer: idle.unwrap_or_else(|| vec![0; STREAM_CHUNK].into_boxed_slice()),
            filled: 0,
        }
    }

    /// Where the next of the `left` bytes still to send go.
    fn room(&mut self, left: u64) -> &mut [u8] {
        let wanted = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(STREAM_CHUNK);
        &mut self.buffer[..wanted]
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.buffer[..self.filled]
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        if let Ok(mut idle) = IDLE_CHUNKS.lock()
            && idle.len() < MAX_IDLE_CHUNKS
        {
            idle.push(std::mem::take(&mut self.buffer));
        }
    }
}

/// The next `length` bytes of `file`, a chunk at a time.
fn stream(file: std::fs::File, length: u64) -> Body {
    Body::from_stream(futures_util::stream::try_unfold(
        (file, length),
        |(file, left)| async move {
            if left == 0 {
                return Ok(None);
            }

            let (file, chunk) = read_chunk(file, left).await?;
            let left = left - chunk.filled as u64;

            Ok::<_, std::io::Error>(Some((bytes::Bytes::from_owner(chunk), (file, left))))
        },
    ))
}

/// Up to `STREAM_CHUNK` of the `left` bytes still to send, and never nothing:
/// a file cut short since its headers were built cannot supply what they
/// promised.
///
/// Bytes the page cache holds are copied here, which is cheaper than handing
/// the read to another thread. Only a read that would wait for the disk takes
/// a trip to the blocking pool.
async fn read_chunk(file: std::fs::File, left: u64) -> std::io::Result<(std::fs::File, Chunk)> {
    let mut chunk = Chunk::take();

    let (file, chunk) = if let Some(filled) = read_cached(&file, chunk.room(left)) {
        chunk.filled = filled;
        (file, chunk)
    } else {
        tokio::task::spawn_blocking(move || {
            chunk.filled = std::io::Read::read(&mut &file, chunk.room(left))?;
            Ok::<_, std::io::Error>((file, chunk))
        })
        .await??
    };

    if chunk.filled == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }

    Ok((file, chunk))
}

/// Reads at the file's own position what can be had without waiting. `None`
/// when that is nothing, or the filesystem cannot say; the read that waits
/// then settles which, and reports any error.
#[cfg(target_os = "linux")]
fn read_cached(file: &std::fs::File, room: &mut [u8]) -> Option<usize> {
    rustix::io::preadv2(
        file,
        &mut [std::io::IoSliceMut::new(room)],
        u64::MAX,
        rustix::io::ReadWriteFlags::NOWAIT,
    )
    .ok()
}

/// Only Linux can be asked for a read that does not wait.
#[cfg(not(target_os = "linux"))]
const fn read_cached(_file: &std::fs::File, _room: &mut [u8]) -> Option<usize> {
    None
}

/// The response for `answer`, taking the bytes of a range from `body` when
/// there are any to send.
fn respond(
    representation: &Representation,
    method: &Method,
    answer: Answer,
    body: impl FnOnce(std::ops::RangeInclusive<u64>) -> Body,
) -> Response {
    let total = representation.len;

    let response = match answer {
        Answer::NotModified => common(representation, StatusCode::NOT_MODIFIED).body(Body::empty()),
        Answer::PreconditionFailed => Response::builder()
            .status(StatusCode::PRECONDITION_FAILED)
            .body(Body::empty()),
        Answer::Unsatisfiable => Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{total}"))
            .body(Body::empty()),
        Answer::Full => common(representation, StatusCode::OK)
            .header(header::CONTENT_LENGTH, total)
            .body(if *method == Method::HEAD || total == 0 {
                Body::empty()
            } else {
                body(0..=total - 1)
            }),
        Answer::Partial(range) => {
            let (first, last) = (*range.start(), *range.end());

            common(representation, StatusCode::PARTIAL_CONTENT)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {first}-{last}/{total}"),
                )
                .header(header::CONTENT_LENGTH, last - first + 1)
                .body(if *method == Method::HEAD {
                    Body::empty()
                } else {
                    body(range)
                })
        }
    };

    response.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Headers every response that describes this file carries.
fn common(representation: &Representation, status: StatusCode) -> axum::http::response::Builder {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, representation.content_type.clone())
        .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));

    if let Some(value) = &representation.last_modified {
        builder = builder.header(header::LAST_MODIFIED, value.clone());
    }

    if let Some(value) = &representation.etag {
        builder = builder.header(header::ETAG, value.clone());
    }

    builder
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;
    use std::io::{Read as _, Seek as _, Write as _};

    /// Leaves as many idle buffers as are kept, each holding another file's
    /// bytes.
    fn fill_idle_chunks() {
        let chunks: Vec<Chunk> = (0..MAX_IDLE_CHUNKS)
            .map(|_| {
                let mut chunk = Chunk::take();
                chunk.buffer.fill(0xAA);
                chunk.filled = STREAM_CHUNK;
                chunk
            })
            .collect();
        drop(chunks);
    }

    // A recycled buffer still holds what the last response sent. A body is the
    // file's own bytes either side of every place a chunk can end.
    #[tokio::test]
    async fn a_recycled_buffer_sends_nothing_of_its_last_response() {
        let mut file = tempfile::tempfile().unwrap();
        let bytes: Vec<u8> = (0..113).cycle().take(2 * STREAM_CHUNK + 2).collect();
        file.write_all(&bytes).unwrap();

        for length in [
            1,
            STREAM_CHUNK - 1,
            STREAM_CHUNK,
            STREAM_CHUNK + 1,
            bytes.len() - 1,
        ] {
            for start in [0, 1] {
                fill_idle_chunks();
                file.seek(std::io::SeekFrom::Start(start as u64)).unwrap();

                let body = stream(file.try_clone().unwrap(), length as u64);
                let sent = body.collect().await.unwrap().to_bytes();

                assert!(
                    sent == bytes[start..start + length],
                    "{length} from {start}"
                );
            }
        }
    }

    // A read can return less than there is room for.
    #[tokio::test]
    async fn a_short_read_sends_only_what_it_read() {
        fill_idle_chunks();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"short").unwrap();
        file.rewind().unwrap();

        let (mut file, chunk) = read_chunk(file, STREAM_CHUNK as u64).await.unwrap();

        assert_eq!(chunk.as_ref(), b"short");
        assert_eq!(file.read(&mut [0]).unwrap(), 0);
    }

    /// Every way to split `total` bytes into reads of at least one.
    #[cfg(target_os = "linux")]
    fn splits(total: usize) -> Vec<Vec<usize>> {
        if total == 0 {
            return vec![Vec::new()];
        }

        (1..=total)
            .flat_map(|first| {
                splits(total - first).into_iter().map(move |mut rest| {
                    rest.insert(0, first);
                    rest
                })
            })
            .collect()
    }

    /// One response's chunks, read from a pipe so that each read falls as short
    /// as `reads` has it. Every byte is its own, so a chunk that shared its
    /// buffer with another, or sent more of it than was read, would show.
    #[cfg(target_os = "linux")]
    struct Streaming {
        reads: std::collections::VecDeque<usize>,
        file: Option<std::fs::File>,
        pipe: std::io::PipeWriter,
        next: u8,
        sending: std::collections::VecDeque<(Chunk, Vec<u8>)>,
    }

    #[cfg(target_os = "linux")]
    impl Streaming {
        fn new(reads: &[usize], next: u8) -> Self {
            let (end, pipe) = std::io::pipe().unwrap();

            Self {
                reads: reads.iter().copied().collect(),
                file: Some(std::os::fd::OwnedFd::from(end).into()),
                pipe,
                next,
                sending: std::collections::VecDeque::new(),
            }
        }

        async fn read(&mut self) {
            let count = self.reads.pop_front().unwrap();
            let bytes: Vec<u8> = (self.next..).take(count).collect();
            self.next += u8::try_from(count).unwrap();
            self.pipe.write_all(&bytes).unwrap();

            let file = self.file.take().unwrap();
            let (file, chunk) = read_chunk(file, STREAM_CHUNK as u64).await.unwrap();
            self.file = Some(file);
            self.sending.push_back((chunk, bytes));
        }
    }

    // Every order in which two responses of three bytes can be read and sent,
    // however short each read falls. A chunk still being sent keeps its own
    // bytes, whatever happens to the buffers beside it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn no_order_of_two_responses_changes_a_chunk_still_being_sent() {
        let mut orders = 0;

        for reads in splits(3).iter().flat_map(|first| {
            splits(3)
                .into_iter()
                .map(move |second| [first.clone(), second])
        }) {
            // Each choice of an order, with how many there were to make.
            let mut path: Vec<(usize, usize)> = Vec::new();

            loop {
                let mut responses = [
                    Streaming::new(&reads[0], 0x10),
                    Streaming::new(&reads[1], 0x20),
                ];
                let mut depth = 0;

                loop {
                    let ready: Vec<(usize, bool)> = responses
                        .iter()
                        .enumerate()
                        .flat_map(|(at, response)| {
                            [
                                (at, true, !response.reads.is_empty()),
                                (at, false, !response.sending.is_empty()),
                            ]
                        })
                        .filter_map(|(at, read, can)| can.then_some((at, read)))
                        .collect();

                    if ready.is_empty() {
                        break;
                    }

                    if depth == path.len() {
                        path.push((0, ready.len()));
                    }

                    let (at, read) = ready[path[depth].0];
                    depth += 1;

                    if read {
                        responses[at].read().await;
                    } else {
                        responses[at].sending.pop_front();
                    }

                    for (chunk, bytes) in responses.iter().flat_map(|response| &response.sending) {
                        assert_eq!(chunk.as_ref(), bytes);
                    }
                }

                orders += 1;

                while path.last().is_some_and(|(chosen, of)| chosen + 1 == *of) {
                    path.pop();
                }

                let Some((chosen, _)) = path.last_mut() else {
                    break;
                };
                *chosen += 1;
            }
        }

        println!("{orders} orders");
    }

    // A burst of responses must not leave its buffers behind for good.
    #[test]
    fn idle_buffers_are_bounded() {
        let burst: Vec<Chunk> = (0..2 * MAX_IDLE_CHUNKS).map(|_| Chunk::take()).collect();
        drop(burst);

        assert!(IDLE_CHUNKS.lock().unwrap().len() <= MAX_IDLE_CHUNKS);
    }
}
