//! The server's cache tier.
//!
//! # Shape
//!
//! Three caches, each answering a question the others cannot:
//!
//! * `resolved` - request key to canonical path. This is the one that removes
//!   `canonicalize` from the hot path. The previous design keyed its caches by
//!   canonical path, so every request had to pay a `canonicalize` syscall
//!   *before* it could even look for a cache hit.
//! * `dirs` - canonical directory path to a scanned [`DirNode`], holding the
//!   listing already encoded as `FlatBuffers`.
//! * `contents` - canonical file path to its bytes, for files small enough to
//!   hold resident.
//!
//! There is deliberately no per-entry metadata cache. A directory's listing
//! already contains every child's metadata, so single-entry lookups read out of
//! the parent's node instead of storing the same facts under a second key.
//!
//! # Cost of a warm request
//!
//! Two hash lookups and a refcount bump. No syscalls, no blocking-pool hop, no
//! re-serialisation, no allocation proportional to directory size.
//!
//! # Staleness
//!
//! Successful resolutions are cached; failures never are, so a rejected path is
//! re-validated from scratch every time. The filesystem watcher drops
//! resolutions whose canonical path sits at or under anything created, removed
//! or renamed, along with every resolution that went through a symlink, and
//! every entry is additionally bounded by TTL.
//!
//! # Coherence with the change feed
//!
//! Clients that follow [`crate::utils::feed`] keep answers until it says they
//! changed, so a stale answer handed out after the feed has published the
//! change that made it stale is kept for good. Every entry is therefore
//! [`Stamped`] with the generation its load began at, and an answer is vouched
//! for only when no generation began between that stamp and the entry's
//! insertion. One that was overtaken is dropped from the cache and served with
//! `Cache-Control: no-store`, as is any answer for a path that reached its
//! target through a symlink: the watcher reports the target's path, which is
//! not the one the client asked by.

use crate::error::AppError;
use crate::utils::feed::{Feed, Kind, Stamp};
#[cfg(test)]
use crate::utils::interleave::{self, RandomState};
use crate::utils::{flat, meta::RawMeta, path};
use bytes::Bytes;
#[cfg(not(test))]
use foldhash::fast::RandomState;
use futures_util::future::join_all;
use std::collections::HashSet;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether a response was assembled without touching the filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Cache,
    Filesystem,
}

impl Origin {
    /// A response only counts as a hit if *every* lookup behind it was one.
    ///
    /// `#[must_use]` because dropping the result silently mis-records the
    /// combined outcome as whichever side happened to be evaluated last.
    #[must_use]
    #[inline]
    pub fn and(self, other: Self) -> Self {
        if self == Self::Cache && other == Self::Cache {
            Self::Cache
        } else {
            Self::Filesystem
        }
    }
}

/// Cache sizing.
///
/// Budgets are in bytes rather than entry counts: a listing for a 50k-file
/// directory and one for an empty directory are not the same thing to hold, and
/// an entry-count bound lets the former blow up the heap.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// How long an entry is kept. There is no idle limit beside it: `moka` can
    /// hide an entry that went idle from the sweep after a folder moved, then
    /// show it again to a lookup that had already begun, and to all after it.
    pub time_to_live: std::time::Duration,
    /// Budget for resolved paths and directory listings.
    pub metadata_bytes: u64,
    /// Budget for resident file contents.
    pub content_bytes: u64,
    /// Files above this size are streamed from disk instead of held resident.
    pub max_resident_file_bytes: u64,
    /// How long a change-feed poll with nothing new to report is held before
    /// it is answered with an empty batch. Below the driver's 30 s receive
    /// timeout, with room for the round trip.
    pub feed_hold: std::time::Duration,
    /// How many changed paths the feed keeps for clients that are behind. A
    /// client further behind than this is told to reset.
    pub feed_retained: usize,
    /// How long an answer is kept once the watcher has failed, when nothing
    /// says that it changed. The driver keeps one as long without the feed.
    pub unwatched_time_to_live: std::time::Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            time_to_live: std::time::Duration::from_mins(5),
            metadata_bytes: 256 * 1024 * 1024,
            content_bytes: 512 * 1024 * 1024,
            max_resident_file_bytes: 8 * 1024 * 1024,
            feed_hold: std::time::Duration::from_secs(20),
            feed_retained: 16384,
            unwatched_time_to_live: std::time::Duration::from_secs(4),
        }
    }
}

/// A scanned directory: its listing as it is sent, and its children by name
/// for looking one up.
pub struct DirNode {
    listing: Bytes,
    own: RawMeta,
    /// In name order.
    children: Box<[(Box<str>, RawMeta)]>,
    weight: u32,
}

/// Below this many entries, thread-spawn overhead costs more than the
/// syscalls it would save. Chosen from measurement, not a guess: see
/// `dir_node/scan` in `benches/hot_path.rs` and the note in `BENCHMARKING.md`.
#[cfg(not(windows))]
const PARALLEL_STAT_THRESHOLD: usize = 512;

/// Entries per worker below which another worker isn't worth starting.
#[cfg(not(windows))]
const MIN_CHUNK: usize = 128;

/// `DirEntry::metadata` is one `statx` each, and for a large directory that
/// dominates a cold scan - independent syscalls on unrelated files, run one at
/// a time on a single blocking-pool thread. Fanning them out over
/// `std::thread::scope` lets the kernel service them concurrently instead.
///
/// Plain threads rather than a `rayon`/tokio dependency: this runs once per
/// cache miss, already inside `spawn_blocking`, and needs nothing beyond
/// "run N closures, join them" - not a dependency's work-stealing scheduler.
#[cfg(not(windows))]
fn stat_children(entries: &[cap_std::fs::DirEntry]) -> Vec<(Box<str>, RawMeta)> {
    fn stat_one(entry: &cap_std::fs::DirEntry) -> Option<(Box<str>, RawMeta)> {
        // The schema carries UTF-8 names, and a non-UTF-8 name could not be
        // addressed through a query string either.
        let name = entry.file_name().into_string().ok()?;
        let metadata = entry.metadata().ok()?;

        Some((name.into_boxed_str(), RawMeta::from_cap(&metadata)))
    }

    // Below the threshold, stay on a single pass with no further syscalls:
    // `available_parallelism` is `sched_getaffinity` under the hood, and
    // under this environment's virtualization that alone was measured to
    // cost more than scanning a small directory outright (see
    // `dir_node/scan` before/after in `BENCHMARKING.md`).
    if entries.len() < PARALLEL_STAT_THRESHOLD {
        return entries.iter().filter_map(stat_one).collect();
    }

    let workers = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk_count = (entries.len() / MIN_CHUNK).clamp(1, workers);

    if chunk_count <= 1 {
        return entries.iter().filter_map(stat_one).collect();
    }

    let chunk_size = entries.len().div_ceil(chunk_count);

    std::thread::scope(|scope| {
        entries
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(move || chunk.iter().filter_map(stat_one).collect::<Vec<_>>()))
            .collect::<Vec<_>>()
            .into_iter()
            // A worker can only fail by panicking, which already unwinds the
            // process in a `spawn_blocking` context - nothing here downgrades
            // that into a silently dropped directory chunk.
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
            .collect()
    })
}

/// Each child of an opened directory with a UTF-8 name, and its metadata.
#[cfg(not(windows))]
fn list_children(directory: &cap_std::fs::Dir) -> std::io::Result<Vec<(Box<str>, RawMeta)>> {
    let entries: Vec<cap_std::fs::DirEntry> = directory
        .entries()?
        .filter_map(std::result::Result::ok)
        .collect();

    Ok(stat_children(&entries))
}

/// cap-std lists a directory on Windows by a pathname rebuilt from its handle,
/// so this enumerates the handle itself.
#[cfg(windows)]
fn list_children(directory: &cap_std::fs::Dir) -> std::io::Result<Vec<(Box<str>, RawMeta)>> {
    crate::utils::windows::directory::children(directory)
}

impl DirNode {
    /// Read an opened directory and encode everything the hot path will ever
    /// need. Taking the directory opened, rather than a path, leaves where it
    /// may be opened from to the caller: the store opens beneath its export
    /// root. Child metadata does not follow symlinks, as with std's
    /// `DirEntry`.
    ///
    /// Blocking: one `metadata` call plus one walk of the entries. The sort and
    /// the listing encode happen here so that no request ever pays for them.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] if `directory` is not a directory, plus the usual
    /// I/O mappings if it cannot be read.
    pub fn scan(directory: &cap_std::fs::Dir) -> Result<Self, AppError> {
        let own_metadata = directory.dir_metadata()?;

        if !own_metadata.is_dir() {
            return Err(AppError::NotFound);
        }

        let mut children = list_children(directory)?;

        children.sort_unstable_by(|left, right| left.0.cmp(&right.0));

        let listing = flat::listing(&children);

        let footprint = listing.len()
            + children
                .iter()
                .map(|child| size_of_val(child) + child.0.len())
                .sum::<usize>();

        Ok(Self {
            listing,
            own: RawMeta::from_cap(&own_metadata),
            children: children.into_boxed_slice(),
            weight: u32::try_from(footprint).unwrap_or(u32::MAX),
        })
    }

    /// The pre-encoded listing. Cloning a [`Bytes`] is a refcount bump.
    #[inline]
    pub fn listing(&self) -> Bytes {
        self.listing.clone()
    }

    /// This directory's own metadata.
    #[inline]
    pub const fn own(&self) -> RawMeta {
        self.own
    }

    /// How many entries the listing holds.
    #[inline]
    pub const fn entries(&self) -> usize {
        self.children.len()
    }

    /// Every child in name order, the order the listing holds them in.
    pub fn children(&self) -> impl Iterator<Item = (&str, RawMeta)> {
        self.children.iter().map(|(name, meta)| (&**name, *meta))
    }

    /// The subdirectories in the order of the listing's `subdirectories`, so
    /// the position of each is its index there.
    pub fn subdirectories(&self) -> impl Iterator<Item = &str> {
        self.children()
            .filter(|(_, meta)| meta.is_dir)
            .map(|(name, _)| name)
    }

    /// Metadata for one child, by its exact on-disk name.
    ///
    /// Callers pass the name taken from a canonical path, which already carries
    /// the on-disk spelling, so an exact comparison is correct even on
    /// case-insensitive filesystems.
    pub fn child(&self, name: &str) -> Option<RawMeta> {
        let position = self
            .children
            .binary_search_by(|(child, _)| (**child).cmp(name))
            .ok()?;

        self.children.get(position).map(|(_, meta)| *meta)
    }
}

/// A file held resident in memory, with its response headers pre-rendered so
/// that serving it is a handful of `HeaderValue` refcount bumps.
pub struct FileNode {
    pub data: Bytes,
    pub representation: crate::utils::http::Representation,
}

/// A cached value and the feed generation its load began at.
///
/// An invalidation cannot reach a load still in flight: `moka` inserts what
/// the load returns after the sweep that should have removed it, and the stale
/// entry then lives out its TTL. Without the feed that cost a TTL of
/// staleness; with it, a client that has already applied the change would keep
/// the stale answer indefinitely. So an entry is vouched for only once
/// something has seen that no generation began after its stamp - see
/// [`Feed::vouch`] - and an entry that cannot be is dropped rather than
/// served as current.
pub struct Stamped<T> {
    pub value: T,
    stamp: Stamp,
    loaded: std::time::Instant,
}

impl<T> Stamped<T> {
    fn new(value: T, generation: u64) -> Arc<Self> {
        Arc::new(Self {
            value,
            stamp: Stamp::from(generation),
            loaded: std::time::Instant::now(),
        })
    }
}

/// A request key resolved to a canonical path.
pub struct Resolution {
    pub canonical: Arc<Path>,
    /// The canonical path is not the key spelled under the root, so it was
    /// reached through a symlink (or, on Windows, a different case). The
    /// watcher reports changes by canonical path, which a client keyed by
    /// this request's path would never match.
    pub aliased: bool,
}

/// What a client may do with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Keep it until the change feed says otherwise.
    Vouched,
    /// Use it once; the feed cannot vouch for it.
    Unvouched,
}

impl Freshness {
    #[must_use]
    #[inline]
    pub fn and(self, other: Self) -> Self {
        if self == Self::Vouched && other == Self::Vouched {
            Self::Vouched
        } else {
            Self::Unvouched
        }
    }

    #[inline]
    const fn of(vouched: bool) -> Self {
        if vouched {
            Self::Vouched
        } else {
            Self::Unvouched
        }
    }
}

/// What the file endpoint should do with a resolved path.
#[derive(Clone)]
pub enum Content {
    /// Small enough to answer entirely from memory.
    Resident(Arc<FileNode>),
    /// Too large to hold resident; stream it off disk. Cached as a decision so
    /// the size check is not repeated on every request.
    Streamed,
}

/// What the file endpoint serves.
pub enum Served {
    Resident(Arc<FileNode>),
    /// The file opened beneath the export root, to stream from.
    Streamed(std::fs::File),
}

type PathCache<V> = moka::future::Cache<PathBuf, Arc<Stamped<V>>, RandomState>;
type KeyCache<V> = moka::future::Cache<String, Arc<Stamped<V>>, RandomState>;

pub struct Store {
    base: PathBuf,
    root: Arc<path::Root>,
    config: Config,
    resolved: KeyCache<Resolution>,
    dirs: PathCache<Arc<DirNode>>,
    contents: PathCache<Content>,
    feed: Feed,
    /// The watcher failed, so no event will drop an entry that goes stale.
    unwatched: AtomicBool,
    subtree_lookups: tokio::sync::Semaphore,
}

/// Rough fixed cost of one resolution entry: two allocations plus the cache's
/// own bookkeeping.
const RESOLVED_OVERHEAD: u32 = 96;

/// Nominal weight of a "stream this one" decision, which holds no data.
const STREAMED_WEIGHT: u32 = 64;

/// Sibling directories a subtree answer looks up at once, and the most lookups
/// all subtree answers have in flight together. Each lookup is a blocking-pool
/// task or two, so this bounds how much of the pool they can hold.
const SUBTREE_BATCH: usize = 32;

impl Store {
    /// # Errors
    ///
    /// Propagates the I/O error if `base` cannot be canonicalised. Every
    /// containment check downstream compares against the canonical form, so
    /// this has to happen exactly once, here.
    pub fn new(base: &Path, config: Config) -> std::io::Result<Self> {
        let base = std::fs::canonicalize(base)?;
        let root = Arc::new(path::Root::new(&base)?);

        let resolved = moka::future::Cache::builder()
            .max_capacity(config.metadata_bytes)
            .weigher(|key: &String, value: &Arc<Stamped<Resolution>>| {
                let bytes = key.len() + value.value.canonical.as_os_str().len();
                u32::try_from(bytes)
                    .unwrap_or(u32::MAX)
                    .saturating_add(RESOLVED_OVERHEAD)
            })
            .time_to_live(config.time_to_live)
            .build_with_hasher(RandomState::default());

        let dirs = moka::future::Cache::builder()
            .max_capacity(config.metadata_bytes)
            .weigher(|_: &PathBuf, value: &Arc<Stamped<Arc<DirNode>>>| value.value.weight)
            .time_to_live(config.time_to_live)
            .build_with_hasher(RandomState::default());

        let contents = moka::future::Cache::builder()
            .max_capacity(config.content_bytes)
            .weigher(
                |_: &PathBuf, value: &Arc<Stamped<Content>>| match &value.value {
                    Content::Resident(node) => u32::try_from(node.data.len()).unwrap_or(u32::MAX),
                    Content::Streamed => STREAMED_WEIGHT,
                },
            )
            .time_to_live(config.time_to_live)
            .build_with_hasher(RandomState::default());

        Ok(Self {
            base,
            root,
            config,
            resolved,
            dirs,
            contents,
            feed: Feed::new(config.feed_retained, config.feed_hold),
            unwatched: AtomicBool::new(false),
            subtree_lookups: tokio::sync::Semaphore::new(SUBTREE_BATCH),
        })
    }

    #[inline]
    pub fn base(&self) -> &Path {
        &self.base
    }

    pub(crate) async fn open_file(&self, canonical: &Path) -> Result<std::fs::File, AppError> {
        let root = Arc::clone(&self.root);
        let canonical = canonical.to_path_buf();
        Ok(tokio::task::spawn_blocking(move || root.open(&canonical)).await??)
    }

    #[inline]
    pub const fn feed(&self) -> &Feed {
        &self.feed
    }

    /// Whether `entry`, which is in the cache, may be handed out as current.
    fn vouch<T>(&self, entry: &Stamped<T>) -> bool {
        self.feed.vouch(&entry.stamp)
    }

    /// Whether `entry` is too old to use without a watcher to say it changed.
    fn outlived<T>(&self, entry: &Stamped<T>) -> bool {
        self.unwatched.load(Ordering::Relaxed)
            && entry.loaded.elapsed() >= self.config.unwatched_time_to_live
    }

    /// `key`'s entry in `cache`, from `loader` when it is not there. Requests
    /// that miss together share one load. A failure is not cached, and nor is
    /// an entry the feed cannot vouch for, which this request alone is
    /// answered with. A load shared from an earlier generation than this request
    /// may be of what has since changed, even one vouched for since it ended,
    /// so the request looks again.
    ///
    /// The generation is read before the load starts, which is what
    /// [`Feed::vouch`] rests on.
    async fn load<K, Q, V>(
        &self,
        cache: &moka::future::Cache<K, Arc<Stamped<V>>, RandomState>,
        key: &Q,
        loader: impl Future<Output = Result<V, AppError>> + Send,
    ) -> Result<(Arc<Stamped<V>>, Origin, Freshness), AppError>
    where
        K: std::borrow::Borrow<Q> + Hash + Eq + Send + Sync + 'static,
        Q: ToOwned<Owned = K> + Hash + Eq + Sync + ?Sized,
        V: Send + Sync + 'static,
    {
        let cached = match cache.get(key).await {
            Some(entry) if self.outlived(&entry) => {
                cache.invalidate(key).await;
                None
            }
            cached => cached,
        };

        let (entry, origin) = if let Some(entry) = cached {
            (entry, Origin::Cache)
        } else {
            let generation = self.feed.current();
            let mut loader = std::pin::pin!(loader);

            loop {
                let stamped = async {
                    let outcome = loader.as_mut().await;
                    // `moka` only hides an entry that expired or that
                    // `invalidate_all` dropped, and replacing one shows it
                    // again for a moment. A change since may have made it
                    // stale without finding it, so it has to be gone first.
                    cache.invalidate(key).await;
                    outcome
                        .map(|value| Stamped::new(value, generation))
                        .map_err(|error| (error, generation))
                };

                match cache.try_get_with(key.to_owned(), stamped).await {
                    Ok(entry) if entry.stamp.generation >= generation => {
                        break (entry, Origin::Filesystem);
                    }
                    Err(failure) if failure.1 >= generation => return Err(failure.0),
                    Ok(_) | Err(_) => {}
                }

                // What was shared may be in the cache for good reason: nothing
                // has changed it since.
                if let Some(entry) = cache.get(key).await {
                    break (entry, Origin::Cache);
                }
            }
        };

        let vouched = self.vouch(&entry);

        if !vouched {
            cache.invalidate(key).await;
        }

        Ok((entry, origin, Freshness::of(vouched)))
    }

    /// The paths a client knows these by, spelled as a request would spell them.
    ///
    /// `None` if any cannot be (outside the root, or not UTF-8), in which case
    /// the batch can only be published as a reset.
    fn feed_keys<'a>(&self, paths: impl Iterator<Item = &'a PathBuf>) -> Option<Vec<Box<str>>> {
        paths
            .map(|path| path::key_of(&self.base, path).map(String::into_boxed_str))
            .collect()
    }

    /// Serialised listing for a directory.
    ///
    /// # Errors
    ///
    /// Traversal, missing path, or an unreadable directory.
    pub async fn directory_listing(
        &self,
        raw: &str,
    ) -> Result<(Bytes, Origin, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (canonical, resolved, named) = self.resolve(&key).await?;
        let (node, scanned, listed) = self.dir_node(&canonical).await?;

        Ok((node.listing(), resolved.and(scanned), named.and(listed)))
    }

    /// Serialised listing for a directory, carrying the listings beneath it
    /// breadth first for as long as their entries fit in `budget`. The root
    /// costs its entries and each listing beneath it its entries plus one, so
    /// empty directories are not free.
    ///
    /// A subdirectory that cannot be resolved or listed is left out rather
    /// than failing the whole answer; asking for it alone reports why. So is
    /// one the feed cannot vouch for, along with everything beneath it, so
    /// that the rest of the answer can still be kept. The walk stops at the
    /// first listing that does not fit, so what is included is always every
    /// directory nearer the root than what is not.
    ///
    /// The directories at each depth are looked up `SUBTREE_BATCH` at a time,
    /// so a cold subtree costs a few disk round trips per depth rather than
    /// one per directory, and no batch is larger than what is left of the
    /// budget could take. Subtree answers between them have at most
    /// `SUBTREE_BATCH` lookups in flight.
    ///
    /// # Errors
    ///
    /// Traversal, missing path, or an unreadable directory, for the directory
    /// asked for itself.
    pub async fn directory_subtree(
        &self,
        raw: &str,
        budget: usize,
    ) -> Result<(Bytes, Origin, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (canonical, resolved, named) = self.resolve(&key).await?;
        let (root, scanned, listed) = self.dir_node(&canonical).await?;

        let mut origin = resolved.and(scanned);
        let freshness = named.and(listed);
        let mut remaining = budget.saturating_sub(root.entries());
        let mut levels = vec![(key.into_owned(), root)];
        let mut descendants = Vec::new();
        let mut depth = 0..levels.len();

        // One depth at a time: every directory at it is listed already, and
        // their children make up the next.
        'walk: while !depth.is_empty() {
            let mut children = Vec::new();

            for (parent, (dir_key, node)) in levels[depth.clone()].iter().enumerate() {
                let parent = u32::try_from(depth.start + parent).map_err(|_| AppError::Internal)?;

                for (subdirectory, name) in node.subdirectories().enumerate() {
                    let child_key = if dir_key.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{dir_key}/{name}")
                    };

                    // A name a request could not spell (a separator inside it
                    // on unix, a ':' on Windows) has no key of its own to list
                    // it by.
                    if path::normalize(&child_key).ok().as_deref() == Some(child_key.as_str()) {
                        let subdirectory =
                            u32::try_from(subdirectory).map_err(|_| AppError::Internal)?;
                        children.push((parent, subdirectory, child_key));
                    }
                }
            }

            depth = levels.len()..levels.len();

            let mut pending = children.as_slice();

            while !pending.is_empty() {
                // Each listing costs at least one, so no more than `remaining`
                // of them can fit.
                if remaining == 0 {
                    break 'walk;
                }

                let size = pending.len().min(SUBTREE_BATCH).min(remaining);
                let (batch, rest) = pending.split_at(size);
                pending = rest;

                let found = join_all(
                    batch
                        .iter()
                        .map(|(_, _, child_key)| self.subtree_child(child_key)),
                )
                .await;

                for ((parent, subdirectory, child_key), found) in batch.iter().zip(found) {
                    let Some((child, child_origin)) = found else {
                        continue;
                    };

                    let Some(left) = remaining.checked_sub(child.entries() + 1) else {
                        break 'walk;
                    };

                    remaining = left;
                    origin = origin.and(child_origin);

                    descendants.push((*parent, *subdirectory, Arc::clone(&child)));
                    levels.push((child_key.clone(), child));
                    depth.end += 1;
                }
            }
        }

        Ok((flat::subtree(&levels[0].1, &descendants), origin, freshness))
    }

    /// One subdirectory's node for a subtree answer, or `None` if it cannot be
    /// resolved or listed, or the feed cannot vouch for it.
    async fn subtree_child(&self, key: &str) -> Option<(Arc<DirNode>, Origin)> {
        let _permit = self.subtree_lookups.acquire().await.ok()?;
        let (canonical, resolved, named) = self.resolve(key).await.ok()?;
        let (node, scanned, listed) = self.dir_node(&canonical).await.ok()?;

        (named.and(listed) == Freshness::Vouched).then(|| (node, resolved.and(scanned)))
    }

    /// Serialised metadata for a single entry.
    ///
    /// Read out of the parent directory's node rather than a cache of its own.
    ///
    /// # Errors
    ///
    /// Traversal, missing path, or permission denied.
    pub async fn entry_metadata(&self, raw: &str) -> Result<(Bytes, Origin, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (canonical, resolved, named) = self.resolve(&key).await?;

        // The served root has no parent inside the tree, so it answers for
        // itself out of its own node.
        if *canonical == *self.base {
            let (node, scanned, listed) = self.dir_node(&canonical).await?;
            return Ok((
                flat::entry(&node.own()),
                resolved.and(scanned),
                named.and(listed),
            ));
        }

        if let Some(parent) = canonical.parent()
            && let Some(name) = canonical.file_name().and_then(std::ffi::OsStr::to_str)
            && let Ok((node, scanned, listed)) = self.dir_node(parent).await
            && let Some(meta) = node.child(name)
        {
            return Ok((flat::entry(&meta), resolved.and(scanned), named.and(listed)));
        }

        // Either the parent could not be listed, or the entry appeared after it
        // was scanned and the watcher has not caught up yet. Stat directly
        // rather than hide a readable entry behind an unreadable or stale
        // parent. A stat is read after the request arrived, so it is as current
        // as the feed can promise anything to be.
        let target = canonical.to_path_buf();
        let root = Arc::clone(&self.root);
        let metadata = tokio::task::spawn_blocking(move || root.metadata(&target)).await??;

        Ok((
            flat::entry(&RawMeta::from_cap(&metadata)),
            Origin::Filesystem,
            named,
        ))
    }

    /// Resolve a file request and decide how to serve it.
    ///
    /// A streamed file is opened once per request: by the load that found it
    /// too large to hold when this request ran that load, and here otherwise.
    ///
    /// # Errors
    ///
    /// Traversal, missing path, or permission denied.
    pub async fn file_content(
        &self,
        raw: &str,
    ) -> Result<(Arc<Path>, Served, Origin, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (canonical, resolved, named) = self.resolve(&key).await?;
        let mut opened = None;

        let content = async {
            let path = canonical.to_path_buf();
            let root = Arc::clone(&self.root);
            let limit = self.config.max_resident_file_bytes;
            let (content, file) =
                tokio::task::spawn_blocking(move || load_content(&root, &path, limit)).await??;
            opened = file;

            Ok(content)
        };
        let (entry, loaded, current) = self.load(&self.contents, &*canonical, content).await?;

        let served = match (&entry.value, opened) {
            (Content::Resident(node), _) => Served::Resident(Arc::clone(node)),
            (Content::Streamed, Some(file)) => Served::Streamed(file),
            (Content::Streamed, None) => Served::Streamed(self.open_file(&canonical).await?),
        };

        Ok((canonical, served, resolved.and(loaded), named.and(current)))
    }

    /// Request key to canonical path, coalescing concurrent cold lookups so a
    /// thundering herd costs one `canonicalize` rather than one each.
    ///
    /// Only successes are cached. Cached names are hints: every later
    /// filesystem access still goes through the opened export root.
    async fn resolve(&self, key: &str) -> Result<(Arc<Path>, Origin, Freshness), AppError> {
        let resolution = async {
            let base = self.base.clone();
            let key = key.to_owned();

            tokio::task::spawn_blocking(move || {
                let canonical = path::resolve_blocking(&base, &key)?;
                let aliased = !path::spells(&base, &canonical, &key);

                Ok(Resolution {
                    canonical: Arc::from(canonical),
                    aliased,
                })
            })
            .await?
        };
        let (entry, origin, current) = self.load(&self.resolved, key, resolution).await?;
        let named = Freshness::of(!entry.value.aliased);

        Ok((
            Arc::clone(&entry.value.canonical),
            origin,
            current.and(named),
        ))
    }

    async fn dir_node(
        &self,
        canonical: &Path,
    ) -> Result<(Arc<DirNode>, Origin, Freshness), AppError> {
        let node = async {
            let path = canonical.to_path_buf();
            let root = Arc::clone(&self.root);

            tokio::task::spawn_blocking(move || {
                Ok(Arc::new(DirNode::scan(&root.open_dir(&path)?)?))
            })
            .await?
        };
        let (entry, origin, current) = self.load(&self.dirs, canonical, node).await?;

        Ok((Arc::clone(&entry.value), origin, current))
    }

    /// The watch is in place, so the feed can start vouching. Whatever was
    /// loaded before it was may already be stale with no event to say so, so
    /// it is dropped first, and every client starts over from there.
    pub fn go_live(&self) {
        self.reset(self.feed.begin());
        self.feed.go_live();
    }

    /// The watcher failed, so nothing will say what goes stale from here on.
    /// What is loaded now is kept only for
    /// [`Config::unwatched_time_to_live`].
    pub fn fail(&self) {
        self.unwatched.store(true, Ordering::Relaxed);
        self.feed.fail();
        self.reset(self.feed.begin());
    }

    /// Drop everything, under a generation already begun, and have every client
    /// do the same.
    fn reset(&self, generation: u64) {
        #[cfg(test)]
        interleave::step(interleave::Shared::Cache(None));
        self.resolved.invalidate_all();
        self.dirs.invalidate_all();
        self.contents.invalidate_all();
        self.feed.publish_reset(generation);
    }

    /// A file's bytes changed but its position in the tree did not: drop its
    /// contents and the parent listing that quotes its size and timestamps.
    /// A directory's node holds its own too, which is where the served root's
    /// are answered from. Resolutions stay valid, so this is O(1) and leaves
    /// the hot path warm.
    pub async fn invalidate_content(&self, path: &Path) {
        self.contents.invalidate(path).await;
        self.dirs.invalidate(path).await;

        if let Some(parent) = path.parent() {
            self.dirs.invalidate(parent).await;
        }
    }

    /// The tree itself moved. Renames and directory removals relocate whole
    /// subtrees, so anything that resolved at or *through* one of `roots` has to
    /// go - including resolutions, which can only be matched on the canonical
    /// path they produced, since their keys are request strings. A symlink
    /// created, removed or renamed changes what paths through it resolve to,
    /// so every resolution that went through a symlink goes too.
    pub async fn invalidate_subtree(&self, roots: &[PathBuf]) {
        for root in roots {
            self.dirs.invalidate(root).await;
            self.contents.invalidate(root).await;

            // The parent's times changed with its entries, and its own parent
            // lists those times.
            if let Some(parent) = root.parent() {
                self.dirs.invalidate(parent).await;

                if let Some(grandparent) = parent.parent() {
                    self.dirs.invalidate(grandparent).await;
                }
            }
        }

        // By ancestor rather than by root, so that a batch of many roots (a
        // checkout, an unpacked archive) costs each entry its own depth and
        // not the size of the batch.
        let roots: HashSet<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let moved = |path: &Path| path.ancestors().any(|ancestor| roots.contains(ancestor));

        // `invalidate_entries_if` would do this same prefix sweep, but
        // opting into it (`support_invalidation_closures`) taxes every single
        // `get()` on every cache tier - measured at 5-13% on the warm path,
        // to support a predicate call that only ever runs here, on the rare,
        // off-hot-path event of a directory actually moving. `iter()` needs
        // no such opt-in: same sweep, paid only when a structural event
        // actually happens.
        drop_if(&self.dirs, |key, _| moved(key)).await;
        drop_if(&self.contents, |key, _| moved(key)).await;

        // A resolution through a symlink ends under the symlink's target, so
        // an event naming the symlink matches none of them, and which symlinks
        // it went through is not kept.
        drop_if(&self.resolved, |_, resolution| {
            resolution.aliased || moved(&resolution.canonical)
        })
        .await;
    }
}

/// Drops every entry of `cache` that `gone` picks.
async fn drop_if<K, V>(
    cache: &moka::future::Cache<K, Arc<Stamped<V>>, RandomState>,
    gone: impl Fn(&K, &V) -> bool,
) where
    K: Hash + Eq + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    #[cfg(test)]
    interleave::step(interleave::Shared::Cache(None));

    for (key, entry) in cache {
        if gone(&key, &entry.value) {
            cache.invalidate(&*key).await;
        }
    }
}

/// Probes and targeted invalidation the server itself never needs, but that
/// tests use to assert on cache state directly.
#[cfg(test)]
impl Store {
    /// Cache a listing stamped as if its load began at `generation`, without
    /// vouching for it: the state a load leaves behind when a generation
    /// begins while it runs, which no test can otherwise time.
    ///
    /// # Panics
    ///
    /// If `canonical` cannot be scanned.
    pub async fn plant_directory(&self, canonical: &Path, generation: u64) {
        let node = DirNode::scan(&self.root.open_dir(canonical).expect("open")).expect("scan");
        self.dirs
            .insert(
                canonical.to_path_buf(),
                Stamped::new(Arc::new(node), generation),
            )
            .await;
    }

    /// Forget one directory's listing.
    pub async fn invalidate_directory(&self, canonical: &Path) {
        self.dirs.invalidate(canonical).await;
    }

    /// Whether a request key's canonical path is currently resident.
    pub fn has_resolution(&self, key: &str) -> bool {
        self.resolved.contains_key(key)
    }

    /// Whether a directory listing is currently resident.
    pub fn has_directory(&self, canonical: &Path) -> bool {
        self.dirs.contains_key(canonical)
    }

    /// Whether a file's contents are currently resident.
    pub fn has_content(&self, canonical: &Path) -> bool {
        self.contents.contains_key(canonical)
    }

    /// The expiry each cache tier was actually built with, for asserting that [`Config`] reaches every one of them.
    ///
    /// This is the only thing about expiration this crate can test: `moka`
    /// reads `std::time::Instant::now()` internally rather than through
    /// `tokio::time`, so its clock is not mockable from outside the crate, and
    /// actually observing an expiry deterministically is not possible without
    /// a real sleep. Configuration wiring is instant and fully within our
    /// control, so that is what gets asserted on.
    pub fn policies(&self) -> [moka::policy::Policy; 3] {
        [
            self.resolved.policy(),
            self.dirs.policy(),
            self.contents.policy(),
        ]
    }
}

/// Open once, then decide from the handle's own metadata whether to hold the
/// file resident. Reading metadata off the open handle rather than the path
/// saves a syscall and closes the window where the path could change underneath
/// us. A file too large to hold comes back with its handle, which the request
/// that loaded it streams.
fn load_content(
    root: &path::Root,
    path: &Path,
    limit: u64,
) -> Result<(Content, Option<std::fs::File>), AppError> {
    use std::io::Read as _;

    let mut file = root.open(path)?;
    let metadata = file.metadata()?;

    if metadata.is_dir() {
        return Err(AppError::NotFound);
    }

    if metadata.len() > limit {
        return Ok((Content::Streamed, Some(file)));
    }

    let mut data = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut data)?;

    // Trust what was actually read over what the metadata claimed. A file
    // that grew past the limit since is streamed, from the handle.
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);

    if len > limit {
        return Ok((Content::Streamed, Some(file)));
    }

    Ok((
        Content::Resident(Arc::new(FileNode {
            data: Bytes::from(data),
            representation: crate::utils::http::Representation::of(path, &metadata, len),
        })),
        None,
    ))
}

/// Translate a batch of filesystem events into cache invalidations,
/// and publish the batch to the change feed as one generation.
///
/// Events are split by what they actually invalidate. Content changes are the
/// common case and stay O(1); only structural changes - which can move whole
/// subtrees - pay for a predicate sweep.
///
/// The generation begins before the first invalidation and is published after
/// the last, which is the order [`Stamped`] depends on: a load that began
/// before the batch is seen to have been overtaken, and a client that sees the
/// batch can trust anything it reads afterwards to reflect it.
pub async fn handle_fs_events(events: impl IntoIterator<Item = &notify::Event>, store: &Store) {
    use notify::EventKind;
    use notify::event::ModifyKind;

    let mut content_changes: HashSet<PathBuf> = HashSet::new();
    let mut structural: HashSet<PathBuf> = HashSet::new();

    for event in events {
        log::trace!("Processing file watch event: {event:?}");

        if event.need_rescan() {
            log::warn!("File watch rescan flag received, dropping all cached state");
            store.reset(store.feed.begin());
            return;
        }

        match event.kind {
            // Creates, removes and renames all change what a path *means*, and
            // a rename event carries both the old and the new path.
            EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(ModifyKind::Name(_)) => {
                structural.extend(event.paths.iter().cloned());
            }

            // Every other modification, including the `Any` that Windows
            // reports for an in-place write, leaves the tree as it was.
            EventKind::Modify(_) => {
                content_changes.extend(event.paths.iter().cloned());
            }

            _ => {
                log::trace!("Unhandled event type: {:?}", event.kind);
            }
        }
    }

    if content_changes.is_empty() && structural.is_empty() {
        return;
    }

    let generation = store.feed.begin();

    for path in &content_changes {
        store.invalidate_content(path).await;
    }

    let structural: Vec<PathBuf> = structural.into_iter().collect();
    let contents = store.feed_keys(content_changes.iter());
    let structure = store.feed_keys(structural.iter());

    if !structural.is_empty() {
        store.invalidate_subtree(&structural).await;
    }

    let (Some(contents), Some(structure)) = (contents, structure) else {
        store.feed.publish_reset(generation);
        return;
    };

    // Whether a structural path was created or removed is decided by whether
    // it exists now, after the batch: a rename reports both of its paths, and
    // only this tells the old one from the new.
    let exists = tokio::task::spawn_blocking(move || {
        (!content_changes.iter().any(|path| has_other_links(path))).then(|| {
            structural
                .iter()
                .map(|path| path.symlink_metadata().is_ok())
                .collect::<Vec<_>>()
        })
    })
    .await;

    // A file changed through one hard link changed under names the watcher
    // does not give, so any of them may be cached.
    let Ok(Some(exists)) = exists else {
        store.reset(generation);
        return;
    };

    let changes = contents
        .into_iter()
        .map(|key| (key, Kind::Modified))
        .chain(
            structure
                .into_iter()
                .zip(exists)
                .map(|(key, exists)| (key, if exists { Kind::Created } else { Kind::Removed })),
        )
        .collect();

    store.feed.publish(generation, changes);
}

#[cfg(unix)]
fn has_other_links(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    // A directory's links are its own and its children's `..`.
    path.symlink_metadata()
        .is_ok_and(|metadata| !metadata.is_dir() && metadata.nlink() > 1)
}

/// The standard library does not give a file's link count on Windows, where
/// the feed is off and clients expire answers on a timer.
#[cfg(not(unix))]
const fn has_other_links(_: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use interleave::{Shared, step};
    use notify::event::{Event, EventKind, Flag, ModifyKind, RenameMode};
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    /// The cache of contents is a store's third.
    const CONTENTS: usize = 2;

    /// The file before the changes to it.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Before {
        /// The first change creates it.
        Absent,
        Uncached,
        Cached,
    }

    /// What a request is answered with, whether that was vouched for, and
    /// the newest generation published when it began. Not found is an answer
    /// of 0, held to what a vouched one is: nothing in it says it may be stale.
    async fn request(
        store: &Store,
        file: &Path,
        disk: &AtomicU64,
        metadata: &std::fs::Metadata,
        before: Before,
    ) -> (u64, Freshness, u64) {
        step(Shared::Published { moved: false });
        let published = store
            .feed
            .poll(0, 0)
            .await
            .map_or(0, |batch| batch.generation);

        let loader = async {
            step(Shared::Disk);
            let read = disk.load(Ordering::SeqCst);
            step(Shared::Cache(Some(CONTENTS)));

            if before == Before::Absent && read == 0 {
                return Err(AppError::NotFound);
            }

            Ok(Content::Resident(Arc::new(FileNode {
                data: Bytes::copy_from_slice(&read.to_le_bytes()),
                representation: crate::utils::http::Representation::of(file, metadata, 8),
            })))
        };
        let (entry, _, freshness) = match store.load(&store.contents, file, loader).await {
            Ok(answer) => answer,
            Err(error) => {
                assert_eq!(error, AppError::NotFound);
                return (0, Freshness::Vouched, published);
            }
        };

        let Content::Resident(node) = &entry.value else {
            unreachable!("the loader returns nothing else");
        };

        (
            u64::from_le_bytes((*node.data).try_into().unwrap()),
            freshness,
            published,
        )
    }

    /// Runs every order of some requests for one file and the events of some
    /// changes to it, each of which the watcher reports as `report` has it.
    /// The real `Store::load` and `handle_fs_events` do the work; the file is a
    /// number that each change raises by one, which is also the generation that
    /// reports it.
    fn every_order_of(
        report: fn(&Path) -> Event,
        before: Before,
        requests: usize,
        changes: u64,
    ) -> usize {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"").unwrap();
        let metadata = root.path().join("dir/file").metadata().unwrap();

        interleave::explore(|| {
            let store = Arc::new(Store::new(root.path(), Config::default()).unwrap());
            store.feed.go_live();
            let file = store.base.join("dir/file");
            let disk = Arc::new(AtomicU64::new(0));

            if before == Before::Cached {
                interleave::block_on(request(&store, &file, &disk, &metadata, before));
            }

            let mut threads: Vec<Box<dyn FnOnce() + Send>> = Vec::new();

            for _ in 0..requests {
                let (store, file, disk) = (store.clone(), file.clone(), disk.clone());
                let metadata = metadata.clone();

                threads.push(Box::new(move || {
                    let (read, freshness, published) =
                        interleave::block_on(request(&store, &file, &disk, &metadata, before));

                    assert!(
                        freshness == Freshness::Unvouched || read >= published,
                        "vouched for {read} to a client that had applied {published}"
                    );
                }));
            }

            let watcher = (store.clone(), disk.clone(), runtime.handle().clone());

            threads.push(Box::new(move || {
                let (store, disk, runtime) = watcher;
                let event = report(&store.base.join("dir/file"));
                let events = [event];

                for _ in 0..changes {
                    step(Shared::Disk);
                    disk.fetch_add(1, Ordering::SeqCst);
                    runtime.block_on(handle_fs_events(&events, &store));
                }
            }));

            let metadata = &metadata;

            (threads, move || {
                let ask = || interleave::block_on(request(&store, &file, &disk, metadata, before));
                let (read, freshness, _) = ask();

                assert!(
                    freshness == Freshness::Unvouched || read == changes,
                    "{read} was kept past every change"
                );
                assert_eq!(ask(), (changes, Freshness::Vouched, changes));
            })
        })
    }

    /// What a watcher can report a change to the file as, which are the three
    /// ways to drop what it made stale: the paths an event names, everything
    /// beneath them, and everything there is.
    const REPORTS: [fn(&Path) -> Event; 3] = [
        |file| Event::new(EventKind::Modify(ModifyKind::Any)).add_path(file.to_path_buf()),
        |file| {
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Any)))
                .add_path(file.parent().unwrap().to_path_buf())
        },
        |_| Event::new(EventKind::Other).set_flag(Flag::Rescan),
    ];

    // An answer vouched for after the change that made it stale was published
    // is one a client keeps for good.
    #[test]
    fn no_order_of_a_request_and_a_change_vouches_for_a_stale_answer() {
        for report in REPORTS {
            for before in [Before::Absent, Before::Uncached, Before::Cached] {
                every_order_of(report, before, 1, 1);
            }
        }
    }

    // A second change can overtake the load that the first one caused.
    #[test]
    #[ignore = "takes a minute; rust.yml runs it"]
    fn no_order_of_a_request_and_two_changes_vouches_for_a_stale_answer() {
        for report in REPORTS {
            println!("{} orders", every_order_of(report, Before::Uncached, 1, 2));
        }
    }

    // Requests that miss together share one load, which may have begun before
    // the change that the later of them comes after. How the change is dropped
    // makes no difference to that, and a rename's has too many orders to run.
    #[test]
    #[ignore = "takes a minute; rust.yml runs it"]
    fn no_order_of_two_requests_and_a_change_vouches_for_a_stale_answer() {
        let [in_place, _, rescan] = REPORTS;

        for (report, before) in [
            (in_place, Before::Uncached),
            (rescan, Before::Uncached),
            (rescan, Before::Absent),
        ] {
            println!("{} orders", every_order_of(report, before, 2, 1));
        }
    }

    /// Runs every order of a request and the watcher starting or failing, with
    /// a change just before that nothing reports. A client the feed answers
    /// must be given `generation`: later is after it failed, and earlier is
    /// before it dropped what it did not see change.
    fn every_order_of_a_request_and(watcher: fn(&Store), live: bool, generation: u64) {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"").unwrap();
        let metadata = root.path().join("file").metadata().unwrap();

        interleave::explore(|| {
            let store = Arc::new(Store::new(root.path(), Config::default()).unwrap());
            let disk = Arc::new(AtomicU64::new(0));
            let ask = {
                let (store, disk, metadata) = (store.clone(), disk.clone(), metadata.clone());
                let file = store.base.join("file");
                move || {
                    interleave::block_on(request(&store, &file, &disk, &metadata, Before::Uncached))
                }
            };

            if live {
                store.feed.go_live();
            }

            let (loading, polled) = (ask.clone(), store.clone());
            let threads: Vec<Box<dyn FnOnce() + Send>> = vec![
                Box::new(move || {
                    step(Shared::Published { moved: false });
                    if let Some(batch) = interleave::block_on(polled.feed.poll(0, 0)) {
                        assert_eq!(batch.generation, generation);
                    }

                    let (read, freshness, published) = loading();
                    assert!(
                        freshness == Freshness::Unvouched || read >= published,
                        "vouched for {read} to a client that had applied {published}"
                    );
                }),
                Box::new(move || {
                    step(Shared::Disk);
                    disk.fetch_add(1, Ordering::SeqCst);
                    watcher(&store);
                }),
            ];

            (threads, move || {
                let (read, freshness, _) = ask();
                assert!(
                    freshness == Freshness::Unvouched || read == 1,
                    "{read} was kept though nothing would report that it changed"
                );
            })
        });
    }

    // Either overtakes a load as a change does, or what the load read before
    // stays cached with nothing left to drop it.
    #[test]
    fn no_order_of_a_request_and_the_watcher_starting_or_failing_keeps_a_stale_answer() {
        every_order_of_a_request_and(Store::go_live, false, 1);
        every_order_of_a_request_and(Store::fail, true, 0);
    }

    thread_local! {
        /// What to do once the next load on this thread is cached, and before
        /// the requests waiting on it are told.
        static ONCE_CACHED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Calls [`ONCE_CACHED`]. `moka` asks this of an entry it has just inserted.
    struct OnceCached;

    impl moka::Expiry<PathBuf, Arc<Stamped<Content>>> for OnceCached {
        fn expire_after_create(
            &self,
            _: &PathBuf,
            _: &Arc<Stamped<Content>>,
            _: std::time::Instant,
        ) -> Option<std::time::Duration> {
            if let Some(act) = ONCE_CACHED.take() {
                act();
            }
            None
        }
    }

    // A load's answer is in the cache a moment before the requests sharing it
    // are told. Another request can have it vouched for in that moment, and a
    // change can then drop it, before one that comes after the change joins.
    #[test]
    fn a_load_that_ended_before_a_change_does_not_answer_a_request_after_it() {
        type Answer = (u64, Freshness, u64);
        type Asked = std::pin::Pin<Box<dyn Future<Output = Answer>>>;

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"").unwrap();
        let metadata = root.path().join("file").metadata().unwrap();
        let mut store = Store::new(root.path(), Config::default()).unwrap();
        store.contents = moka::future::Cache::builder()
            .expire_after(OnceCached)
            .build_with_hasher(RandomState::default());
        store.feed.go_live();
        let store = Arc::new(store);
        let disk = Arc::new(AtomicU64::new(0));
        let ask = {
            let (store, disk) = (store.clone(), disk.clone());
            move || -> Asked {
                let (store, disk, metadata) = (store.clone(), disk.clone(), metadata.clone());
                Box::pin(async move {
                    let file = store.base.join("file");
                    request(&store, &file, &disk, &metadata, Before::Uncached).await
                })
            }
        };
        let joined = std::rc::Rc::new(std::cell::RefCell::new(None));

        ONCE_CACHED.set(Some(Box::new({
            let (ask, joined, handle) = (ask.clone(), joined.clone(), runtime.handle().clone());
            move || {
                assert_eq!(interleave::block_on(ask()), (0, Freshness::Vouched, 0));

                disk.fetch_add(1, Ordering::SeqCst);
                let event = Event::new(EventKind::Modify(ModifyKind::Any))
                    .add_path(store.base.join("file"));
                let events = [event];
                let _entered = handle.enter();
                interleave::block_on(handle_fs_events(&events, &store));

                let mut asked = ask();
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(asked.as_mut().poll(&mut context).is_pending());
                joined.replace(Some(asked));
            }
        })));

        interleave::block_on(ask());
        let asked = joined.take().unwrap();
        assert_eq!(interleave::block_on(asked), (1, Freshness::Vouched, 1));
    }

    /// Fails a test that has `moka` replace an entry, rather than insert one
    /// where there is none.
    struct NeverReplaced;

    impl moka::Expiry<PathBuf, Arc<Stamped<Content>>> for NeverReplaced {
        fn expire_after_update(
            &self,
            _: &PathBuf,
            _: &Arc<Stamped<Content>>,
            _: std::time::Instant,
            _: Option<std::time::Duration>,
        ) -> Option<std::time::Duration> {
            panic!("the entry being replaced could be found again");
        }
    }

    #[tokio::test]
    async fn an_entry_moka_hides_is_gone_before_another_takes_its_place() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"").unwrap();

        for time_to_live in [std::time::Duration::ZERO, Config::default().time_to_live] {
            let mut store = Store::new(root.path(), Config::default()).unwrap();
            store.contents = moka::future::Cache::builder()
                .time_to_live(time_to_live)
                .expire_after(NeverReplaced)
                .build_with_hasher(RandomState::default());

            store.file_content("file").await.unwrap();
            store.reset(store.feed.begin());
            store.file_content("file").await.unwrap();
        }
    }

    // Make the parent listing miss while preserving warm resolution. This
    // forces the real direct-stat fallback rather than serving safe old bytes.
    // Every answer is made of two entries, and a client keeps it as long as
    // the older of them would allow.
    #[tokio::test]
    async fn an_answer_is_vouched_for_only_when_both_entries_behind_it_are() {
        async fn ask(store: &Store, endpoint: usize) -> Freshness {
            match endpoint {
                0 => store.directory_listing("dir").await.unwrap().2,
                1 => store.entry_metadata("").await.unwrap().2,
                2 => store.entry_metadata("dir/file").await.unwrap().2,
                _ => store.file_content("dir/file").await.unwrap().3,
            }
        }

        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"").unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        let (dir, file) = (store.base.join("dir"), store.base.join("dir/file"));

        for (endpoint, key, canonical, listing) in [
            (0, "dir", &dir, Some(&dir)),
            (1, "", &store.base, Some(&store.base)),
            (2, "dir/file", &file, Some(&dir)),
            (3, "dir/file", &file, None),
        ] {
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
            let overtaken = store.feed.current();
            store.feed.begin();

            let resolution = Resolution {
                canonical: Arc::from(canonical.as_path()),
                aliased: false,
            };
            store
                .resolved
                .insert(key.to_owned(), Stamped::new(resolution, overtaken))
                .await;
            assert_eq!(ask(&store, endpoint).await, Freshness::Unvouched);
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);

            if let Some(listing) = listing {
                store.plant_directory(listing, overtaken).await;
            } else {
                store
                    .contents
                    .insert(file.clone(), Stamped::new(Content::Streamed, overtaken))
                    .await;
            }
            assert_eq!(ask(&store, endpoint).await, Freshness::Unvouched);
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
        }
    }

    #[tokio::test]
    async fn direct_metadata_fallback_cannot_escape_a_warm_resolution() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"inside").unwrap();
        std::fs::write(outside.path().join("file"), b"outside secret").unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        store.entry_metadata("dir/file").await.unwrap();
        std::fs::rename(root.path().join("dir"), root.path().join("old")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), root.path().join("dir")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(outside.path(), root.path().join("dir")).unwrap();
        store.dirs.invalidate_all();
        assert_eq!(
            store.entry_metadata("dir/file").await.unwrap_err(),
            AppError::PermissionDenied
        );
    }

    // The load that finds a file too large to hold has it open already, so a
    // cold request streams that handle rather than walking the path again.
    #[tokio::test]
    async fn a_streamed_file_is_opened_once_per_request() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"streamed").unwrap();
        let config = Config {
            max_resident_file_bytes: 4,
            ..Config::default()
        };
        let store = Store::new(root.path(), config).unwrap();
        let walks = || store.root.walks.load(Ordering::Relaxed);
        for (request, origin) in [(1, Origin::Filesystem), (2, Origin::Cache)] {
            let (_, served, from, _) = store.file_content("dir/file").await.unwrap();
            assert!(matches!(served, Served::Streamed(_)));
            assert_eq!(from, origin);
            assert_eq!(walks(), request);
        }
    }

    // The sweep matches an entry by its ancestors, so it has to find a root at
    // any height above it, and must not take a sibling whose name only begins
    // with a root's.
    #[tokio::test]
    async fn a_structural_change_drops_what_is_beneath_it_and_nothing_beside_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        for name in ["moved/deep/er", "moved_not", "other"] {
            std::fs::create_dir_all(temp.path().join(name)).expect("dir");
            std::fs::write(temp.path().join(name).join("file"), b"x").expect("write");
        }
        let store = Store::new(temp.path(), Config::default()).expect("store");

        for name in ["moved/deep/er", "moved_not", "other"] {
            store.directory_listing(name).await.expect("listing");
            store
                .file_content(&format!("{name}/file"))
                .await
                .expect("file");
        }

        let mut roots: Vec<PathBuf> = (0..100)
            .map(|index| store.base().join(format!("absent_{index}")))
            .collect();
        roots.push(store.base().join("moved"));
        store.invalidate_subtree(&roots).await;

        for (name, kept) in [
            ("moved/deep/er", false),
            ("moved_not", true),
            ("other", true),
        ] {
            let directory = store.base().join(name);
            assert_eq!(store.has_directory(&directory), kept, "{name}");
            assert_eq!(
                store.has_content(&directory.join("file")),
                kept,
                "{name}/file"
            );
            assert_eq!(store.resolved.contains_key(name), kept, "{name} resolved");
        }
    }

    // A file reads past the size its metadata gave, as one that grows between
    // the two does. procfs reports its files as empty.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_resident_load_stops_at_the_limit() {
        let base = std::fs::canonicalize("/proc/self").unwrap();
        let root = path::Root::new(&base).unwrap();
        let status = base.join("status");
        assert_eq!(std::fs::metadata(&status).unwrap().len(), 0);
        assert!(std::fs::read(&status).unwrap().len() > 16);
        match load_content(&root, &status, 16).unwrap() {
            (Content::Streamed, Some(mut file)) => {
                use std::io::Seek as _;
                assert_eq!(file.stream_position().unwrap(), 17);
            }
            (Content::Resident(node), _) => panic!("held {} bytes", node.data.len()),
            (Content::Streamed, None) => panic!("streamed without its handle"),
        }
    }

    // The entry appeared after its parent was cached. A successful direct
    // stat must encode current metadata without treating an old listing as authoritative.
    #[tokio::test]
    async fn direct_metadata_fallback_finds_an_entry_missing_from_cached_parent() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        store.directory_listing("dir").await.unwrap();
        std::fs::write(root.path().join("dir/new.txt"), b"new bytes").unwrap();
        let (bytes, origin, _) = store.entry_metadata("dir/new.txt").await.unwrap();
        assert_eq!(origin, Origin::Filesystem);
        let entry =
            flatbuffers::root::<crate::generated::blorg_meta_flat::DirectoryEntryMetadata>(&bytes)
                .unwrap();
        assert_eq!(entry.size(), 9);
        assert!(!entry.directory());
    }

    // `dir.` and `dir` are two directories. Listing by a pathname rebuilt
    // from the handle normalised the trailing dot away and listed `dir`.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_listing_is_of_the_directory_opened_when_its_name_ends_in_a_dot() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        std::fs::create_dir(base.join("dir")).unwrap();
        std::fs::write(base.join("dir").join("plain"), b"x").unwrap();
        std::fs::create_dir(base.join("dir.")).unwrap();
        std::fs::write(base.join("dir.").join("dotted"), b"xy").unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        let canonical = store.base().join("dir.");
        let (node, _, _) = store.dir_node(&canonical).await.unwrap();
        assert_eq!(node.child("dotted").map(|meta| meta.size), Some(2));
        assert!(node.child("plain").is_none());
    }

    // A root on a share canonicalises to `\\?\UNC\...`, which the pathname
    // round trip turned into a relative path. Skipped where the machine has
    // no administrative share to reach its own disk through.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_root_on_a_unc_share_lists() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"x").unwrap();
        let local = std::fs::canonicalize(root.path()).unwrap();
        let local = local.to_str().unwrap();
        let (drive, rest) = local.trim_start_matches(r"\\?\").split_at(1);
        let share = PathBuf::from(format!(r"\\localhost\{drive}${}", &rest[1..]));
        let Ok(store) = Store::new(&share, Config::default()) else {
            eprintln!(
                "a_root_on_a_unc_share_lists: {} is not reachable; nothing to test",
                share.display()
            );
            return;
        };
        assert!(store.base().to_str().unwrap().starts_with(r"\\?\UNC\"));
        let (node, _, _) = store.dir_node(store.base()).await.unwrap();
        assert_eq!(node.child("file").map(|meta| meta.size), Some(1));
    }

    // A listing reports a symlink as itself, as `DirEntry::metadata` does on
    // unix, not as the directory it points at.
    #[cfg(windows)]
    #[test]
    fn a_listing_reports_a_directory_symlink_as_not_a_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("target")).unwrap();
        if std::os::windows::fs::symlink_dir("target", root.path().join("link")).is_err() {
            eprintln!(
                "a_listing_reports_a_directory_symlink_as_not_a_directory: cannot create symlinks; nothing to test"
            );
            return;
        }
        let node = scan(root.path()).unwrap();
        assert!(node.child("target").unwrap().is_dir);
        assert!(!node.child("link").unwrap().is_dir);
    }

    fn scan(path: &Path) -> Result<DirNode, AppError> {
        DirNode::scan(&cap_std::fs::Dir::open_ambient_dir(
            path,
            cap_std::ambient_authority(),
        )?)
    }

    /// Build a directory and scan it, so the index under test is the one the
    /// server would actually hold.
    fn scanned(names: &[&str], dirs: &[&str]) -> (tempfile::TempDir, DirNode) {
        let temp = tempfile::tempdir().expect("tempdir");

        for name in names {
            std::fs::write(temp.path().join(name), *name).expect("write");
        }
        for name in dirs {
            std::fs::create_dir(temp.path().join(name)).expect("mkdir");
        }

        let node = scan(temp.path()).expect("scan");
        (temp, node)
    }

    #[test]
    fn every_child_is_findable_with_its_own_metadata() {
        let files = ["a.txt", "b.txt", "zzz.bin", "with space.md", "файл.txt"];
        let (_temp, node) = scanned(&files, &["sub", "another"]);

        for name in files {
            let meta = node.child(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(!meta.is_dir, "{name} should be a file");
            // Each file was written with its own name as contents.
            let expected = u64::try_from(name.len()).expect("length fits");
            assert_eq!(meta.size, expected, "wrong size for {name}");
        }

        for name in ["sub", "another"] {
            let meta = node.child(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(meta.is_dir, "{name} should be a directory");
        }
    }

    #[test]
    fn absent_names_miss_rather_than_returning_a_neighbour() {
        // A hash-ordered index has no notion of "nearby", so a miss must not
        // land on whatever happens to sit at the partition point.
        let (_temp, node) = scanned(&["a.txt", "b.txt"], &[]);

        for name in ["", "a", "a.tx", "a.txtt", "c.txt", "A.TXT", "zzz"] {
            assert!(node.child(name).is_none(), "{name:?} should not be found");
        }
    }

    #[test]
    fn a_directory_with_many_children_stays_consistent() {
        // Enough entries that the binary search does real work, and enough to
        // shake out an off-by-one in the offset array.
        let names: Vec<String> = (0..512).map(|i| format!("entry_{i:04}.dat")).collect();
        let borrowed: Vec<&str> = names.iter().map(String::as_str).collect();
        let (_temp, node) = scanned(&borrowed, &[]);

        for name in &names {
            assert!(node.child(name).is_some(), "missing {name}");
        }
        assert!(node.child("entry_9999.dat").is_none());
    }

    #[test]
    fn the_empty_directory_has_no_children() {
        let (_temp, node) = scanned(&[], &[]);

        assert!(node.child("anything").is_none());
        assert!(node.child("").is_none());
        assert!(node.own().is_dir);
    }

    #[test]
    fn scanning_a_file_is_not_found() {
        let temp = tempfile::tempdir().expect("tempdir");
        let file = temp.path().join("plain.txt");
        std::fs::write(&file, "x").expect("write");

        // `DirNode` has no `PartialEq`, so match on the error rather than the
        // whole `Result`.
        match scan(&file) {
            Err(error) => assert_eq!(error, AppError::NotFound),
            Ok(_) => panic!("scanning a plain file should not produce a listing"),
        }
    }

    #[test]
    fn configured_durations_reach_every_cache_tier() {
        let temp = tempfile::tempdir().expect("tempdir");

        let config = Config {
            time_to_live: std::time::Duration::from_secs(42),
            ..Config::default()
        };

        let store = Store::new(temp.path(), config).expect("store");

        for policy in store.policies() {
            assert_eq!(policy.time_to_live(), Some(config.time_to_live));
            assert_eq!(policy.time_to_idle(), None);
        }
    }
}
