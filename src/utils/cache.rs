//! The server's cache tier.
//!
//! # Shape
//!
//! Two caches, each keyed by path below the served root, as a request spells
//! it:
//!
//! * `dirs` - a directory to a scanned [`DirNode`], holding the listing already
//!   encoded as `FlatBuffers`.
//! * `contents` - a file to its bytes, for files small enough to hold resident.
//!
//! An entry is only ever kept under the path it was read from. On Windows a
//! request can spell that in another case; it finds none, so it asks how the
//! disk spells its path each time and then uses that entry.
//!
//! Links are not served, of any kind; see [`path::Root`].
//!
//! There is deliberately no per-entry metadata cache. A directory's listing
//! already contains every child's metadata, so single-entry lookups read out of
//! the parent's node instead of storing the same facts under a second key.
//!
//! # Cost of a warm request
//!
//! One hash lookup and a refcount bump. No syscalls, no blocking-pool hop, no
//! re-serialisation, no allocation proportional to directory size.
//!
//! # Staleness
//!
//! Failures are never cached, so a rejected path is looked at from scratch
//! every time. The filesystem watcher drops whatever sits at or under anything
//! created, removed or renamed, and everything goes once a minute whether or
//! not it says so, which is why no entry has an expiry of its own.
//!
//! # Coherence with the change feed
//!
//! Clients that follow [`crate::utils::feed`] keep answers until it says they
//! changed, so a stale answer handed out after the feed has published the
//! change that made it stale is kept for good. An entry is therefore cached
//! only if no generation began while it loaded - see [`Feed::admit`] - and
//! whatever is in the cache is current. A load that was overtaken is served with
//! `Cache-Control: no-store`, as is any answer for a path that the disk spells
//! in another way, which is how the watcher reports it.

use crate::error::AppError;
#[cfg(all(test, feature = "loom"))]
use crate::utils::explored::{self as sync, spawn_blocking};
use crate::utils::feed::{Feed, Kind};
use crate::utils::{flat, meta::RawMeta, names, path};
use bytes::Bytes;
use foldhash::fast::RandomState;
use futures_util::future::join_all;
#[cfg(not(all(test, feature = "loom")))]
use quick_cache::sync;
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(not(all(test, feature = "loom")))]
use tokio::task::spawn_blocking;

/// Cache sizing.
///
/// Budgets are in bytes rather than entry counts: a listing for a 50k-file
/// directory and one for an empty directory are not the same thing to hold, and
/// an entry-count bound lets the former blow up the heap.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Budget for directory listings.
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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            metadata_bytes: 256 * 1024 * 1024,
            content_bytes: 512 * 1024 * 1024,
            max_resident_file_bytes: 8 * 1024 * 1024,
            feed_hold: std::time::Duration::from_secs(20),
            feed_retained: 16384,
        }
    }
}

/// A scanned directory: its listing as it is sent, and its children by name
/// for looking one up.
pub struct DirNode {
    listing: Bytes,
    own: RawMeta,
    /// Sorted by `names::compare`, without equals.
    children: Box<[(Box<str>, RawMeta)]>,
    weight: usize,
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

        // Not served, so not listed.
        if path::is_link(&metadata) {
            return None;
        }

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
    /// root. Links are left out, but for a hard link on Windows, whose listings
    /// do not tell one from any other file.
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

        children.sort_unstable_by(|(left, _), (right, _)| {
            names::compare(left, right).then_with(|| left.cmp(right))
        });

        children.dedup_by(|(name, _), (first, _)| {
            let same = names::compare(first, name).is_eq();

            if same {
                log::warn!("Leaving out {name:?}: only case tells it from {first:?}");
            }

            same
        });

        Ok(Self::of(RawMeta::from_cap(&own_metadata), children))
    }

    /// `children` in name order.
    fn of(own: RawMeta, children: Vec<(Box<str>, RawMeta)>) -> Self {
        let listing = flat::listing(&children);

        let footprint = listing.len()
            + children
                .iter()
                .map(|child| size_of_val(child) + child.0.len())
                .sum::<usize>();

        Self {
            listing,
            own,
            children: children.into_boxed_slice(),
            weight: footprint,
        }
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

    pub fn child(&self, name: &str) -> Option<(&str, RawMeta)> {
        let position = self
            .children
            .binary_search_by(|(child, _)| names::compare(child, name))
            .ok()?;

        self.children
            .get(position)
            .map(|(name, meta)| (&**name, *meta))
    }
}

/// A file held resident in memory, with its response headers pre-rendered so
/// that serving it is a handful of `HeaderValue` refcount bumps.
pub struct FileNode {
    pub data: Bytes,
    pub representation: crate::utils::http::Representation,
}

/// Why a load has nothing to keep under the path it was for.
enum Miss {
    Failed(AppError),
    /// The disk spells the path like this. Only on Windows is it not the same.
    Elsewhere(PathBuf),
}

impl<E: Into<AppError>> From<E> for Miss {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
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
    /// With its path below the root.
    Streamed(std::fs::File, PathBuf),
}

/// Keyed by path below the root.
type Cache<V> = sync::Cache<PathBuf, V, Weight, RandomState>;

/// What an entry counts for against its cache's budget.
trait Weigh {
    fn bytes(&self) -> usize;
}

impl Weigh for Arc<DirNode> {
    fn bytes(&self) -> usize {
        self.weight
    }
}

impl Weigh for Content {
    fn bytes(&self) -> usize {
        match self {
            Self::Resident(node) => node.data.len(),
            Self::Streamed => 0,
        }
    }
}

#[derive(Clone)]
struct Weight;

impl Weight {
    /// Rough cost of an entry beside its path and its bytes, so that an empty
    /// file is not free to hold.
    const FIXED: usize = 400;
}

impl<V: Weigh> quick_cache::Weighter<PathBuf, V> for Weight {
    fn weight(&self, path: &PathBuf, value: &V) -> u64 {
        u64::try_from(path.as_os_str().len() + value.bytes() + Self::FIXED).unwrap_or(u64::MAX)
    }
}

/// A cache of at most `bytes`, split evenly over `shards`, each with a lock of
/// its own. An entry larger than its shard's part is not kept.
fn cache<V: Clone + Weigh>(bytes: u64, shards: usize) -> std::io::Result<Cache<V>> {
    let options = quick_cache::OptionsBuilder::new()
        .estimated_items_capacity(4096)
        .weight_capacity(bytes)
        .shards(shards)
        .build()
        .map_err(std::io::Error::other)?;

    Ok(Cache::with_options(
        options,
        Weight,
        RandomState::default(),
        quick_cache::sync::DefaultLifecycle::default(),
    ))
}

pub struct Store {
    base: PathBuf,
    root: Arc<path::Root>,
    config: Config,
    dirs: Cache<Arc<DirNode>>,
    contents: Cache<Content>,
    feed: Feed,
    subtree_lookups: tokio::sync::Semaphore,
    /// How many loads from now one is overtaken, which no test can time.
    #[cfg(test)]
    overtake: std::sync::Mutex<usize>,
}

/// Few, because a listing has to fit in one shard: about 400,000 entries do.
const DIRECTORY_SHARDS: usize = 4;

const CONTENT_SHARDS: usize = 16;

/// Sibling directories a subtree answer looks up at once, and the most lookups
/// all subtree answers have in flight together. Each lookup is a blocking-pool
/// task or two, so this bounds how much of the pool they can hold.
const SUBTREE_BATCH: usize = 32;

impl Store {
    /// # Errors
    ///
    /// Propagates the I/O error if `base` cannot be canonicalised, which is how
    /// the watcher names what is beneath it.
    pub fn new(base: &Path, config: Config) -> std::io::Result<Self> {
        let base = std::fs::canonicalize(base)?;
        let root = Arc::new(path::Root::new(&base)?);

        Ok(Self {
            base,
            root,
            config,
            dirs: cache(config.metadata_bytes, DIRECTORY_SHARDS)?,
            contents: cache(config.content_bytes, CONTENT_SHARDS)?,
            feed: Feed::new(config.feed_retained, config.feed_hold),
            subtree_lookups: tokio::sync::Semaphore::new(SUBTREE_BATCH),
            #[cfg(test)]
            overtake: std::sync::Mutex::new(0),
        })
    }

    #[inline]
    pub fn base(&self) -> &Path {
        &self.base
    }

    #[inline]
    pub const fn feed(&self) -> &Feed {
        &self.feed
    }

    /// `path`'s entry in `cache`, from `loader` when it is not there, with
    /// whatever else that gave the request that ran it. Requests that miss
    /// together wait for one load. What a generation overtook, and a failure,
    /// are not kept, and answer only the request that ran the load: each one
    /// waiting then loads in its turn, so none is answered with what was read
    /// before it asked.
    async fn load<V: Clone + Weigh + Send + Sync, X: Send, E>(
        &self,
        cache: &Cache<V>,
        path: &Path,
        loader: impl Future<Output = Result<(V, X), E>> + Send,
    ) -> Result<(V, Option<X>, Freshness), E> {
        let vacant = match cache.get_value_or_guard_async(path).await {
            Ok(entry) => return Ok((entry, None, Freshness::Vouched)),
            Err(vacant) => vacant,
        };

        let generation = self.feed.current();
        let (entry, rest) = loader.await?;
        #[cfg(test)]
        self.overtake_if_due();
        let admitted = self.feed.admit(generation, || {
            // Fails if everything was dropped since, which then has not made
            // the entry stale: it is only not kept.
            let _ = vacant.insert(entry.clone());
        });

        Ok((entry, Some(rest), Freshness::of(admitted)))
    }

    /// The entry in `cache` for what `key` names, from `read` when it is not
    /// there, and the path it is kept under.
    ///
    /// Whether that path is the key's own is found out in the load that reads
    /// it, so no change to it can come between the two.
    async fn named<'key, V, X>(
        &self,
        cache: &Cache<V>,
        key: &'key str,
        read: impl Fn(&path::Root, &Path) -> Result<(V, X), AppError> + Clone + Send + Sync + 'static,
    ) -> Result<(Cow<'key, Path>, V, Option<X>, Freshness), AppError>
    where
        V: Clone + Weigh + Send + Sync + 'static,
        X: Send + 'static,
    {
        let key = Path::new(key);

        if let Some(entry) = cache.get(key) {
            return Ok((Cow::Borrowed(key), entry, None, Freshness::Vouched));
        }

        let mut path = Cow::Borrowed(key);

        // A second turn is for another spelling, and more only for a tree that
        // changes between them.
        loop {
            let loader = async {
                let (root, path, read) = (Arc::clone(&self.root), path.to_path_buf(), read.clone());

                spawn_blocking(move || {
                    let canonical = root.spelling(&path)?;

                    if canonical == path {
                        Ok(read(&root, &path)?)
                    } else {
                        Err(Miss::Elsewhere(canonical))
                    }
                })
                .await?
            };

            match self.load(cache, &path, loader).await {
                Ok((entry, rest, current)) => {
                    let named = Freshness::of(path::spells(&path, key));
                    return Ok((path, entry, rest, named.and(current)));
                }
                Err(Miss::Failed(error)) => return Err(error),
                Err(Miss::Elsewhere(canonical)) => path = Cow::Owned(canonical),
            }
        }
    }

    /// A directory as it was scanned.
    async fn directory(&self, key: &str) -> Result<(Arc<DirNode>, Freshness), AppError> {
        let (_, node, _, freshness) = self
            .named(&self.dirs, key, |root, path| {
                Ok((Arc::new(DirNode::scan(&root.open_dir(path)?)?), ()))
            })
            .await?;

        Ok((node, freshness))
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
    pub async fn directory_listing(&self, raw: &str) -> Result<(Bytes, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (node, freshness) = self.directory(&key).await?;

        Ok((node.listing(), freshness))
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
    ) -> Result<(Bytes, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (root, freshness) = self.directory(&key).await?;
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
                    let mut child_key = dir_key.clone();
                    path::push(&mut child_key, name);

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
                    let Some(child) = found else {
                        continue;
                    };

                    let Some(left) = remaining.checked_sub(child.entries() + 1) else {
                        break 'walk;
                    };

                    remaining = left;
                    descendants.push((*parent, *subdirectory, Arc::clone(&child)));
                    levels.push((child_key.clone(), child));
                    depth.end += 1;
                }
            }
        }

        Ok((flat::subtree(&levels[0].1, &descendants), freshness))
    }

    /// One subdirectory's node for a subtree answer, or `None` if it cannot be
    /// listed, or the feed cannot vouch for it.
    async fn subtree_child(&self, key: &str) -> Option<Arc<DirNode>> {
        let _permit = self.subtree_lookups.acquire().await.ok()?;
        let (node, freshness) = self.directory(key).await.ok()?;

        (freshness == Freshness::Vouched).then_some(node)
    }

    /// Serialised metadata for a single entry, found in any case.
    ///
    /// # Errors
    ///
    /// Traversal, missing path, or permission denied.
    pub async fn entry_metadata(&self, raw: &str) -> Result<(Bytes, Freshness), AppError> {
        let key = path::normalize(raw)?;

        // The served root has no parent inside the tree, so it answers for
        // itself out of its own node.
        if key.is_empty() {
            let (node, freshness) = self.directory(&key).await?;
            return Ok((flat::entry(&node.own(), None), freshness));
        }

        let mut path = String::with_capacity(key.len());
        let mut freshness = Freshness::Vouched;
        let mut rest = Some(&*key);

        while let Some(asked) = rest {
            let (name, beneath) = asked
                .split_once('/')
                .map_or((asked, None), |(name, beneath)| (name, Some(beneath)));
            let listed = self.directory(&path).await.ok();
            let child = listed.as_ref().and_then(|(node, listed)| {
                let (name, meta) = node.child(name)?;
                Some((name, meta, *listed))
            });

            let Some((name, meta, listed)) = child else {
                path::push(&mut path, asked);
                break;
            };

            path::push(&mut path, name);
            freshness = freshness.and(listed);
            rest = beneath;

            if rest.is_none() {
                return Ok((flat::entry(&meta, respelled(&path, &key)), freshness));
            }
        }

        // The parent may be unreadable, or its listing older than the entry.
        let generation = self.feed.current();
        let on_disk = PathBuf::from(&path);
        let root = Arc::clone(&self.root);
        let (meta, named) = spawn_blocking(move || {
            let canonical = root.spelling(&on_disk)?;
            let meta = RawMeta::from_cap(&root.metadata(&canonical)?);

            Ok::<_, AppError>((meta, path::spells(&canonical, &on_disk)))
        })
        .await??;
        #[cfg(test)]
        self.overtake_if_due();
        let current = self.feed.current() == generation;

        Ok((
            flat::entry(&meta, respelled(&path, &key)),
            freshness.and(Freshness::of(named && current)),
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
    pub async fn file_content(&self, raw: &str) -> Result<(Served, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let limit = self.config.max_resident_file_bytes;
        let (path, content, opened, freshness) = self
            .named(&self.contents, &key, move |root, path| {
                load_content(root, path, limit)
            })
            .await?;

        let served = match (content, opened.flatten()) {
            (Content::Resident(node), _) => Served::Resident(node),
            (Content::Streamed, Some(file)) => Served::Streamed(file, path.into_owned()),
            (Content::Streamed, None) => {
                let path = path.into_owned();

                // Only an open that might wait takes a trip to the blocking pool.
                if let Some(file) = self.root.open_now(&path) {
                    Served::Streamed(file, path)
                } else {
                    let root = Arc::clone(&self.root);
                    spawn_blocking(move || {
                        Ok::<_, AppError>(Served::Streamed(root.open(&path)?, path))
                    })
                    .await??
                }
            }
        };

        Ok((served, freshness))
    }

    /// The watch is in place, so the feed can start vouching. Whatever was
    /// loaded before it was may already be stale with no event to say so, so
    /// it is dropped first, and every client starts over from there.
    pub fn go_live(&self) {
        self.reset(self.feed.begin());
        self.feed.go_live();
    }

    /// Drops everything, and has every client do the same. It can come in the
    /// middle of a batch.
    ///
    /// Blocking: freeing what a full cache holds takes tens of milliseconds, so
    /// most of it goes before the feed is locked. The rest goes under that
    /// lock: a batch that has begun may still have to drop what came since, and
    /// a client told to start over is not told of that batch.
    pub fn expire(&self) {
        self.drop_everything();
        self.feed.expire(|| self.drop_everything());
    }

    /// The watcher failed, so nothing will say what goes stale from here on.
    pub fn fail(&self) {
        self.reset(self.feed.fail());
    }

    /// Drop everything, under a generation already begun, and have every client
    /// do the same.
    fn reset(&self, generation: u64) {
        self.drop_everything();
        self.feed.publish_reset(generation);
    }

    fn drop_everything(&self) {
        self.dirs.clear();
        self.contents.clear();
    }

    /// The path below the root that an entry for `path` is kept under. The
    /// watcher reports nothing outside it but the root's own parent, which
    /// nothing is kept under.
    fn below<'path>(&self, path: &'path Path) -> &'path Path {
        path.strip_prefix(&self.base).unwrap_or(path)
    }

    /// A file's bytes changed but its position in the tree did not: drop its
    /// contents and the parent listing that quotes its size and timestamps.
    /// A directory's node holds its own too, which is where the served root's
    /// are answered from.
    pub fn invalidate_content(&self, path: &Path) {
        let path = self.below(path);
        self.contents.remove(path);
        self.dirs.remove(path);

        if let Some(parent) = path.parent() {
            self.dirs.remove(parent);
        }
    }

    /// The tree itself moved. Renames and directory removals relocate whole
    /// subtrees, so anything at or beneath one of `roots` has to go.
    pub fn invalidate_subtree(&self, roots: &[PathBuf]) {
        let roots: HashSet<&Path> = roots.iter().map(|root| self.below(root)).collect();

        for root in &roots {
            // The parent's times changed with its entries, and its own parent
            // lists those times.
            for listing in root.ancestors().skip(1).take(2) {
                self.dirs.remove(listing);
            }
        }

        // By ancestor rather than by root, so that a batch of many roots (a
        // checkout, an unpacked archive) costs each entry its own depth and
        // not the size of the batch.
        let stayed = |path: &Path| !path.ancestors().any(|ancestor| roots.contains(ancestor));

        self.dirs.retain(|path, _| stayed(path));
        self.contents.retain(|path, _| stayed(path));
    }
}

/// Probes and targeted invalidation the server itself never needs, but that
/// tests use to assert on cache state directly.
#[cfg(test)]
impl Store {
    /// Have a generation begin while the `nth` load from now runs, counting
    /// from one.
    ///
    /// # Panics
    ///
    /// If another test thread panicked in here.
    pub fn overtake_load(&self, nth: usize) {
        *self.overtake.lock().unwrap() = nth;
    }

    fn overtake_if_due(&self) {
        let mut overtake = self.overtake.lock().unwrap();

        if *overtake == 1 {
            self.feed.begin();
        }

        *overtake = overtake.saturating_sub(1);
    }

    /// Runs `change`, to the files, as one step that nothing else that touches
    /// the disk comes between.
    #[cfg(feature = "loom")]
    pub fn touch_disk(&self, change: impl FnOnce()) {
        self.root
            .walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        change();
    }

    /// Forget one directory's listing.
    pub fn invalidate_directory(&self, path: &Path) {
        self.dirs.remove(self.below(path));
    }

    /// Whether a directory listing is currently resident.
    pub fn has_directory(&self, path: &Path) -> bool {
        self.dirs.contains_key(self.below(path))
    }

    /// Whether a file's contents are currently resident.
    pub fn has_content(&self, path: &Path) -> bool {
        self.contents.contains_key(self.below(path))
    }
}

fn respelled<'path>(path: &'path str, asked: &str) -> Option<&'path str> {
    (path != asked).then_some(path)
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
/// the last, which is the order [`Feed::admit`] depends on: a load that began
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
        store.invalidate_content(path);
    }

    let structural: Vec<PathBuf> = structural.into_iter().collect();
    let contents = store.feed_keys(content_changes.iter());
    let structure = store.feed_keys(structural.iter());

    if !structural.is_empty() {
        store.invalidate_subtree(&structural);
    }

    let (Some(contents), Some(structure)) = (contents, structure) else {
        store.feed.publish_reset(generation);
        return;
    };

    // Whether a structural path was created or removed is decided by whether
    // it exists now, after the batch: a rename reports both of its paths, and
    // only this tells the old one from the new.
    let root = Arc::clone(&store.root);
    let structure = spawn_blocking(move || {
        structure
            .into_iter()
            .map(|key| match root.metadata(Path::new(&*key)) {
                Ok(_) => (key, Kind::Created),
                Err(_) => (key, Kind::Removed),
            })
            .collect::<Vec<_>>()
    })
    .await;

    let Ok(structure) = structure else {
        store.reset(generation);
        return;
    };

    let changes = contents
        .into_iter()
        .map(|key| (key, Kind::Modified))
        .chain(structure)
        .collect();

    store.feed.publish(generation, changes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Every endpoint's answer about what is in `dir`, or the root itself.
    async fn ask(store: &Store, endpoint: usize) -> Freshness {
        match endpoint {
            0 => store.directory_listing("dir").await.unwrap().1,
            1 => store.entry_metadata("").await.unwrap().1,
            2 => store.entry_metadata("dir/file").await.unwrap().1,
            _ => store.file_content("dir/file").await.unwrap().1,
        }
    }

    async fn entry(store: &Store, asked: &str) -> Result<(u64, Option<String>), AppError> {
        let (bytes, freshness) = store.entry_metadata(asked).await?;
        assert_eq!(freshness, Freshness::Vouched);
        let entry =
            flatbuffers::root::<crate::generated::blorg_meta_flat::DirectoryEntryMetadata>(&bytes)
                .unwrap();

        Ok((entry.size(), entry.path().map(str::to_owned)))
    }

    #[tokio::test]
    async fn an_entry_is_found_in_any_case_and_says_how_it_is_spelled() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("Média/Sub")).unwrap();
        std::fs::write(root.path().join("Média/Sub/File.txt"), b"found").unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        let spelled = "Média/Sub/File.txt";

        assert_eq!(entry(&store, spelled).await.unwrap(), (5, None));
        for asked in [
            "Média/Sub/FILE.TXT",
            "/média\\sub/file.TXT",
            "MÉDIA/SUB/File.txt",
        ] {
            let found = entry(&store, asked).await.unwrap();
            assert_eq!(found, (5, Some(spelled.to_owned())), "{asked}");
        }
        for asked in [
            "média/sub/file.tx",
            "média/su/file.txt",
            "media/sub/file.txt",
        ] {
            let missed = entry(&store, asked).await;
            assert_eq!(missed.unwrap_err(), AppError::NotFound, "{asked}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn of_names_that_differ_only_in_case_every_spelling_leads_to_the_first() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        for (path, size) in [
            ("Sub/file", 1),
            ("sub/FILE", 2),
            ("sub/file", 3),
            ("sub/x", 4),
        ] {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, vec![0; size]).unwrap();
        }

        assert_eq!(store.directory("").await.unwrap().0.entries(), 1);
        assert_eq!(entry(&store, "Sub/file").await.unwrap(), (1, None));
        for asked in ["sub/file", "sub/FILE", "SUB/File"] {
            let found = entry(&store, asked).await.unwrap();
            assert_eq!(found, (1, Some("Sub/file".to_owned())), "{asked}");
        }
        assert_eq!(
            entry(&store, "sub/x").await.unwrap_err(),
            AppError::NotFound
        );

        std::fs::remove_dir_all(root.path().join("Sub")).unwrap();
        store.invalidate_subtree(&[store.base().join("Sub")]);
        for asked in ["sub/file", "Sub/File"] {
            let found = entry(&store, asked).await.unwrap();
            assert_eq!(found, (2, Some("sub/FILE".to_owned())), "{asked}");
        }
        assert_eq!(entry(&store, "sub/x").await.unwrap(), (4, None));
    }

    #[cfg(unix)]
    #[test]
    fn a_child_is_the_first_of_all_that_its_name_can_mean() {
        let letters = ["a", "A", "b", "B", "_", "é", "É", "ß", "ı", "I", "i", "😀"];
        let mut every: Vec<String> = letters.map(str::to_owned).into();
        every.extend(
            letters
                .iter()
                .flat_map(|a| letters.map(|b| format!("{a}{b}"))),
        );

        for skipped in 0..7 {
            let mut names: Vec<_> = every.iter().skip(skipped).step_by(3).collect();
            names.sort();
            let borrowed: Vec<_> = names.iter().map(|name| name.as_str()).collect();
            let (_temp, node) = scanned(&borrowed, &[]);

            for asked in &every {
                let first = borrowed
                    .iter()
                    .find(|name| names::compare(name, asked).is_eq());
                let found = node.child(asked).map(|(name, _)| name);
                assert_eq!(found, first.copied(), "{asked}");
            }
            for name in node.children().map(|(name, _)| name) {
                assert_eq!(node.child(name).unwrap().0, name);
            }
        }
    }

    // What a load that was overtaken read is not kept, and what one that was
    // not is: asking again does not go back to the disk.
    #[tokio::test]
    async fn an_answer_is_vouched_for_and_kept_unless_its_load_was_overtaken() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"").unwrap();

        for endpoint in 0..4 {
            let store = Store::new(root.path(), Config::default()).unwrap();
            let walks = || store.root.walks.load(Ordering::Relaxed);
            store.overtake_load(1);
            assert_eq!(ask(&store, endpoint).await, Freshness::Unvouched);
            let overtaken = walks();
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
            let kept = walks();
            assert!(kept > overtaken);
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
            assert_eq!(walks(), kept);
        }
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
        for request in 1..=2 {
            let (served, _) = store.file_content("dir/file").await.unwrap();
            assert!(matches!(served, Served::Streamed(..)));
            assert!(store.has_content(&store.base().join("dir/file")));
            // Only Windows asks how the path is spelled, and only the first time.
            assert_eq!(walks(), usize::from(cfg!(windows)) + request);
        }
    }

    // The second request comes outside a runtime, where a trip to the blocking
    // pool panics.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cached_file_is_opened_without_the_blocking_pool() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"streamed").unwrap();
        let config = Config {
            max_resident_file_bytes: 4,
            ..Config::default()
        };
        let store = Store::new(root.path(), config).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(store.file_content("file")).unwrap();

        let served = futures_util::FutureExt::now_or_never(store.file_content("file"));
        let (served, _) = served.expect("no wait").unwrap();
        assert!(matches!(served, Served::Streamed(..)));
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
        store.invalidate_subtree(&roots);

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
        match load_content(&root, Path::new("status"), 16).unwrap() {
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
        let (bytes, freshness) = store.entry_metadata("dir/new.txt").await.unwrap();
        assert_eq!(freshness, Freshness::Vouched);
        store.overtake_load(1);
        let (_, freshness) = store.entry_metadata("dir/new.txt").await.unwrap();
        assert_eq!(freshness, Freshness::Unvouched);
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
        let (node, _) = store.directory("dir.").await.unwrap();
        assert_eq!(node.child("dotted").map(|(_, meta)| meta.size), Some(2));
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
        let (node, _) = store.directory("").await.unwrap();
        assert_eq!(node.child("file").map(|(_, meta)| meta.size), Some(1));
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
            let (_, meta) = node.child(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(!meta.is_dir, "{name} should be a file");
            // Each file was written with its own name as contents.
            let expected = u64::try_from(name.len()).expect("length fits");
            assert_eq!(meta.size, expected, "wrong size for {name}");
        }

        for name in ["sub", "another"] {
            let (_, meta) = node.child(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(meta.is_dir, "{name} should be a directory");
        }
    }

    #[test]
    fn absent_names_miss_rather_than_returning_a_neighbour() {
        // The search ends beside the names nearest the one asked for, and a
        // miss must not return one of them.
        let (_temp, node) = scanned(&["a.txt", "b.txt"], &[]);

        for name in ["", "a", "a.tx", "a.txtt", "c.txt", "zzz"] {
            assert!(node.child(name).is_none(), "{name:?} should not be found");
        }
    }

    #[test]
    fn a_directory_with_many_children_stays_consistent() {
        // Enough entries that the binary search does real work.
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
}
