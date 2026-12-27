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
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(not(all(test, feature = "loom")))]
use tokio::task::spawn_blocking;

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub metadata_bytes: u64,
    pub content_bytes: u64,
    pub max_resident_file_bytes: u64,
    /// Below the driver's 30 s receive timeout.
    pub feed_hold: std::time::Duration,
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

pub struct DirNode {
    listing: Bytes,
    own: RawMeta,
    children: Children,
}

pub struct Children {
    names: Box<str>,
    offsets: Box<[usize]>,
    metadata: Box<[RawMeta]>,
}

impl Children {
    fn of(children: &[(Box<str>, RawMeta)]) -> Self {
        let mut names = String::with_capacity(children.iter().map(|(name, _)| name.len()).sum());
        let mut offsets = Vec::with_capacity(children.len() + 1);
        offsets.push(0);

        for (name, _) in children {
            names.push_str(name);
            offsets.push(names.len());
        }

        Self {
            names: names.into_boxed_str(),
            offsets: offsets.into_boxed_slice(),
            metadata: children.iter().map(|(_, metadata)| *metadata).collect(),
        }
    }

    #[inline]
    pub const fn count(&self) -> usize {
        self.metadata.len()
    }

    #[inline]
    pub const fn names_len(&self) -> usize {
        self.names.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, RawMeta)> {
        (0..self.count()).map(|position| self.at(position))
    }

    fn at(&self, position: usize) -> (&str, RawMeta) {
        (self.name(position), self.metadata[position])
    }

    fn name(&self, position: usize) -> &str {
        &self.names[self.offsets[position]..self.offsets[position + 1]]
    }

    fn find(&self, name: &str) -> Option<(&str, RawMeta)> {
        let (mut from, mut to) = (0, self.count());

        while from < to {
            let middle = from.midpoint(to);

            match names::compare(self.name(middle), name) {
                Ordering::Less => from = middle + 1,
                Ordering::Greater => to = middle,
                Ordering::Equal => return Some(self.at(middle)),
            }
        }

        None
    }

    fn bytes(&self) -> usize {
        self.names.len() + size_of_val(&*self.offsets) + size_of_val(&*self.metadata)
    }
}

#[cfg(not(windows))]
const PARALLEL_STAT_THRESHOLD: usize = 512;

#[cfg(not(windows))]
const MIN_CHUNK: usize = 128;

#[cfg(not(windows))]
fn stat_children(entries: &[cap_std::fs::DirEntry]) -> Vec<(Box<str>, RawMeta)> {
    fn stat_one(entry: &cap_std::fs::DirEntry) -> Option<(Box<str>, RawMeta)> {
        let name = entry.file_name().into_string().ok()?;
        let metadata = entry.metadata().ok()?;

        if path::is_link(&metadata) {
            return None;
        }

        Some((name.into_boxed_str(), RawMeta::from_cap(&metadata)))
    }

    // `available_parallelism` is a syscall, and costs more than a small scan.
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
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
            .collect()
    })
}

#[cfg(not(windows))]
fn list_children(directory: &cap_std::fs::Dir) -> std::io::Result<Vec<(Box<str>, RawMeta)>> {
    let entries: Vec<cap_std::fs::DirEntry> = directory
        .entries()?
        .filter_map(std::result::Result::ok)
        .collect();

    Ok(stat_children(&entries))
}

/// Through the handle: cap-std would list a pathname rebuilt from it.
#[cfg(windows)]
fn list_children(directory: &cap_std::fs::Dir) -> std::io::Result<Vec<(Box<str>, RawMeta)>> {
    crate::utils::windows::directory::children(directory)
}

impl DirNode {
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

        let children = Children::of(&children);

        Ok(Self {
            listing: flat::listing(&children),
            own: RawMeta::from_cap(&own_metadata),
            children,
        })
    }

    #[inline]
    pub fn listing(&self) -> Bytes {
        self.listing.clone()
    }

    #[inline]
    pub const fn own(&self) -> RawMeta {
        self.own
    }

    #[inline]
    pub const fn entries(&self) -> usize {
        self.children.count()
    }

    pub fn children(&self) -> impl Iterator<Item = (&str, RawMeta)> {
        self.children.iter()
    }

    pub fn subdirectories(&self) -> impl Iterator<Item = &str> {
        self.children()
            .filter(|(_, meta)| meta.is_dir)
            .map(|(name, _)| name)
    }

    pub fn child(&self, name: &str) -> Option<(&str, RawMeta)> {
        self.children.find(name)
    }
}

pub struct FileNode {
    pub data: Bytes,
    pub representation: crate::utils::http::Representation,
}

enum Miss {
    Failed(AppError),
    Elsewhere(PathBuf),
}

impl<E: Into<AppError>> From<E> for Miss {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Vouched,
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

#[derive(Clone)]
pub enum Content {
    Resident(Arc<FileNode>),
    Streamed,
}

pub enum Served {
    Resident(Arc<FileNode>),
    Streamed(std::fs::File, PathBuf),
}

type Cache<V> = sync::Cache<PathBuf, V, Weight, RandomState>;

trait Weigh {
    fn bytes(&self) -> usize;
}

impl Weigh for Arc<DirNode> {
    fn bytes(&self) -> usize {
        self.listing.len() + self.children.bytes()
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
    const FIXED: usize = 400;
}

impl<V: Weigh> quick_cache::Weighter<PathBuf, V> for Weight {
    fn weight(&self, path: &PathBuf, value: &V) -> u64 {
        u64::try_from(path.as_os_str().len() + value.bytes() + Self::FIXED).unwrap_or(u64::MAX)
    }
}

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
    #[cfg(test)]
    overtake: std::sync::Mutex<usize>,
}

/// Few: a listing has to fit in one shard.
const DIRECTORY_SHARDS: usize = 4;

const CONTENT_SHARDS: usize = 16;

const SUBTREE_BATCH: usize = 32;

impl Store {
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
            let _ = vacant.insert(entry.clone());
        });

        Ok((entry, Some(rest), Freshness::of(admitted)))
    }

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

    async fn directory(&self, key: &str) -> Result<(Arc<DirNode>, Freshness), AppError> {
        let (_, node, _, freshness) = self
            .named(&self.dirs, key, |root, path| {
                Ok((Arc::new(DirNode::scan(&root.open_dir(path)?)?), ()))
            })
            .await?;

        Ok((node, freshness))
    }

    fn feed_keys<'a>(&self, paths: impl Iterator<Item = &'a PathBuf>) -> Option<Vec<Box<str>>> {
        paths
            .map(|path| path::key_of(&self.base, path).map(String::into_boxed_str))
            .collect()
    }

    pub async fn directory_listing(&self, raw: &str) -> Result<(Bytes, Freshness), AppError> {
        let key = path::normalize(raw)?;
        let (node, freshness) = self.directory(&key).await?;

        Ok((node.listing(), freshness))
    }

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

        'walk: while !depth.is_empty() {
            let mut children = Vec::new();

            for (parent, (dir_key, node)) in levels[depth.clone()].iter().enumerate() {
                let parent = u32::try_from(depth.start + parent).map_err(|_| AppError::Internal)?;

                for (subdirectory, name) in node.subdirectories().enumerate() {
                    let mut child_key = dir_key.clone();
                    path::push(&mut child_key, name);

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

    async fn subtree_child(&self, key: &str) -> Option<Arc<DirNode>> {
        let _permit = self.subtree_lookups.acquire().await.ok()?;
        let (node, freshness) = self.directory(key).await.ok()?;

        (freshness == Freshness::Vouched).then_some(node)
    }

    pub async fn entry_metadata(&self, raw: &str) -> Result<(Bytes, Freshness), AppError> {
        let key = path::normalize(raw)?;

        if key.is_empty() {
            let (node, freshness) = self.directory(&key).await?;
            return Ok((flat::entry(&node.own(), None), freshness));
        }

        let (parent, name) = key.rsplit_once('/').unwrap_or(("", &key));

        if let Some(node) = self.dirs.get(Path::new(parent))
            && let Some((listed, meta)) = node.child(name)
            && listed == name
        {
            return Ok((flat::entry(&meta, None), Freshness::Vouched));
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

    /// Dropped first: no event reports a change made before the watch.
    pub fn go_live(&self) {
        self.reset(self.feed.begin());
        self.feed.go_live();
    }

    /// Most is freed before the feed is locked: a full cache takes tens of
    /// milliseconds.
    pub fn expire(&self) {
        self.drop_everything();
        self.feed.expire(|| self.drop_everything());
    }

    pub fn fail(&self) {
        self.reset(self.feed.fail());
    }

    fn reset(&self, generation: u64) {
        self.drop_everything();
        self.feed.publish_reset(generation);
    }

    fn drop_everything(&self) {
        self.dirs.clear();
        self.contents.clear();
    }

    fn below<'path>(&self, path: &'path Path) -> &'path Path {
        path.strip_prefix(&self.base).unwrap_or(path)
    }

    pub fn invalidate_content(&self, path: &Path) {
        let path = self.below(path);
        self.contents.remove(path);
        self.dirs.remove(path);

        if let Some(parent) = path.parent() {
            self.dirs.remove(parent);
        }
    }

    pub fn invalidate_subtree(&self, roots: &[PathBuf]) {
        let roots: HashSet<&Path> = roots.iter().map(|root| self.below(root)).collect();

        for root in &roots {
            // The parent's times changed too, and its own parent lists them.
            for listing in root.ancestors().skip(1).take(2) {
                self.dirs.remove(listing);
            }
        }

        let stayed = |path: &Path| !path.ancestors().any(|ancestor| roots.contains(ancestor));

        self.dirs.retain(|path, _| stayed(path));
        self.contents.retain(|path, _| stayed(path));
    }
}

#[cfg(test)]
impl Store {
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

    #[cfg(feature = "loom")]
    pub fn touch_disk(&self, change: impl FnOnce()) {
        self.root
            .walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        change();
    }

    pub fn invalidate_directory(&self, path: &Path) {
        self.dirs.remove(self.below(path));
    }

    pub fn has_directory(&self, path: &Path) -> bool {
        self.dirs.contains_key(self.below(path))
    }

    pub fn has_content(&self, path: &Path) -> bool {
        self.contents.contains_key(self.below(path))
    }
}

fn respelled<'path>(path: &'path str, asked: &str) -> Option<&'path str> {
    (path != asked).then_some(path)
}

/// Metadata from the handle: the path could change between the two.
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

    // What was read, not what the metadata said: the file may have grown.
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
            EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(ModifyKind::Name(_)) => {
                structural.extend(event.paths.iter().cloned());
            }

            // Windows reports an in-place write as `Any`.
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

    // By what exists now: a rename reports both of its paths.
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
        for (asked, missing) in [
            ("média/sub/file.tx", AppError::NotFound),
            ("média/su/file.txt", AppError::FolderNotFound),
            ("media/sub/file.txt", AppError::FolderNotFound),
        ] {
            let missed = entry(&store, asked).await;
            assert_eq!(missed.unwrap_err(), missing, "{asked}");
        }
    }

    #[tokio::test]
    async fn an_entry_whose_directory_is_cached_needs_none_above_it() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("a/b")).unwrap();
        std::fs::write(root.path().join("a/b/file"), b"found").unwrap();
        let store = Store::new(root.path(), Config::default()).unwrap();
        store.directory("a/b").await.unwrap();
        let walks = store.root.walks.load(Ordering::Relaxed);

        assert_eq!(entry(&store, "a/b/file").await.unwrap(), (5, None));
        assert_eq!(store.root.walks.load(Ordering::Relaxed), walks);
        assert!(!store.has_directory(&store.base().join("a")));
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

    #[tokio::test]
    async fn an_answer_is_vouched_for_and_kept_unless_its_load_was_overtaken() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("dir/file"), b"").unwrap();

        for endpoint in 0..4 {
            let store = Store::new(root.path(), Config::default()).unwrap();
            let walks = || store.root.walks.load(Ordering::Relaxed);
            store.overtake_load(if endpoint == 2 { 2 } else { 1 });
            assert_eq!(ask(&store, endpoint).await, Freshness::Unvouched);
            let overtaken = walks();
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
            let kept = walks();
            assert!(kept > overtaken);
            assert_eq!(ask(&store, endpoint).await, Freshness::Vouched);
            assert_eq!(walks(), kept);
        }
    }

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
            assert_eq!(walks(), usize::from(cfg!(windows)) + request);
        }
    }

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
        let (_temp, node) = scanned(&["a.txt", "b.txt"], &[]);

        for name in ["", "a", "a.tx", "a.txtt", "c.txt", "zzz"] {
            assert!(node.child(name).is_none(), "{name:?} should not be found");
        }
    }

    #[test]
    fn a_directory_with_many_children_stays_consistent() {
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

        match scan(&file) {
            Err(error) => assert_eq!(error, AppError::NotFound),
            Ok(_) => panic!("scanning a plain file should not produce a listing"),
        }
    }
}
