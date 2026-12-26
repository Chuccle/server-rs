//! The change feed: what the filesystem watcher saw change, numbered, so a
//! client that caches this server's answers can drop exactly what moved
//! instead of expiring everything on a timer.
//!
//! # Contract
//!
//! Every batch of watcher events is one *generation*. A client asks
//! `GET /get_changes?epoch=E&since=G` and gets back, as a `ChangeBatch`, every
//! path that changed after generation `G`, the generation that brings it up
//! to date, and this process's epoch. When it is already up to date the
//! request is held until something changes or [`Config::feed_hold`] passes,
//! whichever is first; an empty batch is the heartbeat.
//!
//! Each path is reported once, under what last happened to it: `created` or
//! `removed` if its existence changed - decided by whether it exists once the
//! batch is in, so a rename reports its old path removed and its new one
//! created - and otherwise `modified`, for bytes or metadata changed in place.
//!
//! `reset` is the answer whenever a precise one is impossible: a different
//! epoch (the server restarted, so nothing the client holds is anchored to
//! anything), a generation older than what is still retained, a watcher that
//! reported it lost events, or a file written through one of several hard
//! links, whose other names are not known. A client must then drop everything
//! it cached and start again from the batch's generation.
//!
//! # What a client may conclude
//!
//! Only that an answer read after it applied generation `G` reflects every
//! change the watcher reported up to `G`. That holds because the cache tier
//! bumps [`Feed::begin`] before it invalidates anything and publishes after,
//! and refuses to vouch for a load that a bump overtook - see
//! [`Feed::vouch`]. Changes the watcher has not reported yet
//! (it gathers them for two seconds) are not covered by anything.
//! Nor is a write through a hard link that is itself gone, or renamed, before
//! its batch is published, or through one outside the served root.
//! Some it never reports: a write through a memory mapping, and on a network
//! mount one made by another machine. An answer from before one is kept until
//! it expires.
//!
//! # What orders it
//!
//! One task, the watcher's, begins generations and publishes them, one at a
//! time and in order. Everything a request is promised rests on three edges:
//!
//! - A load that notes generation `G` reads the disk as `G` found it, or
//!   newer: [`Feed::current`] acquires what [`Feed::begin`] releases.
//! - An entry vouched for is seen by the invalidations of every later
//!   generation: [`Feed::begin`] acquires what [`Feed::vouch`] releases.
//! - A client told of `G` asks after everything `G` dropped is gone: a poll
//!   takes `published`'s lock, or acquires `live`, after the watcher's task
//!   has let go of it.
//!
//! None compares two different atomics, so none needs `SeqCst`. The counter
//! only goes up and is 64 bits wide, so an equal value is the same generation.
//!
//! [`Config::feed_hold`]: crate::utils::cache::Config::feed_hold

use crate::generated::blorg_meta_flat as fb;
#[cfg(test)]
use crate::utils::interleave::{Shared, step};
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
#[cfg(not(all(test, weak_memory)))]
use std::sync::atomic::{AtomicBool, AtomicU64};

#[cfg(all(test, weak_memory))]
use loom::sync::atomic::{AtomicBool, AtomicU64};

/// What happened to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Modified,
    Created,
    Removed,
}

/// The generation a load began at, and whether what it read has been vouched
/// for since; see [`Feed::vouch`].
pub struct Stamp {
    pub generation: u64,
    vouched: AtomicBool,
}

impl From<u64> for Stamp {
    fn from(generation: u64) -> Self {
        Self {
            generation,
            vouched: AtomicBool::new(false),
        }
    }
}

/// One path the watcher reported, under the generation that reported it.
struct Change {
    generation: u64,
    kind: Kind,
    path: Box<str>,
}

/// The retained history. Everything behind one lock: it is touched once per
/// watcher batch and once per answered poll, never on the request hot path.
/// [`Feed::published`] moves on under it too, so that a poll finds every
/// change up to the generation it answers with, and none after.
struct History {
    changes: VecDeque<Change>,
    /// The newest generation that has lost a change to the retention bound,
    /// or been reset outright. A client behind it cannot be told precisely
    /// what it missed.
    floor: u64,
}

pub struct Feed {
    /// Identifies this process. Generations restart with it, so a client
    /// holding another epoch's generation has nothing to compare against.
    epoch: u64,
    /// Bumped by [`Self::begin`] before a batch's invalidations run. The cache
    /// tier stamps every load with it; this is what lets a load notice it was
    /// overtaken.
    begun: AtomicU64,
    /// Whether the watcher is running and has not reported losing events.
    /// Until it is, the feed answers nothing, because an empty batch would
    /// promise a client that nothing changed.
    live: AtomicBool,
    history: std::sync::Mutex<History>,
    /// The newest published generation; pollers wait on it.
    published: tokio::sync::watch::Sender<u64>,
    retained: usize,
    hold: std::time::Duration,
}

/// What a poll is answered with.
pub struct Batch {
    pub generation: u64,
    pub reset: bool,
    pub modified: Vec<Box<str>>,
    pub created: Vec<Box<str>>,
    pub removed: Vec<Box<str>>,
}

impl Feed {
    pub fn new(retained: usize, hold: std::time::Duration) -> Self {
        let (published, _) = tokio::sync::watch::channel(0);

        Self {
            epoch: fresh_epoch(),
            begun: AtomicU64::new(0),
            live: AtomicBool::new(false),
            history: std::sync::Mutex::new(History {
                changes: VecDeque::new(),
                floor: 0,
            }),
            published,
            retained,
            hold,
        }
    }

    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[inline]
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    /// The watcher is running: from here on, every change it reports is
    /// published. Called once everything from before is dropped, which a client
    /// that sees the feed answer relies on.
    pub fn go_live(&self) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        self.live.store(true, Ordering::Release);
    }

    /// The watcher failed, so the feed can no longer vouch for anything. Every
    /// later poll is refused, which sends clients back to expiring on a timer,
    /// and so are the held ones once the reset that follows wakes them.
    pub fn fail(&self) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        self.live.store(false, Ordering::Relaxed);
    }

    /// Open a generation. Called before the batch's invalidations run, so that
    /// a load started before this point is seen to have been overtaken.
    pub fn begin(&self) -> u64 {
        #[cfg(test)]
        step(Shared::Begin);
        self.begun.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// The generation a load starting now is stamped with.
    #[inline]
    pub fn current(&self) -> u64 {
        #[cfg(test)]
        step(Shared::Stamp);
        self.begun.load(Ordering::Acquire)
    }

    /// Whether an entry already in the cache may be handed out as current.
    ///
    /// If no generation began since its load did, any that begins later
    /// invalidates after it begins - so after this check, and after the insert
    /// before it - and will remove the entry if it changed. Once vouched, an
    /// entry stays vouched: that no generation had begun is a fact about the
    /// entry, not about who asks or when, so the flag that records it orders
    /// nothing.
    ///
    /// The counter is exchanged for itself rather than loaded. A load can miss
    /// a bump that in turn misses the insert, and the stale entry stays. Two
    /// writes to one counter come one after the other: a bump after this one
    /// reads what it wrote and so sees the insert, and one before it makes the
    /// exchange fail.
    #[inline]
    pub fn vouch(&self, stamp: &Stamp) -> bool {
        if stamp.vouched.load(Ordering::Relaxed) {
            return true;
        }

        #[cfg(test)]
        step(Shared::Vouch);
        let current = self
            .begun
            .compare_exchange(
                stamp.generation,
                stamp.generation,
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_ok();

        if current {
            stamp.vouched.store(true, Ordering::Relaxed);
        }

        current
    }

    /// Record what a generation changed, then wake whoever is waiting on it.
    pub fn publish(&self, generation: u64, changes: Vec<(Box<str>, Kind)>) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        let mut history = self.lock();

        for (path, kind) in changes {
            history.changes.push_back(Change {
                generation,
                kind,
                path,
            });
        }

        while history.changes.len() > self.retained {
            if let Some(evicted) = history.changes.pop_front() {
                history.floor = history.floor.max(evicted.generation);
            }
        }

        self.published.send_replace(generation);
        drop(history);
    }

    /// Publish a generation that tells every client to start over.
    pub fn publish_reset(&self, generation: u64) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        let mut history = self.lock();
        history.changes.clear();
        history.floor = generation;
        self.published.send_replace(generation);
        drop(history);
    }

    /// Answer a poll from a client at `(epoch, since)`, holding it while there
    /// is nothing newer to say. `None` when the feed is not live.
    pub async fn poll(&self, epoch: u64, since: u64) -> Option<Batch> {
        if !self.is_live() {
            return None;
        }

        let mut published = self.published.subscribe();

        if epoch == self.epoch && since == *published.borrow_and_update() {
            // A timeout is the heartbeat, not an error: answer with an empty
            // batch at the same generation either way.
            let _ = tokio::time::timeout(self.hold, published.changed()).await;
        }

        if !self.is_live() {
            return None;
        }

        Some(self.collect(epoch, since))
    }

    fn collect(&self, epoch: u64, since: u64) -> Batch {
        let history = self.lock();
        let generation = *self.published.borrow();

        if epoch != self.epoch || since > generation || since < history.floor {
            drop(history);
            return Batch::reset(generation);
        }

        // Newest first, so each path keeps the last thing that happened to it.
        // A change of existence outranks a modification seen after it: a
        // client that missed the create still has to hear that the path now
        // exists. Changes are appended in generation order, so the walk stops
        // at the first one the client already has.
        let mut newest: HashMap<&str, Kind> = HashMap::new();

        for change in history.changes.iter().rev() {
            if change.generation <= since {
                break;
            }

            newest
                .entry(&change.path)
                .and_modify(|kind| {
                    if *kind == Kind::Modified {
                        *kind = change.kind;
                    }
                })
                .or_insert(change.kind);
        }

        let mut batch = Batch::empty(generation);

        for (path, kind) in newest {
            let list = match kind {
                Kind::Modified => &mut batch.modified,
                Kind::Created => &mut batch.created,
                Kind::Removed => &mut batch.removed,
            };

            list.push(path.into());
        }

        drop(history);
        batch
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, History> {
        // A panic while holding this lock leaves the history at worst short of
        // a batch, and every client would then miss it silently. Refusing to
        // serve from it would be safer still, but a poisoned lock here means a
        // panic in code that only pushes and pops, so recover the guard.
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Batch {
    const fn empty(generation: u64) -> Self {
        Self {
            generation,
            reset: false,
            modified: Vec::new(),
            created: Vec::new(),
            removed: Vec::new(),
        }
    }

    const fn reset(generation: u64) -> Self {
        let mut batch = Self::empty(generation);
        batch.reset = true;
        batch
    }

    /// Encode as the `ChangeBatch` the schema defines.
    pub fn encode(&self, epoch: u64) -> Bytes {
        let paths = || {
            self.modified
                .iter()
                .chain(&self.created)
                .chain(&self.removed)
        };
        let mut builder = flatbuffers::FlatBufferBuilder::with_capacity(
            128 + paths().map(|path| path.len() + 8).sum::<usize>(),
        );

        let mut strings = |paths: &[Box<str>]| {
            let offsets: Vec<_> = paths
                .iter()
                .map(|path| builder.create_string(path))
                .collect();
            offsets
        };

        let modified = strings(&self.modified);
        let created = strings(&self.created);
        let removed = strings(&self.removed);

        let modified = builder.create_vector(&modified);
        let created = builder.create_vector(&created);
        let removed = builder.create_vector(&removed);

        let batch = fb::ChangeBatch::create(
            &mut builder,
            &fb::ChangeBatchArgs {
                epoch,
                generation: self.generation,
                reset: self.reset,
                modified: Some(modified),
                created: Some(created),
                removed: Some(removed),
            },
        );

        builder.finish(batch, None);

        Bytes::copy_from_slice(builder.finished_data())
    }
}

/// An epoch no earlier process is likely to have used: the start time in
/// nanoseconds, mixed with the process id so two servers started in the same
/// instant on different hosts behind one name still differ. Never zero, which
/// a client sends when it has no epoch yet.
fn fresh_epoch() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        });

    (nanos ^ u64::from(std::process::id()).rotate_left(32)) | 1
}

/// Every way weak memory allows requests and what overtakes them to run, on the
/// real feed and explored by loom. `utils::interleave` tries the real cache's
/// orders one step at a time; this one lets each processor see the others'
/// writes late. rust.yml builds it with `--cfg weak_memory`.
#[cfg(all(test, weak_memory))]
mod tests {
    use super::*;
    use loom::sync::Arc;
    use loom::sync::atomic::AtomicUsize;
    use std::sync::OnceLock;

    /// No entry in the slot.
    const EMPTY: usize = usize::MAX;

    struct Entry {
        read: u64,
        stamp: Stamp,
    }

    /// What requests read and where they cache it, with no more ordering
    /// between threads than an entry handed from one to another needs. moka
    /// gives at least that.
    struct Model {
        feed: Feed,
        /// How many changes there have been, which is also the generation that
        /// reports the last of them.
        disk: AtomicU64,
        /// Every entry there has been, by the request that loaded it. loom does
        /// not see these: one is written before it goes in the slot, and read
        /// after it is found there.
        entries: [OnceLock<Entry>; 3],
        /// Which entry is cached.
        slot: AtomicUsize,
        /// The generation a client has applied, standing in for `published`,
        /// whose lock loom does not see.
        applied: AtomicU64,
    }

    impl Model {
        fn new() -> Self {
            Self {
                feed: Feed::new(1, std::time::Duration::ZERO),
                disk: AtomicU64::new(0),
                entries: [const { OnceLock::new() }; 3],
                slot: AtomicUsize::new(EMPTY),
                applied: AtomicU64::new(0),
            }
        }

        fn insert(&self, number: usize) -> &Entry {
            let generation = self.feed.current();
            let read = self.disk.load(Ordering::Relaxed);
            let entry = self.entries[number].get_or_init(|| Entry {
                read,
                stamp: Stamp::from(generation),
            });
            self.slot.store(number, Ordering::Release);

            entry
        }

        fn invalidate(&self) {
            if self.slot.load(Ordering::Acquire) != EMPTY {
                self.slot.swap(EMPTY, Ordering::AcqRel);
            }
        }

        fn cached(&self) -> Option<&Entry> {
            match self.slot.load(Ordering::Acquire) {
                EMPTY => None,
                number => self.entries[number].get(),
            }
        }

        /// `Store::load`, for a client that has applied `applied`.
        fn request(&self, number: usize, applied: u64) {
            let entry = self.cached().unwrap_or_else(|| self.insert(number));
            self.answer(entry, applied);
        }

        fn answer(&self, entry: &Entry, applied: u64) {
            if self.feed.vouch(&entry.stamp) {
                assert!(entry.read >= applied, "{} after {applied}", entry.read);
            } else {
                self.invalidate();
            }
        }

        fn follow(&self, number: usize) {
            self.request(number, self.applied.load(Ordering::Acquire));
        }

        /// A change to the disk, and `handle_fs_events` on being told of it.
        fn change(&self) {
            self.disk.fetch_add(1, Ordering::Relaxed);
            let generation = self.feed.begin();
            self.invalidate();
            self.applied.store(generation, Ordering::Release);
        }

        /// A change that is not reported, and `Store::reset` to make up for it.
        fn reset(&self) -> u64 {
            self.disk.fetch_add(1, Ordering::Relaxed);
            let generation = self.feed.begin();
            self.invalidate();
            self.feed.publish_reset(generation);
            generation
        }
    }

    /// A request against `overtake`, then one more, which finds whatever they
    /// left cached.
    fn explore(overtake: fn(&Model)) {
        loom::model(move || {
            let model = Arc::new(Model::new());
            let asking = Arc::clone(&model);
            let ask = loom::thread::spawn(move || asking.follow(0));

            overtake(&model);
            ask.join().unwrap();

            model.follow(1);
        });
    }

    #[test]
    fn no_reordering_keeps_an_answer_a_change_made_stale() {
        explore(Model::change);
    }

    #[test]
    fn nor_one_that_two_changes_made_stale() {
        explore(|model| {
            model.change();
            model.change();
        });
    }

    #[test]
    fn nor_one_that_another_request_had_vouched_for() {
        loom::model(|| {
            let model = Arc::new(Model::new());
            let (loading, sharing) = (Arc::clone(&model), Arc::clone(&model));

            let load = loom::thread::spawn(move || loading.request(0, 0));
            let share = loom::thread::spawn(move || {
                let applied = sharing.applied.load(Ordering::Acquire);

                if let Some(entry) = sharing.cached() {
                    sharing.answer(entry, applied);
                }
            });

            model.change();

            load.join().unwrap();
            share.join().unwrap();
        });
    }

    // Two loads at once have too many orders to try them all, so this tries
    // those with at most three switches away from a thread that could go on.
    #[test]
    fn nor_one_that_two_requests_loaded() {
        let mut bounded = loom::model::Builder::new();
        bounded.preemption_bound = Some(3);
        bounded.check(|| {
            let model = Arc::new(Model::new());
            let threads = [0, 1].map(|number| {
                let model = Arc::clone(&model);
                loom::thread::spawn(move || model.follow(number))
            });

            model.change();

            for thread in threads {
                thread.join().unwrap();
            }

            model.follow(2);
        });
    }

    #[test]
    fn a_client_that_finds_the_feed_live_is_given_nothing_from_before() {
        loom::model(|| {
            let model = Arc::new(Model::new());
            model.request(0, 0);
            let asking = Arc::clone(&model);
            let ask = loom::thread::spawn(move || {
                if asking.feed.is_live() {
                    asking.request(1, 1);
                }
            });

            model.reset();
            model.feed.go_live();

            ask.join().unwrap();
        });
    }

    #[test]
    fn a_client_woken_by_the_watcher_failing_finds_the_feed_off() {
        loom::model(|| {
            let model = Arc::new(Model::new());
            model.feed.go_live();
            let asking = Arc::clone(&model);
            let ask = loom::thread::spawn(move || {
                if asking.applied.load(Ordering::Acquire) == 1 {
                    assert!(!asking.feed.is_live());
                }
            });

            model.feed.fail();
            model.applied.store(model.reset(), Ordering::Release);

            ask.join().unwrap();
        });
    }
}
