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
//! change the watcher reported up to `G`. That holds because a generation
//! begins before its invalidations run and is published after, and a load is
//! cached only if none began while it ran - see [`Feed::admit`].
//! Changes the watcher has not reported yet
//! (it gathers them for two seconds) are not covered by anything.
//! Nor is a write through a hard link that is itself gone, or renamed, before
//! its batch is published, or through one outside the served root.
//! Some it never reports: a write through a memory mapping, and on a network
//! mount one made by another machine.
//! An answer from before one is kept until the next reset, and there is one
//! every minute, whatever the watcher does.
//!
//! # What orders it
//!
//! One lock holds all of the feed's state, so whatever happens to it happens
//! in one order that every thread agrees on. An entry goes into the cache under
//! that lock, so it is there before a generation begins, and is swept, or the
//! generation had begun, and it does not go in.
//!
//! [`Config::feed_hold`]: crate::utils::cache::Config::feed_hold

use crate::generated::blorg_meta_flat as fb;
#[cfg(test)]
use crate::utils::interleave::{Shared, atomically, step};
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use tokio::sync::watch;

/// What happened to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Modified,
    Created,
    Removed,
}

/// One path the watcher reported, under the generation that reported it.
struct Change {
    generation: u64,
    kind: Kind,
    path: Box<str>,
}

/// All that the feed knows. The changes are touched once per watcher batch and
/// once per answered poll; a request that hits the cache touches none of this.
struct State {
    /// The newest generation, whose invalidations may still be running.
    begun: u64,
    /// The newest generation whose invalidations are done; pollers wait on it.
    published: u64,
    /// Whether the watcher is running and has not reported losing events.
    /// Until it is, the feed answers nothing, because an empty batch would
    /// promise a client that nothing changed.
    live: bool,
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
    state: watch::Sender<State>,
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
        Self {
            epoch: fresh_epoch(),
            state: watch::Sender::new(State {
                begun: 0,
                published: 0,
                live: false,
                changes: VecDeque::new(),
                floor: 0,
            }),
            retained,
            hold,
        }
    }

    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[cfg(test)]
    pub fn is_live(&self) -> bool {
        self.state.borrow().live
    }

    /// The watcher is running: from here on, every change it reports is
    /// published. Called once everything from before is dropped, which a client
    /// that sees the feed answer relies on.
    pub fn go_live(&self) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        self.state.send_modify(|state| state.live = true);
    }

    /// The watcher failed, so the feed can no longer say what changed. Every
    /// poll is refused from here on, the held ones too, which sends clients
    /// back to expiring on a timer. Opens a generation as [`Self::begin`] does.
    pub fn fail(&self) -> u64 {
        #[cfg(test)]
        step(Shared::Fail);
        let mut begun = 0;
        self.state.send_modify(|state| {
            state.live = false;
            state.begun += 1;
            begun = state.begun;
        });
        begun
    }

    /// Open a generation. Called before the batch's invalidations run, so that
    /// a load started before this point is seen to have been overtaken.
    pub fn begin(&self) -> u64 {
        #[cfg(test)]
        step(Shared::Begin);
        let mut begun = 0;
        self.state.send_if_modified(|state| {
            state.begun += 1;
            begun = state.begun;
            false
        });
        begun
    }

    /// The generation a load starting now belongs to.
    pub fn current(&self) -> u64 {
        #[cfg(test)]
        step(Shared::Stamp);
        self.state.borrow().begun
    }

    /// Caches what a load begun at `generation` read, with `insert`, unless a
    /// generation has begun since. Then the invalidations of that one may
    /// already have passed it by. `insert` runs under the lock, so it must not
    /// wait or come back here.
    ///
    /// What is refused may be stale: it can answer the requests that waited
    /// for it, but no client may keep it.
    pub fn admit(&self, generation: u64, insert: impl FnOnce()) -> bool {
        #[cfg(test)]
        step(Shared::Admit);
        #[cfg(test)]
        let insert = || atomically(insert);
        let state = self.state.borrow();
        let current = state.begun == generation;

        if current {
            insert();
        }

        drop(state);
        current
    }

    /// Record what a generation changed, and wake whoever is waiting on it.
    pub fn publish(&self, generation: u64, changes: Vec<(Box<str>, Kind)>) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        self.state.send_modify(|state| {
            state
                .changes
                .extend(changes.into_iter().map(|(path, kind)| Change {
                    generation,
                    kind,
                    path,
                }));

            while state.changes.len() > self.retained {
                if let Some(evicted) = state.changes.pop_front() {
                    state.floor = state.floor.max(evicted.generation);
                }
            }

            // Everything may have expired since it began.
            state.published = state.published.max(generation);
        });
    }

    /// Runs `drop_everything` and tells every client to start over, as one step:
    /// it can come in the middle of a batch, whose own generation then has
    /// nothing left to tell a client that has heard of this one.
    pub fn expire(&self, drop_everything: impl FnOnce()) {
        #[cfg(test)]
        step(Shared::Expire);
        self.state.send_modify(|state| {
            drop_everything();
            state.begun += 1;
            state.changes.clear();
            state.floor = state.begun;
            state.published = state.begun;
        });
    }

    /// Publish a generation that tells every client to start over.
    pub fn publish_reset(&self, generation: u64) {
        #[cfg(test)]
        step(Shared::Published { moved: true });
        self.state.send_modify(|state| {
            state.changes.clear();
            state.floor = state.floor.max(generation);
            state.published = state.published.max(generation);
        });
    }

    /// Answer a poll from a client at `(epoch, since)`, holding it while there
    /// is nothing newer to say. `None` when the feed is not live.
    pub async fn poll(&self, epoch: u64, since: u64) -> Option<Batch> {
        let mut states = self.state.subscribe();
        let news = |state: &State| !state.live || epoch != self.epoch || since != state.published;
        let up_to_date = !news(&states.borrow());

        if up_to_date {
            // A timeout is the heartbeat, not an error: answer with an empty
            // batch at the same generation either way.
            let _ = tokio::time::timeout(self.hold, states.wait_for(news)).await;
        }

        let state = states.borrow();
        state.live.then(|| self.collect(&state, epoch, since))
    }

    fn collect(&self, state: &State, epoch: u64, since: u64) -> Batch {
        let generation = state.published;

        if epoch != self.epoch || since > generation || since < state.floor {
            return Batch::reset(generation);
        }

        // Newest first, so each path keeps the last thing that happened to it.
        // A change of existence outranks a modification seen after it: a
        // client that missed the create still has to hear that the path now
        // exists. Changes are appended in generation order, so the walk stops
        // at the first one the client already has.
        let mut newest: HashMap<&str, Kind> = HashMap::new();

        for change in state.changes.iter().rev() {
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

        batch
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
