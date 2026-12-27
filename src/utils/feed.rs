use crate::generated::blorg_meta_flat as fb;
#[cfg(all(test, feature = "loom"))]
use crate::utils::explored::watch;
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
#[cfg(not(all(test, feature = "loom")))]
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Modified,
    Created,
    Removed,
}

struct Change {
    generation: u64,
    kind: Kind,
    path: Box<str>,
}

struct State {
    begun: u64,
    published: u64,
    /// An empty batch promises that nothing changed, so none is sent until this
    /// is set.
    live: bool,
    changes: VecDeque<Change>,
    floor: u64,
}

pub struct Feed {
    epoch: u64,
    state: watch::Sender<State>,
    retained: usize,
    hold: std::time::Duration,
}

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

    /// Only once everything loaded before is dropped.
    pub fn go_live(&self) {
        self.state.send_modify(|state| state.live = true);
    }

    pub fn fail(&self) -> u64 {
        let mut begun = 0;
        self.state.send_modify(|state| {
            state.live = false;
            state.begun += 1;
            begun = state.begun;
        });
        begun
    }

    /// Before the batch's invalidations, so that a load already running is seen
    /// to be overtaken.
    pub fn begin(&self) -> u64 {
        let mut begun = 0;
        self.state.send_if_modified(|state| {
            state.begun += 1;
            begun = state.begun;
            false
        });
        begun
    }

    pub fn current(&self) -> u64 {
        self.state.borrow().begun
    }

    /// `insert` runs under the lock: it must not wait or come back here.
    pub fn admit(&self, generation: u64, insert: impl FnOnce()) -> bool {
        let state = self.state.borrow();
        let current = state.begun == generation;

        if current {
            insert();
        }

        drop(state);
        current
    }

    pub fn publish(&self, generation: u64, changes: Vec<(Box<str>, Kind)>) {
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

            state.published = state.published.max(generation);
        });
    }

    pub fn expire(&self, drop_everything: impl FnOnce()) {
        self.state.send_modify(|state| {
            drop_everything();
            state.begun += 1;
            state.changes.clear();
            state.floor = state.begun;
            state.published = state.begun;
        });
    }

    pub fn publish_reset(&self, generation: u64) {
        self.state.send_modify(|state| {
            state.changes.clear();
            state.floor = state.floor.max(generation);
            state.published = state.published.max(generation);
        });
    }

    pub async fn poll(&self, epoch: u64, since: u64) -> Option<Batch> {
        let mut states = self.state.subscribe();
        let news = |state: &State| !state.live || epoch != self.epoch || since != state.published;
        let up_to_date = !news(&states.borrow());

        if up_to_date {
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

        // Existence outranks a later write: a client that missed the create
        // must hear of it.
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

/// Never zero: a client that has no epoch sends that.
fn fresh_epoch() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        });

    (nanos ^ u64::from(std::process::id()).rotate_left(32)) | 1
}
