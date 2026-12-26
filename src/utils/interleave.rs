//! Runs a few threads through every order their steps can happen in.
//!
//! One thread runs at a time, up to its next [`step`], which names what it is
//! about to touch. Orders that only swap steps touching different things end
//! the same way, so of those one is run (sleep sets). What this explores is
//! interleavings: a relaxed access that another core sees late is not modelled.

use std::cell::RefCell;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

/// What a step touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shared {
    /// The files being served.
    Disk,
    /// One of a store's caches, or all of them. They do not tell a lookup
    /// from an insert.
    Cache(Option<usize>),
    /// The generation counter, read to stamp a load.
    Stamp,
    /// The generation counter, read to put an entry in any cache.
    Admit,
    /// The generation counter, bumped.
    Begin,
    /// The same, as polls start to be refused.
    Fail,
    /// All of these at once, but for the files.
    Expire,
    /// The newest published generation, read or moved on.
    Published { moved: bool },
}

impl Shared {
    fn commutes_with(self, other: Self) -> bool {
        if self == Self::Expire || other == Self::Expire {
            return self == Self::Disk || other == Self::Disk;
        }

        match (self, other) {
            (Self::Fail, other) | (other, Self::Fail) => {
                Self::Begin.commutes_with(other)
                    && Self::Published { moved: true }.commutes_with(other)
            }
            (Self::Begin, Self::Begin | Self::Stamp | Self::Admit)
            | (Self::Stamp | Self::Admit, Self::Begin)
            | (Self::Admit | Self::Cache(None), Self::Cache(_))
            | (Self::Cache(_), Self::Admit | Self::Cache(None))
            | (Self::Disk, Self::Disk) => false,
            (Self::Cache(Some(a)), Self::Cache(Some(b))) => a != b,
            (Self::Published { moved: a }, Self::Published { moved: b }) => !a && !b,
            _ => true,
        }
    }
}

/// Where a thread stopped.
enum Stop {
    At(Shared),
    /// Until another thread wakes it.
    Waiting(Arc<Woken>),
    Finished,
}

/// Hands one thread its turns. Most are a few hundred instructions, so both
/// sides spin for them rather than sleep.
struct Turn {
    running: AtomicBool,
    /// The run is over early: whoever waits for a turn is not getting one.
    abandoned: AtomicBool,
    at: Mutex<Stop>,
}

impl Turn {
    fn wait_until(&self, running: bool) {
        let mut spins = 0;

        while self.running.load(Ordering::Acquire) != running {
            if spins < 1000 {
                spins += 1;
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// Gives the turn up at `at`, until it is given back.
    fn stop(&self, at: Stop) {
        *self.at.lock().unwrap() = at;
        self.running.store(false, Ordering::Release);
        self.wait_until(true);
        assert!(!self.abandoned.load(Ordering::Acquire), "abandoned");
    }

    /// Lets the thread run to its next stop.
    fn give(&self) {
        self.running.store(true, Ordering::Release);
        self.wait_until(false);
    }
}

/// Ends the turn of a thread that returned or panicked.
struct Finish(Arc<Turn>);

impl Drop for Finish {
    fn drop(&mut self) {
        TURN.set(None);
        *self.0.at.lock().unwrap() = Stop::Finished;
        self.0.running.store(false, Ordering::Release);
    }
}

/// Every thread's turns, which end with the run.
struct Turns(Vec<Arc<Turn>>);

impl Drop for Turns {
    fn drop(&mut self) {
        for turn in &self.0 {
            turn.abandoned.store(true, Ordering::Release);
            turn.running.store(true, Ordering::Release);
        }
    }
}

thread_local! {
    static TURN: RefCell<Option<Arc<Turn>>> = const { RefCell::new(None) };
}

fn stop(at: Stop) {
    let turn = TURN.with_borrow(Clone::clone);

    if let Some(turn) = turn {
        turn.stop(at);
    }
}

/// The caller is about to touch `shared`. Does nothing outside [`explore`].
pub fn step(shared: Shared) {
    stop(Stop::At(shared));
}

/// Hashes the cache keys in tests. Every call on a cache hashes its key before
/// it looks at anything, so that is where the call can be held up.
#[derive(Clone)]
pub struct RandomState {
    hash: foldhash::fast::RandomState,
    cache: usize,
}

impl Default for RandomState {
    fn default() -> Self {
        thread_local! {
            static CACHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }

        // Which one it is within its store, so that a replay finds the same.
        let cache = CACHES.replace((CACHES.get() + 1) % 3);

        Self {
            hash: foldhash::fast::RandomState::default(),
            cache,
        }
    }
}

impl std::hash::BuildHasher for RandomState {
    type Hasher = <foldhash::fast::RandomState as std::hash::BuildHasher>::Hasher;

    fn build_hasher(&self) -> Self::Hasher {
        step(Shared::Cache(Some(self.cache)));
        self.hash.build_hasher()
    }
}

/// Runs `act`, which another thread cannot come between, as one step.
pub fn atomically<T>(act: impl FnOnce() -> T) -> T {
    let turn = TURN.take();
    let result = act();
    TURN.set(turn);
    result
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Drives `future`, which only the other threads can hold up.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);

    loop {
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));

        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return output;
        }

        stop(Stop::Waiting(woken));
    }
}

/// One choice of which thread goes next, and what has been tried there.
struct Choice {
    /// The threads that could go, each with what its step touches.
    ready: Vec<(usize, Shared)>,
    /// Threads whose step here leads only to orders already run.
    asleep: Vec<usize>,
    chosen: usize,
}

impl Choice {
    /// Moves on to a thread not tried yet, if there is one.
    fn next(&mut self) -> bool {
        let next = self
            .ready
            .iter()
            .map(|&(thread, _)| thread)
            .find(|thread| !self.asleep.contains(thread));

        self.chosen = next.unwrap_or(usize::MAX);
        next.is_some()
    }

    fn touches(&self, thread: usize) -> Shared {
        self.ready.iter().find(|(t, _)| *t == thread).unwrap().1
    }

    /// The threads still asleep once the chosen one has gone.
    fn still_asleep(&self) -> Vec<usize> {
        let chosen = self.touches(self.chosen);

        self.asleep
            .iter()
            .copied()
            .filter(|&thread| self.touches(thread).commutes_with(chosen))
            .collect()
    }
}

type Thread = Box<dyn FnOnce() + Send>;

/// Calls `replay` for every order, which returns the threads to run and what
/// must hold once they have. Returns how many orders there were.
pub fn explore<After: FnOnce()>(mut replay: impl FnMut() -> (Vec<Thread>, After)) -> usize {
    let mut path: Vec<Choice> = Vec::new();
    let mut orders = 0;

    loop {
        let (threads, after) = replay();

        if run(threads, &mut path) {
            orders += 1;
            after();
        }

        loop {
            let Some(choice) = path.last_mut() else {
                return orders;
            };

            choice.asleep.push(choice.chosen);

            if choice.next() {
                break;
            }

            path.pop();
        }
    }
}

/// Runs `threads` along `path`, and on from its end. `false` when that only
/// repeats an order already run.
fn run(threads: Vec<Thread>, path: &mut Vec<Choice>) -> bool {
    std::thread::scope(|scope| {
        let mut turns = Turns(Vec::new());

        for thread in threads {
            let turn = Arc::new(Turn {
                running: AtomicBool::new(true),
                abandoned: AtomicBool::new(false),
                at: Mutex::new(Stop::Finished),
            });
            turns.0.push(Arc::clone(&turn));

            scope.spawn(move || {
                let _finish = Finish(Arc::clone(&turn));
                TURN.set(Some(turn));
                thread();
            });
        }

        for turn in &turns.0 {
            turn.wait_until(false);
        }

        // What each thread's last step touched.
        let mut last = vec![Shared::Disk; turns.0.len()];
        let mut depth = 0;
        let mut repeats = false;

        loop {
            let ready: Vec<(usize, Shared)> = turns
                .0
                .iter()
                .enumerate()
                .filter_map(|(thread, turn)| match &*turn.at.lock().unwrap() {
                    Stop::At(shared) => Some((thread, *shared)),
                    // It goes on with what it was at when it had to wait.
                    Stop::Waiting(woken) if woken.0.load(Ordering::SeqCst) => {
                        Some((thread, last[thread]))
                    }
                    Stop::Waiting(_) | Stop::Finished => None,
                })
                .collect();

            if ready.is_empty() {
                assert!(
                    turns
                        .0
                        .iter()
                        .all(|turn| matches!(*turn.at.lock().unwrap(), Stop::Finished)),
                    "threads wait on each other"
                );
                return !repeats;
            }

            // The rest of a repeated order still has to run for its threads to
            // end, in any order at all.
            let (thread, touched) = if repeats {
                ready[0]
            } else if let Some(choice) = path.get(depth) {
                assert_eq!(choice.ready, ready, "a replay went another way");
                depth += 1;
                (choice.chosen, choice.touches(choice.chosen))
            } else {
                let mut choice = Choice {
                    asleep: path.last().map_or_else(Vec::new, Choice::still_asleep),
                    chosen: usize::MAX,
                    ready,
                };

                if choice.next() {
                    let turn = (choice.chosen, choice.touches(choice.chosen));
                    path.push(choice);
                    depth += 1;
                    turn
                } else {
                    repeats = true;
                    choice.ready[0]
                }
            };

            last[thread] = touched;
            turns.0[thread].give();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    // A counter that each of two threads reads and then writes back plus one.
    // Some order must lose an update, or the explorer is not trying them all.
    #[test]
    fn every_outcome_of_a_race_is_reached() {
        let totals = RefCell::new(std::collections::BTreeSet::new());

        let orders = explore(|| {
            let counter = Arc::new(AtomicU64::new(0));
            let add = |counter: Arc<AtomicU64>| {
                Box::new(move || {
                    step(Shared::Disk);
                    let read = counter.load(Ordering::SeqCst);
                    step(Shared::Disk);
                    counter.store(read + 1, Ordering::SeqCst);
                }) as Thread
            };

            let threads = vec![add(Arc::clone(&counter)), add(Arc::clone(&counter))];
            let totals = &totals;
            (threads, move || {
                totals.borrow_mut().insert(counter.load(Ordering::SeqCst));
            })
        });

        assert_eq!(totals.into_inner(), [1, 2].into());
        assert_eq!(orders, 6);
    }

    // Steps that touch different things are run in one order.
    #[test]
    fn orders_that_end_alike_are_run_once() {
        let thread = |shared| Box::new(move || step(shared)) as Thread;
        let orders = explore(|| (vec![thread(Shared::Disk), thread(Shared::Begin)], || ()));

        assert_eq!(orders, 1);
    }
}
