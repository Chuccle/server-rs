//! What requests, the watcher and the timer meet at, in a form that shows loom
//! each time they do. The tests in `ordering` run the real code on these.

// Each has the shape of what it stands in for.
#![allow(
    clippy::future_not_send,
    clippy::needless_pass_by_ref_mut,
    clippy::unused_async,
    clippy::unused_self
)]

use quick_cache::{DefaultHashBuilder, Equivalent, Options, Weighter, sync as real};
use std::hash::{BuildHasher, Hash};

/// loom has no pool of threads. The work is a step of the request that
/// waits for it, which can do nothing else meanwhile.
pub async fn spawn_blocking<T>(work: impl FnOnce() -> T) -> Result<T, tokio::task::JoinError> {
    Ok(work())
}

/// The parts of `tokio::sync::watch` that the feed uses.
pub mod watch {
    use loom::sync::{RwLock, RwLockReadGuard};
    use std::sync::Arc;

    pub struct Sender<T>(Arc<RwLock<T>>);
    pub struct Receiver<T>(Arc<RwLock<T>>);

    impl<T> Sender<T> {
        pub fn new(value: T) -> Self {
            Self(Arc::new(RwLock::new(value)))
        }

        pub fn subscribe(&self) -> Receiver<T> {
            Receiver(self.0.clone())
        }

        pub fn borrow(&self) -> RwLockReadGuard<'_, T> {
            self.0.read().unwrap()
        }

        pub fn send_modify(&self, modify: impl FnOnce(&mut T)) {
            modify(&mut self.0.write().unwrap());
        }

        pub fn send_if_modified(&self, modify: impl FnOnce(&mut T) -> bool) -> bool {
            modify(&mut self.0.write().unwrap())
        }
    }

    impl<T> Receiver<T> {
        pub fn borrow(&self) -> RwLockReadGuard<'_, T> {
            self.0.read().unwrap()
        }

        /// # Panics
        ///
        /// Always: loom has no clock to end the wait by, so no test polls
        /// a feed that has nothing to say.
        pub async fn wait_for(&mut self, _: impl FnMut(&T) -> bool) {
            unreachable!("a poll was held");
        }
    }
}

/// The real cache, each call to which is one step. It has locks of its own
/// that loom does not see, so what it does inside a call is not explored.
pub struct Cache<K, V, W, B = DefaultHashBuilder> {
    step: loom::sync::Mutex<()>,
    cache: real::Cache<K, V, W, B>,
}

/// The right to load an entry, which passes to the next to wait for it when
/// dropped. That is a step too.
pub struct Vacant<'cache, K, V, W, B>
where
    K: Hash + Eq,
    V: Clone,
    W: Weighter<K, V> + Clone,
    B: BuildHasher + Clone,
{
    cache: &'cache Cache<K, V, W, B>,
    guard: Option<Guard<'cache, K, V, W, B>>,
}

type Guard<'cache, K, V, W, B> =
    real::PlaceholderGuard<'cache, K, V, W, B, real::DefaultLifecycle<K, V>>;

impl<K, V, W, B> Cache<K, V, W, B>
where
    K: Hash + Eq,
    V: Clone,
    W: Weighter<K, V> + Clone,
    B: BuildHasher + Clone,
{
    pub fn with_options(
        options: Options,
        weighter: W,
        hasher: B,
        lifecycle: real::DefaultLifecycle<K, V>,
    ) -> Self {
        Self {
            step: loom::sync::Mutex::new(()),
            cache: real::Cache::with_options(options, weighter, hasher, lifecycle),
        }
    }

    fn step<T>(&self, call: impl FnOnce(&real::Cache<K, V, W, B>) -> T) -> T {
        let _step = self.step.lock().unwrap();
        call(&self.cache)
    }

    pub async fn get_value_or_guard_async<Q>(&self, key: &Q) -> Result<V, Vacant<'_, K, V, W, B>>
    where
        Q: Hash + Equivalent<K> + ToOwned<Owned = K> + Sync + ?Sized,
    {
        let mut entry = std::pin::pin!(self.cache.get_value_or_guard_async(key));

        std::future::poll_fn(|context| self.step(|_| entry.as_mut().poll(context)))
            .await
            .map_err(|guard| Vacant {
                cache: self,
                guard: Some(guard),
            })
    }

    pub fn get<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> Option<V> {
        self.step(|cache| cache.get(key))
    }

    pub fn contains_key<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> bool {
        self.step(|cache| cache.contains_key(key))
    }

    pub fn remove<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> Option<(K, V)> {
        self.step(|cache| cache.remove(key))
    }

    pub fn retain(&self, keep: impl Fn(&K, &V) -> bool) {
        self.step(|cache| cache.retain(keep));
    }

    pub fn clear(&self) {
        self.step(real::Cache::clear);
    }
}

impl<K, V, W, B> Vacant<'_, K, V, W, B>
where
    K: Hash + Eq,
    V: Clone,
    W: Weighter<K, V> + Clone,
    B: BuildHasher + Clone,
{
    pub fn insert(mut self, value: V) -> Result<(), V> {
        let guard = self.guard.take();
        self.cache
            .step(|_| guard.map_or(Ok(()), |guard| guard.insert(value)))
    }
}

impl<K, V, W, B> Drop for Vacant<'_, K, V, W, B>
where
    K: Hash + Eq,
    V: Clone,
    W: Weighter<K, V> + Clone,
    B: BuildHasher + Clone,
{
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            self.cache.step(|_| drop(guard));
        }
    }
}
