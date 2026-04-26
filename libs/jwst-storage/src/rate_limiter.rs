use std::{num::NonZeroU32, sync::Arc};

use governor::{
    clock::{QuantaClock, QuantaInstant},
    middleware::NoOpMiddleware,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use tokio::sync::{OwnedSemaphorePermit, RwLock, RwLockReadGuard, RwLockWriteGuard, Semaphore};
use url::Url;

pub enum BucketLocker<'a> {
    Semaphore(OwnedSemaphorePermit),
    ReadLock(RwLockReadGuard<'a, ()>),
    WriteLock(RwLockWriteGuard<'a, ()>),
}

enum BucketLock {
    Semaphore(Arc<Semaphore>),
    RwLock(Arc<RwLock<()>>),
}

pub struct Bucket {
    bucket: Arc<RateLimiter<NotKeyed, InMemoryState, QuantaClock, NoOpMiddleware<QuantaInstant>>>,
    lock: BucketLock,
}

impl Bucket {
    fn new(bucket_size: u32, semaphore_size: usize) -> Self {
        let bucket_size = NonZeroU32::new(bucket_size).unwrap_or(unsafe { NonZeroU32::new_unchecked(1) });

        Self {
            bucket: Arc::new(RateLimiter::direct(
                Quota::per_second(bucket_size).allow_burst(bucket_size),
            )),
            lock: if semaphore_size > 1 {
                BucketLock::Semaphore(Arc::new(Semaphore::new(semaphore_size)))
            } else {
                // use for sqlite
                BucketLock::RwLock(Arc::default())
            },
        }
    }

    pub async fn read(&self) -> BucketLocker<'_> {
        self.bucket.until_ready().await;
        match &self.lock {
            BucketLock::RwLock(lock) => BucketLocker::ReadLock(lock.read().await),
            BucketLock::Semaphore(semaphore) => {
                BucketLocker::Semaphore(semaphore.clone().acquire_owned().await.unwrap())
            }
        }
    }

    pub async fn write(&self) -> BucketLocker<'_> {
        self.bucket.until_ready().await;
        match &self.lock {
            BucketLock::RwLock(lock) => BucketLocker::WriteLock(lock.write().await),
            BucketLock::Semaphore(semaphore) => {
                BucketLocker::Semaphore(semaphore.clone().acquire_owned().await.unwrap())
            }
        }
    }

    #[inline]
    pub fn serializes_writes(&self) -> bool {
        matches!(self.lock, BucketLock::RwLock(_))
    }
}

#[inline]
pub fn is_sqlite(database: &str) -> bool {
    Url::parse(database).map(|u| u.scheme() == "sqlite").unwrap_or(false)
}

#[inline]
pub fn is_in_memory_sqlite(database: &str) -> bool {
    is_sqlite(database) && (database.contains(":memory:") || database.contains("mode=memory"))
}

#[inline]
pub fn get_bucket(database: &str) -> Arc<Bucket> {
    let single_thread = is_sqlite(database);
    let bucket_size = if is_in_memory_sqlite(database) {
        // In-memory SQLite is used by tests and benchmarks; keep the single-writer
        // safety model without throttling it like durable file-backed SQLite.
        100
    } else if single_thread {
        10
    } else {
        25
    };

    // sqlite only support 1 writer at a time
    // we use semaphore to limit the number of concurrent writers
    Arc::new(Bucket::new(bucket_size, if single_thread { 1 } else { 5 }))
}

#[cfg(test)]
mod tests {
    use super::{get_bucket, is_in_memory_sqlite, is_sqlite};

    #[test]
    fn sqlite_detection_distinguishes_in_memory_urls() {
        assert!(is_sqlite("sqlite::memory:"));
        assert!(is_in_memory_sqlite("sqlite::memory:"));
        assert!(is_in_memory_sqlite("sqlite://file.db?mode=memory&cache=shared"));
        assert!(!is_in_memory_sqlite("sqlite://tmp/file.db"));
        assert!(!is_sqlite("postgresql://localhost/db"));
    }

    #[test]
    fn in_memory_sqlite_uses_single_writer_bucket() {
        let bucket = get_bucket("sqlite::memory:");
        assert!(bucket.serializes_writes());
    }
}
