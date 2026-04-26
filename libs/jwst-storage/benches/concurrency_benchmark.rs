use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

// Mock types for benchmarking (would be imported from jwst-storage in real code)
mod mock {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::sync::RwLock;

    pub struct MockDatabase {
        write_count: Arc<AtomicU64>,
        read_count: Arc<AtomicU64>,
        data: Arc<RwLock<Vec<u8>>>,
    }

    impl MockDatabase {
        pub fn new() -> Self {
            Self {
                write_count: Arc::new(AtomicU64::new(0)),
                read_count: Arc::new(AtomicU64::new(0)),
                data: Arc::new(RwLock::new(vec![0u8; 1024])),
            }
        }

        pub async fn write(&self, data: Vec<u8>) {
            let mut guard = self.data.write().await;
            *guard = data;
            self.write_count.fetch_add(1, Ordering::Relaxed);
        }

        pub async fn read(&self) -> Vec<u8> {
            let guard = self.data.read().await;
            self.read_count.fetch_add(1, Ordering::Relaxed);
            guard.clone()
        }
    }
}

use mock::MockDatabase;

fn benchmark_concurrent_writes(c: &mut Criterion) {
    let mut group = c.benchmark_group("concurrent_writes");

    for num_writers in [1, 5, 10, 20, 50].iter() {
        group.bench_with_input(
            BenchmarkId::new("sqlite_wal", num_writers),
            num_writers,
            |b, &num_writers| {
                let runtime = Runtime::new().unwrap();
                let db = Arc::new(MockDatabase::new());

                b.iter(|| {
                    runtime.block_on(async {
                        let db = db.clone();
                        let mut handles = vec![];

                        for i in 0..num_writers {
                            let db = db.clone();
                            let handle = tokio::spawn(async move {
                                let data = vec![i as u8; 1024];
                                for _ in 0..10 {
                                    db.write(data.clone()).await;
                                }
                            });
                            handles.push(handle);
                        }

                        for handle in handles {
                            handle.await.unwrap();
                        }
                    });
                });
            },
        );
    }

    group.finish();
}

fn benchmark_concurrent_reads(c: &mut Criterion) {
    let mut group = c.benchmark_group("concurrent_reads");

    for num_readers in [1, 10, 50, 100, 200].iter() {
        group.bench_with_input(
            BenchmarkId::new("sqlite_wal", num_readers),
            num_readers,
            |b, &num_readers| {
                let runtime = Runtime::new().unwrap();
                let db = Arc::new(MockDatabase::new());

                b.iter(|| {
                    runtime.block_on(async {
                        let db = db.clone();
                        let mut handles = vec![];

                        for _ in 0..num_readers {
                            let db = db.clone();
                            let handle = tokio::spawn(async move {
                                for _ in 0..10 {
                                    let _ = db.read().await;
                                }
                            });
                            handles.push(handle);
                        }

                        for handle in handles {
                            handle.await.unwrap();
                        }
                    });
                });
            },
        );
    }

    group.finish();
}

fn benchmark_sharding(c: &mut Criterion) {
    let mut group = c.benchmark_group("sharding");

    // Simulate sharded vs non-sharded performance
    group.bench_function("single_database", |b| {
        let runtime = Runtime::new().unwrap();
        let db = Arc::new(MockDatabase::new());

        b.iter(|| {
            runtime.block_on(async {
                let db = db.clone();
                let mut handles = vec![];

                // Simulate 100 workspaces with operations
                for i in 0..100 {
                    let db = db.clone();
                    let handle = tokio::spawn(async move {
                        let data = vec![i as u8; 1024];
                        db.write(data).await;
                        let _ = db.read().await;
                    });
                    handles.push(handle);
                }

                for handle in handles {
                    handle.await.unwrap();
                }
            });
        });
    });

    group.bench_function("sharded_4_databases", |b| {
        let runtime = Runtime::new().unwrap();

        // Create 4 shards
        let shards: Vec<Arc<MockDatabase>> = (0..4).map(|_| Arc::new(MockDatabase::new())).collect();

        b.iter(|| {
            runtime.block_on(async {
                let mut handles = vec![];

                // Simulate 100 workspaces distributed across shards
                for i in 0..100 {
                    let shard = shards[i % 4].clone();
                    let handle = tokio::spawn(async move {
                        let data = vec![i as u8; 1024];
                        shard.write(data).await;
                        let _ = shard.read().await;
                    });
                    handles.push(handle);
                }

                for handle in handles {
                    handle.await.unwrap();
                }
            });
        });
    });

    group.finish();
}

fn benchmark_with_connection_pool(c: &mut Criterion) {
    let mut group = c.benchmark_group("connection_pooling");

    // Simulate connection pool benefits
    group.bench_function("without_pool", |b| {
        let runtime = Runtime::new().unwrap();

        b.iter(|| {
            runtime.block_on(async {
                let mut handles = vec![];

                for i in 0..50 {
                    let handle = tokio::spawn(async move {
                        // Simulate creating new connection each time
                        tokio::time::sleep(tokio::time::Duration::from_micros(100)).await;
                        let db = MockDatabase::new();
                        let data = vec![i as u8; 1024];
                        db.write(data).await;
                    });
                    handles.push(handle);
                }

                for handle in handles {
                    handle.await.unwrap();
                }
            });
        });
    });

    group.bench_function("with_pool_size_10", |b| {
        let runtime = Runtime::new().unwrap();

        // Pre-create connection pool
        let pool: Vec<Arc<MockDatabase>> = (0..10).map(|_| Arc::new(MockDatabase::new())).collect();
        let semaphore = Arc::new(Semaphore::new(10));

        b.iter(|| {
            runtime.block_on(async {
                let mut handles = vec![];

                for i in 0..50 {
                    let pool = pool.clone();
                    let sem = semaphore.clone();

                    let handle = tokio::spawn(async move {
                        let _permit = sem.acquire().await.unwrap();
                        let db = &pool[i % 10];
                        let data = vec![i as u8; 1024];
                        db.write(data).await;
                    });
                    handles.push(handle);
                }

                for handle in handles {
                    handle.await.unwrap();
                }
            });
        });
    });

    group.finish();
}

fn benchmark_wal_checkpointing(c: &mut Criterion) {
    let mut group = c.benchmark_group("wal_checkpointing");

    // Simulate WAL checkpoint impact
    group.bench_function("continuous_writes", |b| {
        let runtime = Runtime::new().unwrap();
        let db = Arc::new(MockDatabase::new());

        b.iter(|| {
            runtime.block_on(async {
                let db = db.clone();
                for i in 0..1000 {
                    let data = vec![i as u8; 1024];
                    db.write(data).await;
                }
            });
        });
    });

    group.bench_function("writes_with_checkpoint", |b| {
        let runtime = Runtime::new().unwrap();
        let db = Arc::new(MockDatabase::new());

        b.iter(|| {
            runtime.block_on(async {
                let db = db.clone();
                for i in 0..1000 {
                    let data = vec![i as u8; 1024];
                    db.write(data).await;

                    // Simulate checkpoint every 100 writes
                    if i % 100 == 0 {
                        // Small delay to simulate checkpoint
                        tokio::time::sleep(tokio::time::Duration::from_micros(10)).await;
                    }
                }
            });
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    benchmark_concurrent_writes,
    benchmark_concurrent_reads,
    benchmark_sharding,
    benchmark_with_connection_pool,
    benchmark_wal_checkpointing
);
criterion_main!(benches);
