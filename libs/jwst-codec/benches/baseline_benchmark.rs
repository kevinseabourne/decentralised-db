use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use jwst_codec::{Doc, DocOptions, Update};
use std::time::Duration;

fn benchmark_doc_creation(c: &mut Criterion) {
    c.bench_function("doc_creation", |b| {
        b.iter(|| {
            let doc = Doc::new();
            black_box(doc);
        });
    });
}

fn benchmark_text_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("text_operations");

    for size in [100, 1000, 10000].iter() {
        group.bench_with_input(BenchmarkId::new("insert", size), size, |b, &size| {
            b.iter(|| {
                let doc = Doc::new();
                let mut text = doc.get_or_create_text("benchmark").unwrap();
                let content = "x".repeat(size);
                text.insert(0, &content).unwrap();
            });
        });
    }

    group.finish();
}

fn benchmark_array_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("array_operations");

    for size in [100, 1000, 10000].iter() {
        group.bench_with_input(BenchmarkId::new("push", size), size, |b, &size| {
            b.iter(|| {
                let doc = Doc::new();
                let mut array = doc.get_or_create_array("benchmark").unwrap();
                for i in 0..size {
                    array.push(i as i32).unwrap();
                }
            });
        });
    }

    group.finish();
}

fn benchmark_map_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("map_operations");

    for size in [100, 1000, 10000].iter() {
        group.bench_with_input(BenchmarkId::new("insert", size), size, |b, &size| {
            b.iter(|| {
                let doc = Doc::new();
                let mut map = doc.get_or_create_map("benchmark").unwrap();
                for i in 0..size {
                    map.insert(format!("key_{}", i), i as i32).unwrap();
                }
            });
        });
    }

    group.finish();
}

fn benchmark_update_encoding(c: &mut Criterion) {
    let mut group = c.benchmark_group("update_encoding");

    for size in [100, 1000, 10000].iter() {
        let doc = Doc::new();
        let mut text = doc.get_or_create_text("benchmark").unwrap();
        let content = "x".repeat(*size);
        text.insert(0, &content).unwrap();

        group.bench_with_input(BenchmarkId::new("encode_v1", size), size, |b, _| {
            b.iter(|| {
                let encoded = doc.encode_update_v1().unwrap();
                black_box(encoded);
            });
        });
    }

    group.finish();
}

fn benchmark_update_decoding(c: &mut Criterion) {
    let mut group = c.benchmark_group("update_decoding");

    for size in [100, 1000, 10000].iter() {
        let doc = Doc::new();
        let mut text = doc.get_or_create_text("benchmark").unwrap();
        let content = "x".repeat(*size);
        text.insert(0, &content).unwrap();
        let encoded = doc.encode_update_v1().unwrap();

        group.bench_with_input(BenchmarkId::new("decode_v1", size), &encoded, |b, encoded| {
            b.iter(|| {
                let update = Update::decode_v1(encoded).unwrap();
                black_box(update);
            });
        });
    }

    group.finish();
}

fn benchmark_history_compaction(c: &mut Criterion) {
    use jwst_codec::history::{CompactionStrategy, HistoryCompactor};

    let mut group = c.benchmark_group("history_compaction");
    group.measurement_time(Duration::from_secs(10));

    for num_ops in [100, 1000, 10000].iter() {
        group.bench_with_input(BenchmarkId::new("compact", num_ops), num_ops, |b, &num_ops| {
            // Setup: Create a document with many operations
            let doc = Doc::new();
            let mut text = doc.get_or_create_text("benchmark").unwrap();
            for i in 0..num_ops {
                text.insert(0, &format!("op_{}", i)).unwrap();
            }

            b.iter_batched(
                || {
                    let mut compactor = HistoryCompactor::new(CompactionStrategy::default());
                    let mut doc_clone = doc.clone();
                    (compactor, doc_clone)
                },
                |(mut compactor, mut doc)| {
                    // Benchmark the compaction
                    let rt = tokio::runtime::Runtime::new().unwrap();
                    rt.block_on(async { compactor.compact(&mut doc).await.unwrap() })
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

fn benchmark_concurrent_operations(c: &mut Criterion) {
    use std::sync::Arc;
    use std::thread;

    let mut group = c.benchmark_group("concurrent_operations");
    group.measurement_time(Duration::from_secs(10));

    for num_threads in [2, 4, 8].iter() {
        group.bench_with_input(
            BenchmarkId::new("concurrent_writes", num_threads),
            num_threads,
            |b, &num_threads| {
                b.iter(|| {
                    let doc = Arc::new(Doc::new());
                    let handles: Vec<_> = (0..num_threads)
                        .map(|i| {
                            let doc_clone = doc.clone();
                            thread::spawn(move || {
                                let mut text = doc_clone.get_or_create_text(&format!("text_{}", i)).unwrap();
                                for j in 0..100 {
                                    text.insert(0, &format!("thread_{}_op_{}", i, j)).unwrap();
                                }
                            })
                        })
                        .collect();

                    for handle in handles {
                        handle.join().unwrap();
                    }
                });
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    benchmark_doc_creation,
    benchmark_text_operations,
    benchmark_array_operations,
    benchmark_map_operations,
    benchmark_update_encoding,
    benchmark_update_decoding,
    benchmark_history_compaction,
    benchmark_concurrent_operations
);

criterion_main!(benches);
