use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use jwst_codec::doc::history_compaction::{CompactionStrategy, HistoryCompactor};
use jwst_codec::doc::{Doc, StateVector};

fn create_large_document(operations: usize) -> Doc {
    let mut doc = Doc::new();

    // Create a text type in the document
    let text = doc.get_or_create_text("benchmark").unwrap();

    // Perform many operations to build up history
    for i in 0..operations {
        let content = format!("Operation {}", i);
        text.insert(0, &content).unwrap();
    }

    doc
}

fn benchmark_compaction(c: &mut Criterion) {
    let mut group = c.benchmark_group("compaction");

    for size in [100, 1000, 10000].iter() {
        group.bench_with_input(BenchmarkId::new("compact_history", size), size, |b, &size| {
            b.iter_with_setup(
                || {
                    let doc = create_large_document(size);
                    let strategy = CompactionStrategy::default();
                    let compactor = HistoryCompactor::new(strategy);
                    (doc, compactor)
                },
                |(mut doc, mut compactor)| {
                    // Run async compaction in blocking context for benchmark
                    let runtime = tokio::runtime::Runtime::new().unwrap();
                    runtime.block_on(async { compactor.compact(&mut doc).await.unwrap() })
                },
            );
        });

        group.bench_with_input(BenchmarkId::new("compression_ratio", size), size, |b, &size| {
            b.iter(|| {
                let doc = create_large_document(size);
                let data = doc.encode_state_as_update_v1(&StateVector::default()).unwrap();

                let strategy = CompactionStrategy::default();
                let compactor = HistoryCompactor::new(strategy);

                // Test compression
                let compressed = compactor.compress_data(&data).unwrap();
                let ratio = 1.0 - (compressed.len() as f64 / data.len() as f64);

                black_box(ratio)
            });
        });
    }

    group.finish();
}

fn benchmark_snapshot_loading(c: &mut Criterion) {
    let mut group = c.benchmark_group("snapshot_loading");

    group.bench_function("load_with_snapshot", |b| {
        let doc = create_large_document(10000);
        let snapshot_data = doc.encode_state_as_update_v1(&StateVector::default()).unwrap();

        b.iter(|| {
            let mut new_doc = Doc::new();
            new_doc
                .apply_update_from_binary_v1(black_box(snapshot_data.clone()))
                .unwrap();
        });
    });

    group.bench_function("load_without_snapshot", |b| {
        let doc = create_large_document(10000);
        let updates = (0..100)
            .map(|i| {
                let mut d = Doc::new();
                let t = d.get_or_create_text("test").unwrap();
                t.insert(0, &format!("Update {}", i)).unwrap();
                d.encode_state_as_update_v1(&StateVector::default()).unwrap()
            })
            .collect::<Vec<_>>();

        b.iter(|| {
            let mut new_doc = Doc::new();
            for update in &updates {
                new_doc.apply_update_from_binary_v1(black_box(update.clone())).unwrap();
            }
        });
    });

    group.finish();
}

criterion_group!(benches, benchmark_compaction, benchmark_snapshot_loading);
criterion_main!(benches);
