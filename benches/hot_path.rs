use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use server_rs::utils::{cache, flat, meta::RawMeta, path};
use std::hint::black_box;

const SIZES: [usize; 3] = [16, 512, 8192];

fn populated_dir(entries: usize) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");

    for index in 0..entries {
        std::fs::write(temp.path().join(format!("entry_{index:05}.dat")), b"x").expect("write");
    }

    temp
}

fn open(path: &std::path::Path) -> cap_std::fs::Dir {
    cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority()).expect("open")
}

fn bench_normalize(c: &mut Criterion) {
    let mut group = c.benchmark_group("path/normalize");

    group.bench_function("borrowed", |b| {
        b.iter(|| path::normalize(black_box("some/nested/directory/file.txt")));
    });

    group.bench_function("rewritten", |b| {
        b.iter(|| path::normalize(black_box("./some\\nested/../nested/directory//file.txt")));
    });

    group.bench_function("rejected", |b| {
        b.iter(|| path::normalize(black_box("../../../../etc/passwd")));
    });

    group.finish();
}

fn bench_child_lookup(c: &mut Criterion) {
    let mut group = c.benchmark_group("dir_node/child");

    for entries in SIZES {
        let temp = populated_dir(entries);
        let node = cache::DirNode::scan(&open(temp.path())).expect("scan");

        let hit = format!("entry_{:05}.dat", entries / 2);
        let miss = "entry_99999.dat";

        group.bench_with_input(BenchmarkId::new("hit", entries), &hit, |b, name| {
            b.iter(|| node.child(black_box(name)));
        });

        group.bench_with_input(BenchmarkId::new("miss", entries), &miss, |b, name| {
            b.iter(|| node.child(black_box(name)));
        });
    }

    group.finish();
}

fn bench_encode_entry(c: &mut Criterion) {
    let meta = RawMeta {
        size: 4096,
        created: 133_000_000_000_000_000,
        modified: 133_000_000_000_000_001,
        accessed: 133_000_000_000_000_002,
        is_dir: false,
    };

    c.bench_function("flat/entry", |b| {
        b.iter(|| flat::entry(black_box(&meta), None));
    });
}

fn bench_scan(c: &mut Criterion) {
    let mut group = c.benchmark_group("dir_node/scan");
    group.sample_size(20);

    for entries in SIZES {
        let temp = populated_dir(entries);

        group.throughput(Throughput::Elements(u64::try_from(entries).expect("fits")));
        group.bench_with_input(BenchmarkId::from_parameter(entries), &entries, |b, _| {
            b.iter(|| cache::DirNode::scan(&open(black_box(temp.path()))));
        });
    }

    group.finish();
}

fn bench_warm_store(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let mut group = c.benchmark_group("store/warm");

    for entries in SIZES {
        let temp = populated_dir(entries);
        let store = cache::Store::new(temp.path(), cache::Config::default()).expect("store");

        let target = format!("entry_{:05}.dat", entries / 2);

        runtime.block_on(async {
            store.directory_listing("").await.expect("listing");
            store.entry_metadata(&target).await.expect("entry");
        });

        group.bench_with_input(
            BenchmarkId::new("directory_listing", entries),
            &entries,
            |b, _| {
                b.to_async(&runtime)
                    .iter(|| async { store.directory_listing(black_box("")).await });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("entry_metadata", entries),
            &target,
            |b, target| {
                b.to_async(&runtime)
                    .iter(|| async { store.entry_metadata(black_box(target)).await });
            },
        );
    }

    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(temp.path().join("media/shows/one/season")).expect("directories");
    std::fs::write(temp.path().join("media/shows/one/season/file"), b"x").expect("write");
    let store = cache::Store::new(temp.path(), cache::Config::default()).expect("store");

    group.bench_function("entry_metadata/nested", |b| {
        b.to_async(&runtime).iter(|| async {
            store
                .entry_metadata(black_box("media/shows/one/season/file"))
                .await
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_normalize,
    bench_child_lookup,
    bench_encode_entry,
    bench_scan,
    bench_warm_store,
);
criterion_main!(benches);
