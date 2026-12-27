use crate::error::AppError;
use crate::generated::blorg_meta_flat::{Directory, DirectoryEntryMetadata};
use crate::utils::cache::{Config, Freshness, Served, Store, handle_fs_events};
use loom::{future::block_on, thread};
use notify::event::{Event, EventKind, Flag, ModifyKind, RenameMode};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn explore(preemptions: Option<usize>, run: impl Fn() + Sync + Send + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = model.preemption_bound.or(preemptions);
    model.check(run);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    Absent,
    Uncached,
    Cached,
}

#[derive(Clone, Copy)]
enum Ask {
    File,
    Entry,
    Listing,
}

const ASKS: [Ask; 3] = [Ask::File, Ask::Entry, Ask::Listing];

const REPORTS: [fn(&Path) -> Event; 3] = [
    |file| Event::new(EventKind::Modify(ModifyKind::Any)).add_path(file.to_path_buf()),
    |file| renamed(file.parent().unwrap()),
    |_| Event::new(EventKind::Other).set_flag(Flag::Rescan),
];

fn renamed(path: &Path) -> Event {
    Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Any))).add_path(path.to_path_buf())
}

#[derive(Clone)]
struct Server {
    store: Arc<Store>,
    temporary: Arc<tempfile::TempDir>,
}

impl Server {
    fn new(before: Before, live: bool) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("served");
        std::fs::create_dir_all(root.join("dir")).unwrap();

        if before != Before::Absent {
            std::fs::write(root.join("dir/file"), b"").unwrap();
        }

        let server = Self {
            store: Arc::new(Store::new(&root, Config::default()).unwrap()),
            temporary: Arc::new(temporary),
        };

        if live {
            server.store.feed().go_live();
        }

        if before == Before::Cached {
            for ask in ASKS {
                server.ask(ask);
            }
        }

        server
    }

    fn file(&self) -> PathBuf {
        self.store.base().join("dir/file")
    }

    fn ask(&self, asked: Ask) -> (u64, Freshness) {
        let answer = block_on(async {
            Ok(match asked {
                Ask::File => {
                    let (served, freshness) = self.store.file_content("dir/file").await?;
                    let Served::Resident(node) = served else {
                        unreachable!("the file is small");
                    };
                    (node.data.len() as u64, freshness)
                }
                Ask::Entry => {
                    let (bytes, freshness) = self.store.entry_metadata("dir/file").await?;
                    let entry = flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();
                    (entry.size(), freshness)
                }
                Ask::Listing => {
                    let (bytes, freshness) = self.store.directory_listing("dir").await?;
                    let listing = flatbuffers::root::<Directory>(&bytes).unwrap();
                    let size = listing
                        .files()
                        .unwrap()
                        .iter()
                        .map(|file| file.size())
                        .sum();
                    (size, freshness)
                }
            })
        });

        answer.unwrap_or_else(|error: AppError| {
            assert_eq!(error, AppError::NotFound);
            (0, Freshness::Vouched)
        })
    }

    fn published(&self) -> u64 {
        block_on(self.store.feed().poll(0, 0)).map_or(0, |batch| batch.generation)
    }

    fn change(&self, version: usize) {
        let next = self.temporary.path().join("next");
        std::fs::write(&next, vec![b'x'; version]).unwrap();
        self.store
            .touch_disk(|| std::fs::rename(&next, self.file()).unwrap());
    }
}

fn every_order_of(report: fn(&Path) -> Event, before: Before, asks: &'static [Ask], changes: u64) {
    explore((asks.len() > 1 || changes > 1).then_some(3), move || {
        let server = Server::new(before, true);

        let requests: Vec<_> = asks
            .iter()
            .map(|&ask| {
                let server = server.clone();

                thread::spawn(move || {
                    let published = server.published();
                    let (version, freshness) = server.ask(ask);

                    assert!(
                        freshness == Freshness::Unvouched || version >= published,
                        "vouched for {version} to a client that had applied {published}"
                    );
                })
            })
            .collect();

        for version in 1..=changes {
            server.change(usize::try_from(version).unwrap());
            block_on(handle_fs_events(&[report(&server.file())], &server.store));
        }

        for request in requests {
            request.join().unwrap();
        }

        for &ask in asks {
            let (version, freshness) = server.ask(ask);
            assert!(
                freshness == Freshness::Unvouched || version == changes,
                "{version} was kept past every change"
            );
            assert_eq!(server.ask(ask), (changes, Freshness::Vouched));
        }
    });
}

#[test]
fn no_order_of_a_request_and_a_change_vouches_for_a_stale_answer() {
    for report in REPORTS {
        for before in [Before::Absent, Before::Uncached, Before::Cached] {
            for ask in [&[Ask::File], &[Ask::Entry], &[Ask::Listing]] {
                every_order_of(report, before, ask, 1);
            }
        }
    }
}

#[test]
fn no_order_of_a_request_and_two_changes_vouches_for_a_stale_answer() {
    for report in REPORTS {
        for ask in [&[Ask::File], &[Ask::Entry], &[Ask::Listing]] {
            every_order_of(report, Before::Uncached, ask, 2);
        }
    }
}

#[test]
fn no_order_of_two_requests_and_a_change_vouches_for_a_stale_answer() {
    for report in REPORTS {
        for before in [Before::Absent, Before::Uncached] {
            every_order_of(report, before, &[Ask::File, Ask::File], 1);
        }
    }
}

#[cfg(unix)]
fn found(server: &Server, asked: &str) -> (Option<(u64, String)>, Freshness) {
    match block_on(server.store.entry_metadata(asked)) {
        Ok((bytes, freshness)) => {
            let entry = flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();
            let path = entry.path().unwrap_or(asked).to_owned();
            (Some((entry.size(), path)), freshness)
        }
        Err(error) => {
            let missing = [AppError::NotFound, AppError::FolderNotFound];
            assert!(missing.contains(&error), "{error}");
            (None, Freshness::Vouched)
        }
    }
}

#[cfg(unix)]
#[test]
fn no_order_of_a_request_and_a_name_that_takes_over_vouches_for_the_wrong_one() {
    for (moved, other) in [("DIR", "DIR/file"), ("dir/FILE", "dir/FILE")] {
        for (before, comes) in [
            (Before::Uncached, true),
            (Before::Uncached, false),
            (Before::Cached, true),
            (Before::Cached, false),
        ] {
            explore(None, move || {
                let server = Server::new(Before::Uncached, true);
                let away = server.temporary.path().join("away");
                std::fs::create_dir_all(away.join(other).parent().unwrap()).unwrap();
                std::fs::write(away.join(other), b"other").unwrap();
                let (outside, inside) = (away.join(moved), server.store.base().join(moved));
                let other = Some((5, other.to_owned()));
                let own = Some((0, "dir/file".to_owned()));
                let (from, to, first, last) = if comes {
                    (outside, inside.clone(), own, other)
                } else {
                    std::fs::rename(&outside, &inside).unwrap();
                    (inside.clone(), outside, other, own)
                };

                if before == Before::Cached {
                    assert_eq!(found(&server, "Dir/File"), (first, Freshness::Vouched));
                }

                let request = {
                    let (server, last) = (server.clone(), last.clone());

                    thread::spawn(move || {
                        let published = server.published();
                        let (answer, freshness) = found(&server, "Dir/File");
                        assert!(
                            freshness == Freshness::Unvouched || published == 0 || answer == last,
                            "vouched for {answer:?} to a client that had applied {published}"
                        );
                    })
                };

                server
                    .store
                    .touch_disk(|| std::fs::rename(&from, &to).unwrap());
                block_on(handle_fs_events(&[renamed(&inside)], &server.store));
                request.join().unwrap();
                assert_eq!(found(&server, "Dir/File"), (last, Freshness::Vouched));
            });
        }
    }
}

fn every_order_of_a_request_and(watcher: fn(&Store), live: bool, generation: u64) {
    for ask in ASKS {
        explore(None, move || {
            let server = Server::new(Before::Uncached, live);

            let request = {
                let server = server.clone();

                thread::spawn(move || {
                    if let Some(batch) = block_on(server.store.feed().poll(0, 0)) {
                        assert_eq!(batch.generation, generation);
                    }

                    let published = server.published();
                    let (version, freshness) = server.ask(ask);
                    assert!(
                        freshness == Freshness::Unvouched || version >= published,
                        "vouched for {version} to a client that had applied {published}"
                    );
                })
            };

            server.change(1);
            watcher(&server.store);
            request.join().unwrap();

            let (version, freshness) = server.ask(ask);
            assert!(
                freshness == Freshness::Unvouched || version == 1,
                "{version} was kept though nothing would report that it changed"
            );
        });
    }
}

#[test]
fn no_order_of_a_request_and_the_watcher_starting_or_failing_keeps_a_stale_answer() {
    every_order_of_a_request_and(Store::go_live, false, 1);
    every_order_of_a_request_and(Store::fail, true, 0);
}

#[derive(Default)]
struct Client {
    kept: Option<u64>,
    applied: u64,
}

impl Client {
    fn catch_up(&mut self, server: &Server) {
        if server.published() == self.applied {
            return;
        }

        let feed = server.store.feed();
        let batch = block_on(feed.poll(feed.epoch(), self.applied)).unwrap();
        assert!(batch.generation > self.applied, "went back");
        self.applied = batch.generation;

        if batch.reset
            || !batch.modified.is_empty()
            || !batch.created.is_empty()
            || !batch.removed.is_empty()
        {
            self.kept = None;
        }
    }
}

fn every_order_of_an_expiry_and_a_change(
    reported: Option<fn(&Path) -> Event>,
    before: Before,
    preemptions: usize,
) {
    explore(Some(preemptions), move || {
        let server = Server::new(before, true);

        let client = {
            let server = server.clone();

            thread::spawn(move || {
                let mut client = Client::default();

                for _ in 0..2 {
                    client.catch_up(&server);
                    let (version, freshness) = server.ask(Ask::File);
                    client.kept = (freshness == Freshness::Vouched).then_some(version);
                }

                client
            })
        };
        let expiry = reported.map(|_| {
            let store = Arc::clone(&server.store);
            thread::spawn(move || store.expire())
        });

        server.change(1);

        if let Some(report) = reported {
            block_on(handle_fs_events(&[report(&server.file())], &server.store));
        } else {
            server.store.expire();
        }

        if let Some(expiry) = expiry {
            expiry.join().unwrap();
        }

        let mut client = client.join().unwrap();
        client.catch_up(&server);
        assert_ne!(client.kept, Some(0), "kept past the change and the expiry");
        assert_eq!(server.ask(Ask::File).0, 1, "still cached");
    });
}

#[test]
fn no_order_of_an_unreported_change_and_an_expiry_leaves_a_client_with_a_stale_answer() {
    for before in [Before::Uncached, Before::Cached] {
        every_order_of_an_expiry_and_a_change(None, before, 5);
    }
}

#[test]
fn no_order_of_an_expiry_and_a_batch_leaves_a_client_with_a_stale_answer() {
    for (report, preemptions) in REPORTS.into_iter().zip([5, 3, 3]) {
        every_order_of_an_expiry_and_a_change(Some(report), Before::Uncached, preemptions);
    }
}
