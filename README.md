# server-rs

The HTTP backend that the [BlorgFS](https://github.com/Chuccle/BlorgFS) Windows filesystem driver mounts. It serves a directory tree read-only over plain HTTP. Metadata is encoded with the FlatBuffers schema from the `schemas` submodule ([Chuccle/schemas](https://github.com/Chuccle/schemas)).

BlorgFS is the package root. It pins this repository as `third_party/server-rs` and builds this server for Linux (`x86_64-unknown-linux-musl`) and Windows (`x86_64-pc-windows-gnu`) into one package with the driver. Its CI then runs the driver in a Windows guest against the packaged Linux server. A change to a route, query key or status code that the driver depends on fails there. Both repositories have to pin the same `schemas` commit; BlorgFS's CI checks that.

## Build and test (Linux)

```bash
tools/setup.sh                   # once per machine: flatc from the pinned submodule
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

- `build.rs` runs `flatc`, which must match the `flatbuffers` crate version. `tools/setup.sh` builds it from `buildtools/flatbuffers` and caches it. The script also works as the setup step of any hosted Linux environment.
- CI (`.github/workflows/rust.yml`) tests two feature sets: no default features, and `logging` (the default).
- The tests in `src/utils/ordering.rs` run requests and changes to the files in every order [loom](https://docs.rs/loom) finds for them: `TMPDIR=/dev/shm cargo test --release --features loom --lib ordering`. Each order works on files of its own, hence `/dev/shm`. The other tests do not run with that feature.
- The Windows build cross-compiles from Linux, as CI's `windows` job does: `cargo build --release --locked --target x86_64-pc-windows-gnu`. This needs mingw-w64 (Debian/Ubuntu package `gcc-mingw-w64-x86-64`).
- Containers often run as root, which ignores file permissions. `test_permission_denied` detects that and skips instead of failing.

## Running

```bash
cargo run --release -- <directory to serve>    # listens on $PORT (default 8080; anything but a port number is an error)
```

Every open, stat and directory scan goes through a handle on the served directory, so nothing outside it can be reached, even through a path that has since had an ancestor replaced by a symlink. A streamed file's headers and bytes come from the same open file. A symlink still works, absolute or not, when its target is inside the served directory. On Windows the handle stops the served directory being renamed or deleted while the server runs, and a scan in progress can stop a directory below it being renamed.

## Change feed

`GET /get_changes?epoch=E&since=G` reports every path the filesystem watcher saw change after generation `G`, as a `ChangeBatch`, and holds the request for up to 20 s while nothing has. A client that follows it can keep metadata until it is told the path changed, instead of expiring it on a timer. Each path appears once: under `created` or `removed` if whether it exists changed, so a rename reports both of its paths, and otherwise under `modified`. A batch with `reset` set means the client must drop everything: the server restarted, the client fell further behind than the server retains, or a file with more than one hard link was written, since the watcher names only one of them. The route answers 503 while the watcher is not running, after it reported an error, and always on Windows, where the watcher can lose events without reporting it, because a feed that may have missed events cannot promise that nothing changed. A watcher error also drops every cached listing and resident file.

A metadata answer the feed cannot vouch for is marked `Cache-Control: no-store`. That covers a load that a batch of changes overtook, any path that resolved through a symlink, since the watcher reports the target's path and not the one the client asked by, and for the same reason a listing with a symlink in it, which gives the size and kind of what the symlink leads to. `src/utils/feed.rs` states the contract in full.

The watcher is not told of writes through a memory mapping, of what another machine writes on a network mount, or of a filesystem mounted over a served directory.

So the watcher only makes answers go sooner. Once a minute the server drops everything it has cached and has every client do the same, whatever the watcher says.

Until a failed watch is up again, and from the start if it cannot be set up, everything is dropped every 4 s.

## Subtree listings

`GET /get_dir_info?path=P&subtree=N` answers with `P`'s listing plus, in its `descendants`, the listings of the directories beneath it, breadth first, until the next one would take the answer past `N` entries; `P`'s listing counts its entries and each one beneath it its entries plus one, and `N` is capped at 65536. A listing the change feed cannot vouch for, or with a symlink in it, is left out, with everything beneath it, so that the rest of the answer can still be cached. A descendant names its directory by position: the `subdirectory`-th entry of listing `parent`, where 0 is `P` itself. Without `subtree` the answer is the plain listing, as before.

Performance measurements are described in [BENCHMARKING.md](BENCHMARKING.md).
