#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    unused_imports,
    mismatched_lifetime_syntaxes
)]
mod generated {
    include!(concat!(
        env!("OUT_DIR"),
        "/metadata_flatbuffer_generated.rs"
    ));
}
pub mod error;
pub mod utils;

use error::AppError;

pub fn extract_path(uri: &axum::http::Uri) -> Result<std::borrow::Cow<'_, str>, AppError> {
    percent_encoding::percent_decode_str(query_value(uri, "path").ok_or(AppError::BadRequest)?)
        .decode_utf8()
        .map_err(|_| AppError::BadRequest)
}

fn query_value<'uri>(uri: &'uri axum::http::Uri, name: &str) -> Option<&'uri str> {
    uri.query()?
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

fn query_u64(uri: &axum::http::Uri, name: &str) -> Option<u64> {
    query_value(uri, name)?.parse().ok()
}

fn answer(body: bytes::Bytes, freshness: utils::cache::Freshness) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let mut response = body.into_response();
    mark(&mut response, freshness);
    response
}

fn mark(response: &mut axum::response::Response, freshness: utils::cache::Freshness) {
    if freshness == utils::cache::Freshness::Unvouched {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
}

pub struct AppState {
    pub store: utils::cache::Store,
}

impl AppState {
    pub fn new(base_path: &std::path::Path, config: utils::cache::Config) -> std::io::Result<Self> {
        Ok(Self {
            store: utils::cache::Store::new(base_path, config)?,
        })
    }
}

pub async fn get_dir_entry_info_handler(
    axum::extract::State(data): axum::extract::State<std::sync::Arc<AppState>>,
    uri: axum::http::Uri,
) -> Result<axum::response::Response, AppError> {
    let path = extract_path(&uri)?;
    log::debug!("[FILE INFO] Handling request for: {path}");

    let (encoded, freshness) = data.store.entry_metadata(&path).await?;

    Ok(answer(encoded, freshness))
}

const SUBTREE_MAX_ENTRIES: usize = 65_536;

fn subtree_budget(uri: &axum::http::Uri) -> usize {
    query_u64(uri, "subtree").map_or(0, |budget| {
        usize::try_from(budget)
            .unwrap_or(usize::MAX)
            .min(SUBTREE_MAX_ENTRIES)
    })
}

pub async fn get_dir_info_handler(
    axum::extract::State(data): axum::extract::State<std::sync::Arc<AppState>>,
    uri: axum::http::Uri,
) -> Result<axum::response::Response, AppError> {
    let path = extract_path(&uri)?;
    log::debug!("[DIR INFO] Handling request for: {path}");

    let budget = subtree_budget(&uri);

    let (encoded, freshness) = if budget == 0 {
        data.store.directory_listing(&path).await?
    } else {
        data.store.directory_subtree(&path, budget).await?
    };

    Ok(answer(encoded, freshness))
}

pub async fn get_changes_handler(
    axum::extract::State(data): axum::extract::State<std::sync::Arc<AppState>>,
    uri: axum::http::Uri,
) -> Result<axum::response::Response, AppError> {
    let epoch = query_u64(&uri, "epoch").unwrap_or(0);
    let since = query_u64(&uri, "since").unwrap_or(0);
    let feed = data.store.feed();

    let batch = feed
        .poll(epoch, since)
        .await
        .ok_or(AppError::FeedUnavailable)?;

    Ok(answer(
        batch.encode(feed.epoch()),
        utils::cache::Freshness::Unvouched,
    ))
}

pub async fn get_file_handler(
    axum::extract::State(data): axum::extract::State<std::sync::Arc<AppState>>,
    request: axum::http::Request<axum::body::Body>,
) -> Result<axum::response::Response, AppError> {
    let (request, _) = request.into_parts();
    let path = extract_path(&request.uri)?;
    log::debug!("[FILE READ] Handling request for: {path}");

    let (content, freshness) = data.store.file_content(&path).await?;

    let mut response = match content {
        utils::cache::Served::Resident(node) => {
            utils::http::resident_response(&node, &request.method, &request.headers)
        }

        // The open handle: reopening the path would bring back the traversal
        // race.
        utils::cache::Served::Streamed(file, path) => {
            utils::http::streamed_response(file, &path, &request.method, &request.headers)?
        }
    };

    mark(&mut response, freshness);

    Ok(response)
}

pub fn build_router(state: std::sync::Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route(
            "/get_dir_entry_info",
            axum::routing::get(get_dir_entry_info_handler),
        )
        .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
        .route("/get_changes", axum::routing::get(get_changes_handler))
        .route("/get_file", axum::routing::get(get_file_handler))
        .route(
            "/healthcheck",
            axum::routing::get(|| async { axum::http::StatusCode::OK }),
        )
        .with_state(state)
}

pub async fn run() -> std::io::Result<()> {
    use axum::serve::ListenerExt as _;

    #[cfg(feature = "logging")]
    utils::logging::init();

    let base = base_argument(std::env::args_os())?;
    check_base_path(&base)?;

    let port = parse_port(std::env::var_os("PORT").as_deref())?;
    let state = std::sync::Arc::new(AppState::new(&base, utils::cache::Config::default())?);

    start_fs_watcher(state.clone());

    log::info!(
        "Starting server on port {port} serving path: {}",
        state.store.base().display()
    );

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .await?
        // Without it a streamed body stalls about 40 ms on Nagle and the peer's
        // delayed ACK.
        .tap_io(|stream| {
            if let Err(e) = stream.set_nodelay(true) {
                log::warn!("Failed to set TCP_NODELAY on accepted connection: {e:?}");
            }
        });
    axum::serve(listener, app).await?;

    Ok(())
}

fn base_argument(
    mut arguments: impl Iterator<Item = std::ffi::OsString>,
) -> std::io::Result<std::path::PathBuf> {
    let program = arguments.next().unwrap_or_else(|| "server-rs".into());

    arguments
        .next()
        .map(Into::into)
        .ok_or_else(|| invalid_input(format!("Usage: {} <directory-path>", program.display())))
}

fn invalid_input(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

fn parse_port(value: Option<&std::ffi::OsStr>) -> std::io::Result<u16> {
    let Some(value) = value else {
        return Ok(8080);
    };

    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| invalid_input(format!("PORT is not a port number: {}", value.display())))
}

fn check_base_path(path: &std::path::Path) -> std::io::Result<()> {
    let kind = std::fs::symlink_metadata(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?
        .file_type();

    if kind.is_dir() {
        return Ok(());
    }

    Err(invalid_input(format!(
        "{} is {}",
        path.display(),
        if kind.is_symlink() {
            "a symlink"
        } else {
            "not a directory"
        }
    )))
}

const BATCH_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

/// A bound: the watcher is never told of some changes, such as a write through
/// a mapping.
const KEPT_FOR: std::time::Duration = std::time::Duration::from_mins(1);

/// As long as the driver keeps an answer without the feed.
const UNWATCHED_KEPT_FOR: std::time::Duration = std::time::Duration::from_secs(4);

async fn expire(state: &std::sync::Arc<AppState>, every: std::time::Duration) {
    loop {
        tokio::time::sleep(every).await;
        let state = state.clone();

        if let Err(e) = tokio::task::spawn_blocking(move || state.store.expire()).await {
            log::error!("Failed to drop what is cached: {e:?}");
        }
    }
}

/// On the canonical root, so that event paths match the cache keys. Never live
/// on Windows: `notify` stops watching without an error when
/// `ReadDirectoryChangesW` overflows.
pub fn start_fs_watcher(state: std::sync::Arc<AppState>) {
    let expired = state.clone();
    tokio::spawn(async move { expire(&expired, KEPT_FOR).await });

    tokio::spawn(async move {
        loop {
            let ended = watch(&state).await;
            log::error!("The watch ended; the change feed is off: {ended:?}");
            state.store.fail();

            let retry = tokio::time::Instant::now() + REWATCH_INTERVAL;
            let _ = tokio::time::timeout_at(retry, expire(&state, UNWATCHED_KEPT_FOR)).await;
            tokio::time::sleep_until(retry).await;
        }
    });
}

const REWATCH_INTERVAL: std::time::Duration = std::time::Duration::from_mins(1);

async fn watch(state: &AppState) -> notify::Result<()> {
    use notify::Watcher as _;

    // Unbounded: the watcher's thread must never wait for the loop, which waits
    // for it.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    let watcher = notify::RecommendedWatcher::new(
        move |event| {
            let _ = tx.send(event);
        },
        notify::Config::default()
            .with_follow_symlinks(false)
            .with_event_kinds(notify::EventKindMask::CORE),
    )?;
    let root = state.store.base().to_path_buf();
    let watcher = with_watcher(watcher, move |watcher| {
        watcher.watch(&root, notify::RecursiveMode::Recursive)
    })
    .await?;

    if cfg!(windows) {
        log::warn!("The change feed is not supported on Windows and stays off");
    } else {
        state.store.go_live();
    }

    receive_fs_events(watcher, rx, state).await
}

/// Events are not merged: a name that came and went within a window may have
/// been cached.
async fn receive_fs_events<W: notify::Watcher + Send + 'static>(
    mut watcher: W,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<notify::Result<notify::Event>>,
    state: &AppState,
) -> notify::Result<()> {
    let root = state.store.base();
    let mut rewatch = tokio::time::Instant::now() + REWATCH_INTERVAL;

    loop {
        let first = tokio::select! {
            event = rx.recv() => match event {
                Some(event) => event,
                None => return Ok(()),
            },
            () = tokio::time::sleep_until(rewatch) => {
                let root = root.to_path_buf();
                watcher = with_watcher(watcher, move |watcher| {
                    watcher.watch(&root, notify::RecursiveMode::Recursive)
                })
                .await?;
                rewatch = tokio::time::Instant::now() + REWATCH_INTERVAL;
                continue;
            }
        };
        let mut window = std::pin::pin!(tokio::time::sleep(BATCH_WINDOW));
        let mut events = std::collections::HashSet::new();
        let mut next = Some(first);

        while let Some(event) = next {
            events.insert(event?);

            // The window first, so that events that never pause cannot hold the
            // batch open.
            next = tokio::select! {
                biased;
                () = &mut window => None,
                event = rx.recv() => event,
            };
        }

        let lost = events.iter().any(notify::Event::need_rescan);
        let root = root.to_path_buf();
        watcher = with_watcher(watcher, move |watcher| {
            if lost {
                watcher.unwatch(&root)?;
                watcher.watch(&root, notify::RecursiveMode::Recursive)
            } else {
                // Waits for the watcher's thread, so the batch covers what a
                // new directory got before its watch.
                watcher.watched_paths().map(drop)
            }
        })
        .await?;

        utils::cache::handle_fs_events(&events, &state.store).await;
    }
}

async fn with_watcher<W: notify::Watcher + Send + 'static>(
    mut watcher: W,
    work: impl FnOnce(&mut W) -> notify::Result<()> + Send + 'static,
) -> notify::Result<W> {
    tokio::task::spawn_blocking(move || work(&mut watcher).map(|()| watcher))
        .await
        .unwrap_or_else(|e| Err(notify::Error::generic(&e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{self, Request},
    };
    use generated::blorg_meta_flat::{Directory, DirectoryEntryMetadata};
    use http_body_util::BodyExt;
    use std::fs::{self, File};
    use std::io::Write;
    use std::sync::Arc;
    use tower::{Service, util::ServiceExt};

    fn link_dir(target: &std::path::Path, link: &std::path::Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(target, link).unwrap();
    }

    fn link_file(target: &std::path::Path, link: &std::path::Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(target, link).unwrap();
    }

    #[tokio::test]
    async fn warm_streamed_paths_cannot_escape_through_a_replaced_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file.txt"), b"inside").unwrap();
        fs::write(outside.path().join("file.txt"), b"outside secret").unwrap();
        let state = Arc::new(
            AppState::new(
                root.path(),
                utils::cache::Config {
                    max_resident_file_bytes: 0,
                    ..utils::cache::Config::default()
                },
            )
            .unwrap(),
        );
        let app = build_router(state);
        let warm = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/get_file?path=dir/file.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(warm.status(), http::StatusCode::OK);
        assert_eq!(
            warm.into_body().collect().await.unwrap().to_bytes(),
            "inside"
        );
        fs::rename(root.path().join("dir"), root.path().join("old")).unwrap();
        link_dir(outside.path(), &root.path().join("dir"));
        for method in [http::Method::GET, http::Method::HEAD] {
            for path in [
                "dir/file.txt",
                "dir%2Ffile.txt",
                "dir/./file.txt",
                "dir%5Cfile.txt",
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method.clone())
                            .uri(format!("/get_file?path={path}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    http::StatusCode::NOT_FOUND,
                    "{method} {path}"
                );
                assert!(!response.headers().contains_key(http::header::ETAG));
                assert!(!response.headers().contains_key(http::header::LAST_MODIFIED));
            }
        }
    }

    #[tokio::test]
    async fn an_answer_does_not_tell_what_is_outside() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("file"), b"outside secret").unwrap();
        link_dir(outside.path(), &root.path().join("link"));
        let state = Arc::new(AppState::new(root.path(), utils::cache::Config::default()).unwrap());
        let app = build_router(state);
        let long = "a".repeat(300);
        for endpoint in ["get_file", "get_dir_entry_info", "get_dir_info"] {
            for path in ["", "/file", "/file/below", "/missing", &format!("/{long}")] {
                let uri = format!("/{endpoint}?path=link{path}");
                let response = app
                    .clone()
                    .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), http::StatusCode::NOT_FOUND, "{uri}");
            }
        }
    }

    #[tokio::test]
    async fn a_404_says_when_a_folder_is_what_is_missing() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("dir")).unwrap();
        fs::write(outside.path().join("file"), b"x").unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file"), b"x").unwrap();
        fs::write(root.path().join("hard"), b"x").unwrap();
        fs::hard_link(root.path().join("hard"), root.path().join("dir/hard")).unwrap();
        link_dir(outside.path(), &root.path().join("link"));
        link_dir(
            &outside.path().join("absent"),
            &root.path().join("dangling"),
        );
        let state = Arc::new(AppState::new(root.path(), utils::cache::Config::default()).unwrap());
        let app = build_router(state);

        for state in ["cold", "warm"] {
            for (path, folder) in [
                ("missing", false),
                ("dir/missing", false),
                ("link", false),
                ("dangling", false),
                ("missing/file", true),
                ("missing/dir/file", true),
                ("dir/missing/file", true),
                ("dir/file/below", true),
                ("dir/file/below/file", true),
                ("hard/below", true),
                ("link/file", true),
                ("link/missing", true),
                ("link/dir/file", true),
                ("dangling/file", true),
            ] {
                for endpoint in ["get_file", "get_dir_entry_info", "get_dir_info"] {
                    let uri = format!("/{endpoint}?path={path}");
                    let request = Request::builder().uri(&uri).body(Body::empty()).unwrap();
                    let response = app.clone().oneshot(request).await.unwrap();
                    let said = response.headers().get("x-not-found");

                    assert_eq!(response.status(), http::StatusCode::NOT_FOUND, "{uri}");
                    assert_eq!(
                        said.is_some_and(|said| said == "folder"),
                        folder,
                        "{state} {uri}"
                    );
                }
            }

            for warm in ["get_dir_info?path=&subtree=64", "get_file?path=dir/file"] {
                let request = Request::builder()
                    .uri(format!("/{warm}"))
                    .body(Body::empty());
                let response = app.clone().oneshot(request.unwrap()).await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK, "{warm}");
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_junction_stream_or_device_does_not_lead_outside() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file"), b"inside").unwrap();
        fs::write(outside.path().join("file"), b"outside secret").unwrap();
        for (link, target) in [
            ("in", root.path().join("dir")),
            ("out", outside.path().into()),
        ] {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([&root.path().join(link), &target])
                .status()
                .unwrap();
            assert!(made.success());
        }
        let state = Arc::new(AppState::new(root.path(), utils::cache::Config::default()).unwrap());
        let app = build_router(state);
        for (path, status) in [
            ("in/file", http::StatusCode::NOT_FOUND),
            ("out/file", http::StatusCode::NOT_FOUND),
            ("out/missing", http::StatusCode::NOT_FOUND),
            ("dir/file::$DATA", http::StatusCode::FORBIDDEN),
            ("C:/Windows/win.ini", http::StatusCode::FORBIDDEN),
            ("NUL", http::StatusCode::NOT_FOUND),
            ("dir/CON", http::StatusCode::NOT_FOUND),
        ] {
            let uri = format!("/get_file?path={path}");
            let response = app
                .clone()
                .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
        }
    }

    fn conditional_file_app(max_resident_file_bytes: u64) -> (tempfile::TempDir, Router) {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("file #%.txt"), b"abcdefghij").unwrap();
        File::options()
            .write(true)
            .open(root.path().join("file #%.txt"))
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000),
            ))
            .unwrap();
        let app = build_router(Arc::new(
            AppState::new(
                root.path(),
                utils::cache::Config {
                    max_resident_file_bytes,
                    ..utils::cache::Config::default()
                },
            )
            .unwrap(),
        ));
        (root, app)
    }

    async fn file_response(
        app: &Router,
        method: http::Method,
        headers: &[(http::header::HeaderName, String)],
    ) -> http::Response<Body> {
        let mut request = Request::builder()
            .uri("/get_file?path=file%20%23%25.txt")
            .method(method);
        for (name, value) in headers {
            request = request.header(name.clone(), value);
        }
        app.clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn confined_streams_keep_conditional_range_and_head_contracts() {
        let (_root, app) = conditional_file_app(0);
        let response = file_response(&app, http::Method::GET, &[]).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()[http::header::CONTENT_TYPE], "text/plain");
        let etag = response.headers()[http::header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();
        for (name, value, status) in [
            (http::header::IF_MATCH, etag.clone(), http::StatusCode::OK),
            (
                http::header::IF_MATCH,
                "\"other\"".to_owned(),
                http::StatusCode::PRECONDITION_FAILED,
            ),
            (
                http::header::IF_NONE_MATCH,
                format!("\"other\", W/{etag}"),
                http::StatusCode::NOT_MODIFIED,
            ),
            (
                http::header::IF_UNMODIFIED_SINCE,
                "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
                http::StatusCode::PRECONDITION_FAILED,
            ),
            (
                http::header::IF_MODIFIED_SINCE,
                "Mon, 21 Oct 2030 07:28:00 GMT".to_owned(),
                http::StatusCode::NOT_MODIFIED,
            ),
            (
                http::header::RANGE,
                "bytes=20-30".to_owned(),
                http::StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                http::header::RANGE,
                "bytes=oops".to_owned(),
                http::StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                http::header::RANGE,
                "bytes=0-1,4-5".to_owned(),
                http::StatusCode::RANGE_NOT_SATISFIABLE,
            ),
        ] {
            let response = file_response(&app, http::Method::GET, &[(name, value)]).await;
            assert_eq!(response.status(), status);
            response.into_body().collect().await.unwrap();
        }
        for method in [http::Method::GET, http::Method::HEAD] {
            let response = file_response(
                &app,
                method.clone(),
                &[(http::header::RANGE, "bytes=2-4".to_owned())],
            )
            .await;
            assert_eq!(response.status(), http::StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                response.headers()[http::header::CONTENT_RANGE],
                "bytes 2-4/10"
            );
            assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "3");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let expected: &[u8] = if method == http::Method::HEAD {
                b""
            } else {
                b"cde"
            };
            assert_eq!(bytes.as_ref(), expected);
        }
    }

    #[tokio::test]
    async fn resident_responses_obey_validators_ranges_and_head() {
        let (_root, app) = conditional_file_app(1024);
        let response = file_response(&app, http::Method::GET, &[]).await;
        let etag = response.headers()[http::header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "abcdefghij"
        );
        for (name, value) in [
            (http::header::IF_NONE_MATCH, etag),
            (http::header::IF_NONE_MATCH, "*".to_owned()),
            (
                http::header::IF_MODIFIED_SINCE,
                "Mon, 21 Oct 2030 07:28:00 GMT".to_owned(),
            ),
        ] {
            let response = file_response(
                &app,
                http::Method::GET,
                &[(name, value), (http::header::RANGE, "bytes=2-4".to_owned())],
            )
            .await;
            assert_eq!(response.status(), http::StatusCode::NOT_MODIFIED);
            assert!(!response.headers().contains_key(http::header::CONTENT_RANGE));
            assert!(
                response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        let response = file_response(
            &app,
            http::Method::GET,
            &[
                (http::header::IF_NONE_MATCH, "\"other\"".to_owned()),
                (
                    http::header::IF_MODIFIED_SINCE,
                    "Mon, 21 Oct 2030 07:28:00 GMT".to_owned(),
                ),
            ],
        )
        .await;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "abcdefghij"
        );
        let response = file_response(
            &app,
            http::Method::GET,
            &[(http::header::RANGE, "bytes=20-30".to_owned())],
        )
        .await;
        assert_eq!(response.status(), http::StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            response.headers()[http::header::CONTENT_RANGE],
            "bytes */10"
        );
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        for method in [http::Method::GET, http::Method::HEAD] {
            let response = file_response(
                &app,
                method.clone(),
                &[(http::header::RANGE, "bytes=2-4".to_owned())],
            )
            .await;
            assert_eq!(response.status(), http::StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                response.headers()[http::header::CONTENT_RANGE],
                "bytes 2-4/10"
            );
            assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "3");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let expected: &[u8] = if method == http::Method::HEAD {
                b""
            } else {
                b"cde"
            };
            assert_eq!(body.as_ref(), expected);
        }
    }

    #[tokio::test]
    async fn head_and_get_describe_a_file_alike() {
        let described = [
            http::header::ETAG,
            http::header::LAST_MODIFIED,
            http::header::CONTENT_LENGTH,
            http::header::CONTENT_RANGE,
            http::header::CONTENT_TYPE,
            http::header::ACCEPT_RANGES,
        ];
        for limit in [0, 1024] {
            let (_root, app) = conditional_file_app(limit);
            for headers in [vec![], vec![(http::header::RANGE, "bytes=2-4".to_owned())]] {
                let mut descriptions = Vec::new();
                for method in [http::Method::GET, http::Method::HEAD] {
                    let response = file_response(&app, method, &headers).await;
                    let description: Vec<_> = described
                        .iter()
                        .map(|name| response.headers().get(name).cloned())
                        .collect();
                    descriptions.push((response.status(), description));
                }
                assert!(descriptions[0].1[0].is_some(), "limit {limit}: {headers:?}");
                assert_eq!(
                    descriptions[0], descriptions[1],
                    "limit {limit}: {headers:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn resident_and_streamed_files_answer_alike() {
        const MODIFIED: &str = "Sun, 13 Sep 2020 12:26:40 GMT";
        const BEFORE: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
        const AFTER: &str = "Mon, 21 Oct 2030 07:28:00 GMT";
        let mut answers = Vec::new();
        for limit in [1024, 0] {
            let (_root, app) = conditional_file_app(limit);
            let response = file_response(&app, http::Method::GET, &[]).await;
            let etag = response.headers()[http::header::ETAG]
                .to_str()
                .unwrap()
                .to_owned();
            let cases = [
                (vec![(http::header::IF_MATCH, etag.clone())], 200),
                (vec![(http::header::IF_MATCH, "*".to_owned())], 200),
                (
                    vec![(http::header::IF_MATCH, format!("\"a,b\" , {etag}"))],
                    200,
                ),
                (vec![(http::header::IF_MATCH, "\"other\"".to_owned())], 412),
                (vec![(http::header::IF_MATCH, format!("W/{etag}"))], 412),
                (
                    vec![
                        (http::header::IF_MATCH, etag.clone()),
                        (http::header::IF_UNMODIFIED_SINCE, BEFORE.to_owned()),
                    ],
                    200,
                ),
                (
                    vec![(http::header::IF_UNMODIFIED_SINCE, BEFORE.to_owned())],
                    412,
                ),
                (
                    vec![(http::header::IF_UNMODIFIED_SINCE, MODIFIED.to_owned())],
                    200,
                ),
                (
                    vec![(http::header::IF_UNMODIFIED_SINCE, "soon".to_owned())],
                    200,
                ),
                (
                    vec![(http::header::IF_NONE_MATCH, format!("\"other\", W/{etag}"))],
                    304,
                ),
                (vec![(http::header::IF_NONE_MATCH, "*".to_owned())], 304),
                (
                    vec![
                        (http::header::IF_NONE_MATCH, "\"other\"".to_owned()),
                        (http::header::IF_MODIFIED_SINCE, AFTER.to_owned()),
                    ],
                    200,
                ),
                (
                    vec![(http::header::IF_MODIFIED_SINCE, MODIFIED.to_owned())],
                    304,
                ),
                (
                    vec![(http::header::IF_MODIFIED_SINCE, BEFORE.to_owned())],
                    200,
                ),
                (vec![(http::header::RANGE, "bytes=2-4".to_owned())], 206),
                (vec![(http::header::RANGE, "bytes=-3".to_owned())], 206),
                (vec![(http::header::RANGE, "bytes=0-1,4-5".to_owned())], 416),
                (vec![(http::header::RANGE, "bytes=20-30".to_owned())], 416),
                (vec![(http::header::RANGE, "bytes=oops".to_owned())], 416),
                (
                    vec![
                        (http::header::IF_MATCH, "\"other\"".to_owned()),
                        (http::header::RANGE, "bytes=2-4".to_owned()),
                    ],
                    412,
                ),
                (
                    vec![
                        (http::header::IF_NONE_MATCH, etag.clone()),
                        (http::header::RANGE, "bytes=2-4".to_owned()),
                    ],
                    304,
                ),
            ];
            let mut seen = Vec::new();
            for (headers, status) in cases {
                let response = file_response(&app, http::Method::GET, &headers).await;
                assert_eq!(response.status(), status, "limit {limit}: {headers:?}");
                let range = response.headers().get(http::header::CONTENT_RANGE).cloned();
                let tag = response.headers().get(http::header::ETAG).cloned();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                seen.push((status, range, tag, body));
            }
            answers.push(seen);
        }
        assert_eq!(answers[0], answers[1]);
    }

    #[tokio::test]
    async fn streaming_uses_the_confined_handle_after_path_replacement() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = root.path().join("file.txt");
        fs::write(&path, b"inside").unwrap();
        fs::write(outside.path().join("file.txt"), b"outside secret").unwrap();
        let config = utils::cache::Config {
            max_resident_file_bytes: 0,
            ..utils::cache::Config::default()
        };
        let state = AppState::new(root.path(), config).unwrap();
        let (served, _) = state.store.file_content("file.txt").await.unwrap();
        let utils::cache::Served::Streamed(file, _) = served else {
            panic!("held a file over the limit");
        };
        fs::rename(&path, root.path().join("old.txt")).unwrap();
        link_file(&outside.path().join("file.txt"), &path);
        let response = utils::http::streamed_response(
            file,
            &path,
            &http::Method::GET,
            &http::HeaderMap::new(),
        )
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "6");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "inside"
        );
    }

    #[tokio::test]
    async fn a_range_longer_than_a_chunk_streams_every_byte_in_order() {
        const CHUNK: usize = 256 * 1024;
        let bytes: Vec<u8> = (0..CHUNK * 3 + 7)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let (root, app) = conditional_file_app(0);
        fs::write(root.path().join("file #%.txt"), &bytes).unwrap();

        for (first, last) in [
            (0, bytes.len() - 1),
            (0, CHUNK - 1),
            (0, CHUNK),
            (1, CHUNK * 2),
            (CHUNK - 1, CHUNK),
            (CHUNK * 3, bytes.len() - 1),
        ] {
            let range = (http::header::RANGE, format!("bytes={first}-{last}"));
            let response = file_response(&app, http::Method::GET, &[range]).await;
            assert_eq!(response.status(), http::StatusCode::PARTIAL_CONTENT);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(body == bytes[first..=last], "{first}-{last}");
        }
    }

    #[tokio::test]
    async fn a_file_cut_short_while_it_streams_fails_the_body() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file.bin");
        fs::write(&path, vec![1; 1024 * 1024]).unwrap();

        let mut body = utils::http::streamed_response(
            File::open(&path).unwrap(),
            &path,
            &http::Method::GET,
            &http::HeaderMap::new(),
        )
        .unwrap()
        .into_body();

        assert!(body.frame().await.unwrap().is_ok());
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(300 * 1024)
            .unwrap();
        assert!(body.collect().await.is_err());
    }

    mod startup {
        use std::ffi::OsStr;

        #[test]
        fn a_port_that_is_not_one_is_refused_rather_than_ignored() {
            assert_eq!(crate::parse_port(None).unwrap(), 8080);
            assert_eq!(crate::parse_port(Some(OsStr::new("9000"))).unwrap(), 9000);

            for malformed in ["", "http", "80 ", "-1", "65536"] {
                assert!(
                    crate::parse_port(Some(OsStr::new(malformed))).is_err(),
                    "{malformed:?}"
                );
            }
        }

        #[test]
        fn only_a_real_directory_can_be_served() {
            let temp = tempfile::tempdir().unwrap();
            let file = temp.path().join("file");
            std::fs::write(&file, b"x").unwrap();

            crate::check_base_path(temp.path()).unwrap();

            for (path, said) in [
                (file, "not a directory"),
                (temp.path().join("absent"), "absent"),
            ] {
                let error = crate::check_base_path(&path).unwrap_err().to_string();
                assert!(error.contains(said), "{error}");
            }
        }

        #[cfg(unix)]
        #[test]
        fn a_symlink_to_a_directory_is_not_served() {
            let temp = tempfile::tempdir().unwrap();
            let link = temp.path().join("link");
            std::fs::create_dir(temp.path().join("target")).unwrap();
            std::os::unix::fs::symlink("target", &link).unwrap();

            let error = crate::check_base_path(&link).unwrap_err().to_string();
            assert!(error.contains("a symlink"), "{error}");
        }
    }

    mod extract_path {
        use super::*;

        fn uri(raw: &str) -> axum::http::Uri {
            raw.parse().unwrap()
        }

        #[test]
        fn reads_the_value_of_path() {
            assert_eq!(
                super::extract_path(&uri("/get_file?path=a/b.txt")).unwrap(),
                "a/b.txt"
            );
        }

        #[test]
        fn borrows_when_there_is_nothing_to_decode() {
            assert!(matches!(
                super::extract_path(&uri("/get_file?path=a/b.txt")).unwrap(),
                std::borrow::Cow::Borrowed(_)
            ));
        }

        #[test]
        fn decodes_percent_escapes() {
            assert_eq!(
                super::extract_path(&uri("/get_file?path=a%20b%2Fc")).unwrap(),
                "a b/c"
            );
        }

        #[test]
        fn finds_path_among_other_params() {
            assert_eq!(
                super::extract_path(&uri("/get_file?a=1&path=x.txt&b=2")).unwrap(),
                "x.txt"
            );
        }

        #[test]
        fn missing_key_is_a_bad_request() {
            assert_eq!(
                super::extract_path(&uri("/get_file?other=1")),
                Err(AppError::BadRequest)
            );
            assert_eq!(
                super::extract_path(&uri("/get_file")),
                Err(AppError::BadRequest)
            );
        }

        #[test]
        fn invalid_utf8_after_decoding_is_a_bad_request() {
            assert_eq!(
                super::extract_path(&uri("/get_file?path=%ff")),
                Err(AppError::BadRequest)
            );
        }

        #[test]
        fn empty_value_is_the_served_root() {
            assert_eq!(super::extract_path(&uri("/get_file?path=")).unwrap(), "");
        }
    }

    fn setup_test_env(base_dir: &std::path::Path) -> Arc<AppState> {
        fs::create_dir(base_dir.join("test_dir")).unwrap();
        File::create(base_dir.join("test_file.txt"))
            .unwrap()
            .write_all(b"test content")
            .unwrap();
        File::create(base_dir.join("test_dir/file_in_dir.txt"))
            .unwrap()
            .write_all(b"nested content")
            .unwrap();
        fs::create_dir(base_dir.join("test_dir/nested_test_dir")).unwrap();
        fs::create_dir(base_dir.join("other_test_dir")).unwrap();
        File::create(base_dir.join("test_dir/nested_test_dir/file_in_nested_test_dir.txt"))
            .unwrap()
            .write_all(b"nested content")
            .unwrap();

        state_with_config(base_dir, utils::cache::Config::default())
    }

    fn state_with_config(
        base_dir: &std::path::Path,
        config: utils::cache::Config,
    ) -> Arc<AppState> {
        Arc::new(AppState::new(base_dir, config).unwrap())
    }

    fn canonical(state: &AppState, relative: &str) -> std::path::PathBuf {
        if relative.is_empty() {
            state.store.base().to_path_buf()
        } else {
            state.store.base().join(relative)
        }
    }

    mod misc {
        use super::*;

        #[tokio::test]
        async fn test_timestamps_consistency() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let parent_dir = temp_dir.join("timestamp_test");
            fs::create_dir(&parent_dir).unwrap();
            let sub_dir = parent_dir.join("subdirectory");
            fs::create_dir(&sub_dir).unwrap();

            let file_path = parent_dir.join("test_file.txt");
            File::create(&file_path)
                .unwrap()
                .write_all(b"test")
                .unwrap();

            let subdir_meta = fs::metadata(&sub_dir).unwrap();
            let file_meta = fs::metadata(&file_path).unwrap();

            let mut app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=timestamp_test")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();
            let bytes = resp.collect().await.unwrap().to_bytes();
            let fb_dir: Directory = flatbuffers::root::<Directory>(&bytes).unwrap();

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=timestamp_test/test_file.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();
            let bytes = resp.collect().await.unwrap().to_bytes();
            let fb_file = flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();

            let file_created_expected =
                crate::utils::windows::time::file_time(file_meta.created().unwrap());
            let file_modified_expected =
                crate::utils::windows::time::file_time(file_meta.modified().unwrap());

            assert_eq!(fb_file.created(), file_created_expected);
            assert_eq!(fb_file.modified(), file_modified_expected);

            let file_index = fb_dir
                .files()
                .unwrap()
                .iter()
                .position(|n| n.name().unwrap() == "test_file.txt")
                .unwrap();

            assert_eq!(
                fb_dir.files().unwrap().get(file_index).created(),
                file_created_expected
            );
            assert_eq!(
                fb_dir.files().unwrap().get(file_index).modified(),
                file_modified_expected
            );

            let subdir_created_expected =
                crate::utils::windows::time::file_time(subdir_meta.created().unwrap());
            let subdir_modified_expected =
                crate::utils::windows::time::file_time(subdir_meta.modified().unwrap());

            let dir_index = fb_dir
                .subdirectories()
                .unwrap()
                .iter()
                .position(|n| n.name().unwrap() == "subdirectory")
                .unwrap();

            assert_eq!(
                fb_dir.subdirectories().unwrap().get(dir_index).created(),
                subdir_created_expected
            );
            assert_eq!(
                fb_dir.subdirectories().unwrap().get(dir_index).modified(),
                subdir_modified_expected
            );
        }

        #[tokio::test]
        async fn test_concurrent_cache_access() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let app = Arc::new(
                Router::new()
                    .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                    .with_state(state.clone()),
            );

            let mut handles = Vec::new();
            for _ in 0..50 {
                let app_clone = app.clone();
                let handle = tokio::spawn(async move {
                    let req = Request::builder()
                        .uri("/get_dir_info?path=test_dir")
                        .method("GET")
                        .body(Body::empty())
                        .unwrap();

                    let resp = <axum::Router as Clone>::clone(&app_clone)
                        .oneshot(req)
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), http::StatusCode::OK);
                });
                handles.push(handle);
            }

            futures::future::join_all(handles).await;
        }
    }

    mod dir_entry_info {
        use super::*;

        #[tokio::test]
        async fn test_valid_file_info() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=test_file.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);

            let bytes = resp.collect().await.unwrap().to_bytes();
            let fb_data: DirectoryEntryMetadata =
                flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();

            assert_eq!(fb_data.size(), 12);
        }

        #[tokio::test]
        async fn test_nonexistent_file_info() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=nonexistent.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn test_deep_nested_directories() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);
            let mut path = temp_dir.to_path_buf();
            for depth in 0..10 {
                path = path.join(format!("level_{depth}"));
                fs::create_dir(&path).unwrap();
            }
            File::create(path.join("deep_file.txt")).unwrap();

            let app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            let req = Request::builder()
        .uri("/get_dir_entry_info?path=level_0/level_1/level_2/level_3/level_4/level_5/level_6/level_7/level_8/level_9/deep_file.txt")
        .method("GET")
        .body(Body::empty())
        .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);
        }

        #[tokio::test]
        async fn test_folder_and_data_changes() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);
            let directory_path = temp_dir.join("test_dir");

            let metadata = fs::metadata(&directory_path).unwrap();

            let created_secs = crate::utils::windows::time::file_time(metadata.created().unwrap());

            let modified_secs =
                crate::utils::windows::time::file_time(metadata.modified().unwrap());

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state.clone());

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=test_dir")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();

            let bytes = resp.collect().await.unwrap().to_bytes();

            let fb_data: DirectoryEntryMetadata =
                flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();

            assert_eq!(fb_data.size(), metadata.len());
            assert_eq!(fb_data.created(), created_secs);
            assert_eq!(fb_data.modified(), modified_secs);
            assert!(fb_data.directory());
        }
    }

    mod directory_info {
        use super::*;

        #[tokio::test]
        async fn test_directory_info() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=test_dir")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);

            let bytes = resp.collect().await.unwrap().to_bytes();

            let fb_data: Directory = flatbuffers::root::<Directory>(&bytes).unwrap();

            let directory_count = fb_data.subdirectories().unwrap().len();
            let file_count = fb_data.files().unwrap().len();

            assert_eq!(directory_count, 1);

            assert_eq!(file_count, 1);

            assert_eq!(
                fb_data.files().unwrap().get(0).name().unwrap(),
                "file_in_dir.txt"
            );
        }

        async fn subtree(budget: &str) -> bytes::Bytes {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            let req = Request::builder()
                .uri(format!("/get_dir_info?path=&subtree={budget}"))
                .body(Body::empty())
                .unwrap();

            let resp = build_router(state).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);

            resp.collect().await.unwrap().to_bytes()
        }

        fn descendants(bytes: &[u8]) -> Vec<(u32, u32, String, usize)> {
            let root = flatbuffers::root::<Directory>(bytes).unwrap();
            let mut listings = vec![root];
            let mut out = Vec::new();

            for descendant in root.descendants().into_iter().flatten() {
                let parent = listings[descendant.parent() as usize];
                let name = parent
                    .subdirectories()
                    .unwrap()
                    .get(descendant.subdirectory() as usize)
                    .name()
                    .unwrap()
                    .to_owned();
                let listing = descendant.listing().unwrap();
                let entries =
                    listing.subdirectories().unwrap().len() + listing.files().unwrap().len();

                assert!(listing.descendants().is_none());
                out.push((
                    descendant.parent(),
                    descendant.subdirectory(),
                    name,
                    entries,
                ));
                listings.push(listing);
            }

            out
        }

        #[tokio::test]
        async fn a_subtree_carries_every_listing_beneath_breadth_first() {
            let bytes = subtree("100").await;

            assert_eq!(
                descendants(&bytes),
                vec![
                    (0, 0, "other_test_dir".to_owned(), 0),
                    (0, 1, "test_dir".to_owned(), 2),
                    (2, 0, "nested_test_dir".to_owned(), 1),
                ]
            );
        }

        #[tokio::test]
        async fn a_subtree_stops_at_the_first_listing_over_budget() {
            let bytes = subtree("7").await;

            assert_eq!(
                descendants(&bytes),
                vec![
                    (0, 0, "other_test_dir".to_owned(), 0),
                    (0, 1, "test_dir".to_owned(), 2),
                ]
            );
        }

        #[tokio::test]
        async fn a_subtree_wider_than_a_batch_keeps_breadth_first_order() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            for i in 0..40 {
                std::fs::create_dir_all(temp.path().join(format!("wide/d{i:02}/s"))).unwrap();
            }

            let req = Request::builder()
                .uri("/get_dir_info?path=wide&subtree=125")
                .body(Body::empty())
                .unwrap();

            let resp = build_router(state).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);

            let bytes = resp.collect().await.unwrap().to_bytes();
            let expected: Vec<_> = (0..40)
                .map(|i| (0, i, format!("d{i:02}"), 1))
                .chain((0..5).map(|i| (i + 1, 0, "s".to_owned(), 0)))
                .collect();

            assert_eq!(descendants(&bytes), expected);
        }

        #[tokio::test]
        async fn a_listing_without_subtree_carries_no_descendants() {
            let bytes = subtree("0").await;
            let root = flatbuffers::root::<Directory>(&bytes).unwrap();

            assert_eq!(root.subdirectories().unwrap().len(), 2);
            assert!(root.descendants().is_none());
        }

        #[test]
        fn a_subtree_budget_is_capped() {
            let budget = |query: &str| {
                let uri = format!("/get_dir_info?path={query}").parse().unwrap();
                subtree_budget(&uri)
            };

            assert_eq!(budget(""), 0);
            assert_eq!(budget("&subtree=7"), 7);
            assert_eq!(budget("&subtree=65537"), SUBTREE_MAX_ENTRIES);
            let max = u64::MAX;
            assert_eq!(budget(&format!("&subtree={max}")), SUBTREE_MAX_ENTRIES);
        }

        async fn subtree_of(state: &Arc<AppState>, path: &str) -> axum::response::Response {
            let req = Request::builder()
                .uri(format!("/get_dir_info?path={path}&subtree=100"))
                .body(Body::empty())
                .unwrap();

            let resp = build_router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);

            resp
        }

        fn no_store(resp: &axum::response::Response) -> bool {
            resp.headers().contains_key(http::header::CACHE_CONTROL)
        }

        #[tokio::test]
        async fn a_subtree_leaves_out_a_directory_that_can_no_longer_be_resolved() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            state.store.directory_listing("").await.unwrap();
            fs::remove_dir_all(temp.path().join("test_dir")).unwrap();

            let resp = subtree_of(&state, "").await;
            let bytes = resp.collect().await.unwrap().to_bytes();

            assert_eq!(
                descendants(&bytes),
                vec![(0, 0, "other_test_dir".to_owned(), 0)]
            );
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn a_subtree_leaves_out_a_directory_no_request_could_name() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            fs::create_dir(temp.path().join("back\\slash")).unwrap();

            let resp = subtree_of(&state, "").await;
            let bytes = resp.collect().await.unwrap().to_bytes();

            assert_eq!(
                descendants(&bytes),
                vec![
                    (0, 1, "other_test_dir".to_owned(), 0),
                    (0, 2, "test_dir".to_owned(), 2),
                    (2, 0, "nested_test_dir".to_owned(), 1),
                ]
            );
        }

        #[tokio::test]
        async fn no_link_is_listed_or_served() {
            let temp = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let links = temp.path().join("links");
            fs::create_dir(&links).unwrap();
            fs::write(links.join("plain"), b"x").unwrap();
            fs::write(outside.path().join("file"), b"outside secret").unwrap();
            let file = temp.path().join("test_file.txt");
            link_file(&file, &links.join("absolute"));
            link_file(std::path::Path::new("plain"), &links.join("beside"));
            link_file(std::path::Path::new("absent"), &links.join("dangling"));
            link_file(std::path::Path::new("loop"), &links.join("loop"));
            link_dir(&temp.path().join("test_dir"), &links.join("folder"));
            link_dir(outside.path(), &links.join("escaping"));
            fs::hard_link(outside.path().join("file"), links.join("hard")).unwrap();

            for uri in ["path=links", "path=links&subtree=64"] {
                let app = build_router(state.clone());
                let request = Request::builder()
                    .uri(format!("/get_dir_info?{uri}"))
                    .body(Body::empty())
                    .unwrap();
                let resp = app.oneshot(request).await.unwrap();
                assert!(!no_store(&resp), "{uri}");

                let bytes = resp.collect().await.unwrap().to_bytes();
                let listing = flatbuffers::root::<Directory>(&bytes).unwrap();
                assert_eq!(listing.subdirectories().unwrap().len(), 0);
                let names: Vec<_> = listing
                    .files()
                    .unwrap()
                    .iter()
                    .map(|entry| entry.name().unwrap())
                    .filter(|name| !cfg!(windows) || *name != "hard")
                    .collect();
                assert_eq!(names, ["plain"], "{uri}");
            }

            for path in [
                "absolute",
                "beside",
                "dangling",
                "loop",
                "loop/file",
                "folder",
                "folder/file_in_dir.txt",
                "escaping",
                "escaping/file",
                "hard",
            ] {
                for endpoint in ["get_file", "get_dir_info", "get_dir_entry_info"] {
                    let uri = format!("/{endpoint}?path=links/{path}");
                    if cfg!(windows) && uri == "/get_dir_entry_info?path=links/hard" {
                        continue;
                    }
                    let app = build_router(state.clone());
                    let request = Request::builder().uri(&uri).body(Body::empty()).unwrap();
                    let resp = app.oneshot(request).await.unwrap();
                    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND, "{uri}");
                }
            }
        }

        #[tokio::test]
        async fn a_subtree_leaves_out_a_listing_a_generation_overtook() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            for warm in ["", "other_test_dir"] {
                state.store.directory_listing(warm).await.unwrap();
            }
            state.store.overtake_load(1);

            let resp = subtree_of(&state, "").await;
            assert!(!no_store(&resp));

            let bytes = resp.collect().await.unwrap().to_bytes();
            assert_eq!(
                descendants(&bytes),
                vec![(0, 0, "other_test_dir".to_owned(), 0)]
            );
        }

        #[tokio::test]
        async fn test_special_char_filenames() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);
            let file_names = vec!["файл.txt", "スペース ファイル", "😀.md"];

            for name in &file_names {
                File::create(temp_dir.join(name)).unwrap();
            }

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=.")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            let bytes = resp.collect().await.unwrap().to_bytes();

            let fb_data: Directory = flatbuffers::root::<Directory>(&bytes).unwrap();
            let entries = fb_data.files().unwrap();

            for name in file_names {
                assert!(entries.iter().any(|e| e.name().unwrap() == name));
            }
        }

        #[tokio::test]
        async fn test_directory_with_mixed_contents() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let mixed_dir = temp_dir.join("mixed_dir");
            fs::create_dir(&mixed_dir).unwrap();

            for i in 1..=3 {
                fs::create_dir(mixed_dir.join(format!("subdir_{i}"))).unwrap();
            }

            for i in 1..=5 {
                File::create(mixed_dir.join(format!("file_{i}.txt")))
                    .unwrap()
                    .write_all(format!("content {i}").as_bytes())
                    .unwrap();
            }

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=mixed_dir")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);

            let bytes = resp.collect().await.unwrap().to_bytes();

            let fb_data: Directory = flatbuffers::root::<Directory>(&bytes).unwrap();

            assert_eq!(fb_data.subdirectories().unwrap().len(), 3);
            assert_eq!(fb_data.files().unwrap().len(), 5);

            let dir_names_set: std::collections::HashSet<&str> = fb_data
                .subdirectories()
                .unwrap()
                .iter()
                .map(|e| e.name().unwrap())
                .collect();
            assert!(dir_names_set.contains("subdir_1"));
            assert!(dir_names_set.contains("subdir_2"));
            assert!(dir_names_set.contains("subdir_3"));

            let file_names_set: std::collections::HashSet<&str> = fb_data
                .files()
                .unwrap()
                .iter()
                .map(|e| e.name().unwrap())
                .collect();
            assert!(file_names_set.contains("file_1.txt"));
            assert!(file_names_set.contains("file_2.txt"));
            assert!(file_names_set.contains("file_3.txt"));
            assert!(file_names_set.contains("file_4.txt"));
            assert!(file_names_set.contains("file_5.txt"));
        }

        #[tokio::test]
        async fn test_directory_metadata_fields() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let nested_dir = temp_dir.join("nested_test_dir");
            fs::create_dir(&nested_dir).unwrap();

            let sub_dir = nested_dir.join("sub_directory");
            fs::create_dir(&sub_dir).unwrap();

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=nested_test_dir")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);

            let bytes = resp.collect().await.unwrap().to_bytes();

            let fb_data: Directory = flatbuffers::root::<Directory>(&bytes).unwrap();

            assert_eq!(fb_data.subdirectories().unwrap().len(), 1);
            assert_eq!(fb_data.files().unwrap().len(), 0);

            assert_eq!(
                fb_data.subdirectories().unwrap().get(0).name().unwrap(),
                "sub_directory"
            );

            let created = fb_data.subdirectories().unwrap().get(0).created();
            let modified = fb_data.subdirectories().unwrap().get(0).modified();
            let accessed = fb_data.subdirectories().unwrap().get(0).accessed();

            assert!(created > 0);
            assert!(modified > 0);
            assert!(accessed > 0);
        }
    }

    mod file_download {
        use super::*;

        #[tokio::test]
        async fn test_file_download() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route("/get_file", axum::routing::get(get_file_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_file?path=test_file.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);
            let bytes = resp.collect().await.unwrap().to_bytes();
            assert_eq!(bytes, "test content");
        }

        #[tokio::test]
        async fn test_file_download_range() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route("/get_file", axum::routing::get(get_file_handler))
                .with_state(state);

            let req_range_1 = Request::builder()
                .uri("/get_file?path=test_file.txt")
                .method("GET")
                .header(http::header::RANGE, "bytes=5-9")
                .body(Body::empty())
                .unwrap();

            let resp_range_1 = app.clone().oneshot(req_range_1).await.unwrap();

            assert_eq!(resp_range_1.status(), http::StatusCode::PARTIAL_CONTENT);

            let headers_1 = resp_range_1.headers();
            assert_eq!(
                headers_1
                    .get(http::header::CONTENT_RANGE)
                    .expect("Response should have Content-Range header")
                    .to_str()
                    .unwrap(),
                "bytes 5-9/12"
            );

            let bytes_1 = resp_range_1.collect().await.unwrap().to_bytes();
            assert_eq!(bytes_1, "conte");

            let req_range_2 = Request::builder()
                .uri("/get_file?path=test_file.txt")
                .method("GET")
                .header(http::header::RANGE, "bytes=-4")
                .body(Body::empty())
                .unwrap();

            let resp_range_2 = app.clone().oneshot(req_range_2).await.unwrap();

            assert_eq!(resp_range_2.status(), http::StatusCode::PARTIAL_CONTENT);

            let headers_2 = resp_range_2.headers();
            assert_eq!(
                headers_2
                    .get(http::header::CONTENT_RANGE)
                    .expect("Response should have Content-Range header")
                    .to_str()
                    .unwrap(),
                "bytes 8-11/12"
            );

            let bytes_2 = resp_range_2.collect().await.unwrap().to_bytes();
            assert_eq!(bytes_2, "tent");

            let req_range_3 = Request::builder()
                .uri("/get_file?path=test_file.txt")
                .method("GET")
                .header(http::header::RANGE, "bytes=8-")
                .body(Body::empty())
                .unwrap();

            let resp_range_3 = app.oneshot(req_range_3).await.unwrap();

            assert_eq!(resp_range_3.status(), http::StatusCode::PARTIAL_CONTENT);

            let headers_3 = resp_range_3.headers();
            assert_eq!(
                headers_3
                    .get(http::header::CONTENT_RANGE)
                    .expect("Response should have Content-Range header")
                    .to_str()
                    .unwrap(),
                "bytes 8-11/12"
            );

            let bytes_3 = resp_range_3.collect().await.unwrap().to_bytes();
            assert_eq!(bytes_3, "tent");
        }

        #[tokio::test]
        async fn test_file_download_head() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route("/get_file", axum::routing::head(get_file_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_file?path=test_file.txt")
                .method("HEAD")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get("Content-Length")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "12"
            );
            let bytes = resp.collect().await.unwrap().to_bytes();
            assert!(bytes.is_empty());
        }

        #[tokio::test]
        async fn a_file_carries_one_entity_tag_resident_or_streamed() {
            let temp = tempfile::tempdir().unwrap();
            let resident = setup_test_env(temp.path());
            let streamed = state_with_config(
                temp.path(),
                utils::cache::Config {
                    max_resident_file_bytes: 0,
                    ..utils::cache::Config::default()
                },
            );

            let mut tags = Vec::new();

            for state in [resident, streamed] {
                let req = Request::builder()
                    .uri("/get_file?path=test_file.txt")
                    .header(http::header::RANGE, "bytes=0-3")
                    .body(Body::empty())
                    .unwrap();

                let resp = build_router(state).oneshot(req).await.unwrap();
                assert_eq!(resp.status(), http::StatusCode::PARTIAL_CONTENT);
                tags.push(resp.headers().get(http::header::ETAG).cloned().unwrap());
            }

            let since = fs::metadata(temp.path().join("test_file.txt"))
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let expected = format!("\"{:x}.{:08x}-c\"", since.as_secs(), since.subsec_nanos());

            assert_eq!(tags[0], expected);
            assert_eq!(tags[1], expected);
        }
    }

    mod cache {
        use super::*;

        #[tokio::test]
        async fn test_concurrent_cache_access_stress() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let app = Arc::new(
                Router::new()
                    .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                    .with_state(state.clone()),
            );

            let requests = (0..100).map(|_| {
                let app = Arc::clone(&app);

                tokio::spawn(async move {
                    for _ in 0..5 {
                        let req = Request::builder()
                            .uri("/get_dir_info?path=test_dir")
                            .method("GET")
                            .body(Body::empty())
                            .unwrap();
                        let resp = <axum::Router as Clone>::clone(&app).oneshot(req).await;

                        assert_eq!(resp.unwrap().status(), http::StatusCode::OK);
                    }
                })
            });

            for result in futures::future::join_all(requests).await {
                result.unwrap();
            }
        }

        #[tokio::test]
        async fn test_cache_invalidation_manual() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let path = canonical(&state, "test_dir");

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state.clone());

            let req = Request::builder()
                .uri("/get_dir_info?path=test_dir")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);

            assert!(state.store.has_directory(&path));

            state.store.invalidate_directory(&path);

            assert!(!state.store.has_directory(&path));
        }

        #[tokio::test]
        async fn test_cache_invalidation_after_file_modification() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let file_path = temp_dir.join("modifiable.txt");
            File::create(&file_path).unwrap().write_all(b"v1").unwrap();

            let cache_key = canonical(&state, "modifiable.txt");

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state.clone());

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=modifiable.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();
            let bytes = resp.collect().await.unwrap().to_bytes();
            let fb_data: DirectoryEntryMetadata =
                flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();
            let original_size = fb_data.size();
            assert_eq!(original_size, 2);

            assert!(state.store.has_directory(state.store.base()));

            File::create(&file_path)
                .unwrap()
                .write_all(b"updated content")
                .unwrap();

            state.store.invalidate_content(&cache_key);

            assert!(!state.store.has_directory(state.store.base()));

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=modifiable.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();
            let bytes = resp.collect().await.unwrap().to_bytes();
            let fb_data: DirectoryEntryMetadata =
                flatbuffers::root::<DirectoryEntryMetadata>(&bytes).unwrap();
            assert_eq!(fb_data.size(), 15);
            assert_ne!(fb_data.size(), original_size);
        }

        #[tokio::test]
        async fn a_listing_is_read_from_disk_once() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);
            let listing = || async {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir")
                    .body(Body::empty())
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), http::StatusCode::OK);
                resp.collect().await.unwrap().to_bytes()
            };

            let first = listing().await;
            File::create(temp.path().join("test_dir/unreported")).unwrap();
            assert_eq!(listing().await, first);
        }

        #[tokio::test]
        async fn test_cache_consistency_across_requests() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state.clone());

            let mut responses = Vec::new();
            for _ in 0..5 {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), http::StatusCode::OK);

                let bytes = resp.collect().await.unwrap().to_bytes();
                responses.push(bytes);
            }

            let first_response = &responses[0];
            for (i, response) in responses.iter().enumerate().skip(1) {
                assert_eq!(
                    response, first_response,
                    "Response {i} differs from first response"
                );
            }
        }
    }
    mod security {
        use super::*;

        #[tokio::test]
        async fn test_path_traversal_protection_posix() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=../passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=/../passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=test_dir/../../passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir/../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir/../../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=./test_dir/../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=./test_dir/../../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir/./../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir/./../../")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }
        }

        #[tokio::test]
        async fn test_path_traversal_protection_windows() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=..\\passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=\\..\\passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_entry_info?path=test_dir\\..\\..\\passwd.txt")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir\\..\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=.\\test_dir\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=.\\test_dir\\..\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir\\.\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::OK);
            }

            {
                let req = Request::builder()
                    .uri("/get_dir_info?path=test_dir\\.\\..\\..\\")
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
            }
        }

        #[tokio::test]
        async fn test_path_traversal_protection_percent_encoded() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            for uri in [
                "/get_dir_entry_info?path=%2e%2e%2fpasswd.txt",
                "/get_dir_entry_info?path=%2e%2e/passwd.txt",
                "/get_dir_entry_info?path=test_dir%2f..%2f..%2fpasswd.txt",
                "/get_dir_entry_info?path=test_dir/%2e%2e/%2e%2e/passwd.txt",
                "/get_dir_entry_info?path=%2E%2E%2Fpasswd.txt",
            ] {
                let req = Request::builder()
                    .uri(uri)
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(
                    resp.status(),
                    http::StatusCode::FORBIDDEN,
                    "should have been rejected: {uri}"
                );
            }

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=test_dir%2ffile_in_dir.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();
            let resp = app.call(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
        }

        #[tokio::test]
        async fn test_embedded_nul_byte_is_rejected() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let mut app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            for uri in [
                "/get_dir_entry_info?path=test_file.txt%00.png",
                "/get_dir_entry_info?path=%00",
            ] {
                let req = Request::builder()
                    .uri(uri)
                    .method("GET")
                    .body(Body::empty())
                    .unwrap();

                let resp = app.call(req).await.unwrap();

                assert_eq!(
                    resp.status(),
                    http::StatusCode::FORBIDDEN,
                    "should have been rejected: {uri}"
                );
            }
        }

        #[tokio::test]
        async fn test_overlong_utf8_encoding_is_rejected_not_reinterpreted() {
            let temp = tempfile::tempdir().unwrap();
            let temp_dir = temp.path();
            let state = setup_test_env(temp_dir);

            let app = Router::new()
                .route(
                    "/get_dir_entry_info",
                    axum::routing::get(get_dir_entry_info_handler),
                )
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_entry_info?path=..%c0%afpasswd.txt")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();

            assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
        }

        async fn statuses(state: Arc<AppState>, path: &str) -> [http::StatusCode; 3] {
            let app = build_router(state);
            let mut statuses = [http::StatusCode::OK; 3];
            let endpoints = ["get_dir_entry_info", "get_dir_info", "get_file"];
            for (status, endpoint) in statuses.iter_mut().zip(endpoints) {
                *status = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/{endpoint}?path={path}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status();
            }
            statuses
        }

        #[tokio::test]
        async fn a_name_too_long_for_any_file_is_a_bad_request() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let name = "a".repeat(300);
            for path in [name.clone(), format!("test_dir/{name}")] {
                assert_eq!(
                    statuses(Arc::clone(&state), &path).await,
                    [http::StatusCode::BAD_REQUEST; 3],
                    "{path}"
                );
            }
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn a_name_holding_a_character_windows_forbids_is_a_bad_request() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            for path in [
                "a%3Cb",
                "a%3Eb",
                "a%7Cb",
                "a%22b",
                "a%2Ab",
                "a%3Fb",
                "test_dir/a%3Cb",
            ] {
                assert_eq!(
                    statuses(Arc::clone(&state), path).await,
                    [http::StatusCode::BAD_REQUEST; 3],
                    "{path}"
                );
            }
        }

        #[tokio::test]
        #[cfg(unix)]
        async fn test_permission_denied() {
            let temp = tempfile::tempdir().unwrap();

            let temp_dir = temp.path();

            let state = setup_test_env(temp_dir);
            let restricted_dir = temp_dir.join("restricted");
            fs::create_dir(&restricted_dir).unwrap();
            let restricted_file = restricted_dir.join("no_access.txt");
            File::create(&restricted_file).unwrap();

            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o000)).unwrap();
            }

            // Root reads it regardless.
            if fs::read_dir(&restricted_dir).is_ok() {
                fs::set_permissions(
                    &restricted_dir,
                    <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
                )
                .unwrap();
                eprintln!(
                    "test_permission_denied: permissions are not enforced for this user (root?); nothing to test"
                );
                return;
            }

            let app = Router::new()
                .route("/get_dir_info", axum::routing::get(get_dir_info_handler))
                .with_state(state);

            let req = Request::builder()
                .uri("/get_dir_info?path=restricted")
                .method("GET")
                .body(Body::empty())
                .unwrap();

            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);

            fs::set_permissions(
                restricted_dir,
                <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
            )
            .unwrap();
        }
    }

    mod file_watcher {
        use super::*;
        use notify::event::{
            CreateKind, DataChange, Flag, MetadataKind, ModifyKind, RemoveKind, RenameMode,
        };
        use notify::{Event, EventKind};

        fn event(kind: EventKind, paths: &[&std::path::Path]) -> Event {
            paths.iter().fold(Event::new(kind), |event, path| {
                event.add_path(path.to_path_buf())
            })
        }

        async fn primed(state: &AppState, relative: &str) -> std::path::PathBuf {
            state.store.directory_listing(relative).await.unwrap();
            canonical(state, relative)
        }

        #[tokio::test]
        async fn create_invalidates_the_parent_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let new_file = state.store.base().join("new_file.txt");
            let events = [event(EventKind::Create(CreateKind::File), &[&new_file])];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn data_modification_invalidates_content_and_parent_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let target = canonical(&state, "test_file.txt");
            let (content, _) = state.store.file_content("test_file.txt").await.unwrap();
            assert!(matches!(content, utils::cache::Served::Resident(_)));
            assert!(state.store.has_content(&target));

            let events = [event(
                EventKind::Modify(ModifyKind::Data(DataChange::Any)),
                &[&target],
            )];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(
                !state.store.has_content(&target),
                "modified file's cached bytes should be dropped"
            );
            assert!(
                !state.store.has_directory(&root),
                "parent listing quotes the file's size, so it must go too"
            );
        }

        #[tokio::test]
        async fn metadata_modification_invalidates_content_and_parent_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let target = canonical(&state, "test_file.txt");
            state.store.file_content("test_file.txt").await.unwrap();

            let events = [event(
                EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
                &[&target],
            )];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_content(&target));
            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn removing_a_file_invalidates_it_and_the_parent_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let target = canonical(&state, "test_file.txt");
            state.store.file_content("test_file.txt").await.unwrap();
            assert!(state.store.has_content(&target));

            let events = [event(EventKind::Remove(RemoveKind::File), &[&target])];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_content(&target));
            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn removing_a_directory_invalidates_its_whole_subtree() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;
            let sub_dir = primed(&state, "test_dir").await;
            let nested = primed(&state, "test_dir/nested_test_dir").await;

            let files = [
                "test_dir/file_in_dir.txt",
                "test_dir/nested_test_dir/file_in_nested_test_dir.txt",
            ];
            let mut cached_paths = Vec::new();
            for file in files {
                state.store.file_content(file).await.unwrap();
                let path = canonical(&state, file);
                assert!(state.store.has_content(&path));
                cached_paths.push(path);
            }
            fs::rename(temp.path().join("test_dir"), temp.path().join("old_dir")).unwrap();
            fs::create_dir_all(temp.path().join("test_dir/nested_test_dir")).unwrap();
            for file in files {
                fs::write(temp.path().join(file), b"replacement bytes").unwrap();
            }

            let events = [event(EventKind::Remove(RemoveKind::Folder), &[&sub_dir])];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(
                !state.store.has_directory(&root),
                "parent listing named the removed directory, so it must go too"
            );
            assert!(!state.store.has_directory(&sub_dir));
            assert!(
                !state.store.has_directory(&nested),
                "a descendant of the removed directory must not survive as a stale entry"
            );
            let app = crate::build_router(Arc::clone(&state));
            for (file, path) in files.into_iter().zip(cached_paths) {
                assert!(!state.store.has_content(&path));
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/get_file?path={file}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "replacement bytes"
                );
            }
        }

        #[tokio::test]
        async fn rename_invalidates_both_endpoints() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let from = state.store.base().join("test_file.txt");
            let to = state.store.base().join("renamed.txt");

            let events = [event(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &[&from, &to],
            )];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn a_rescan_flag_drops_every_cache_regardless_of_other_events() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            let root = primed(&state, "").await;
            let sub_dir = primed(&state, "test_dir").await;
            let target = canonical(&state, "test_file.txt");
            state.store.file_content("test_file.txt").await.unwrap();

            let mut rescan = Event::new(EventKind::Other);
            rescan = rescan.set_flag(Flag::Rescan);

            let unrelated = state.store.base().join("after_rescan.txt");
            let events = [
                rescan,
                event(EventKind::Create(CreateKind::File), &[&unrelated]),
            ];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_directory(&root));
            assert!(!state.store.has_directory(&sub_dir));
            assert!(!state.store.has_content(&target));
        }

        #[tokio::test]
        async fn create_invalidates_the_grandparent_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;
            let sub_dir = primed(&state, "test_dir").await;

            let new_file = sub_dir.join("new_file.txt");
            let events = [event(EventKind::Create(CreateKind::File), &[&new_file])];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_directory(&sub_dir));
            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn metadata_modification_of_the_root_invalidates_its_own_listing() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let events = [event(
                EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
                &[&root],
            )];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(!state.store.has_directory(&root));
        }

        #[tokio::test]
        async fn a_modification_of_unknown_kind_leaves_the_subtree_in_place() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;
            let sub_dir = primed(&state, "test_dir").await;
            let nested = primed(&state, "test_dir/nested_test_dir").await;

            for kind in [ModifyKind::Any, ModifyKind::Other] {
                let events = [event(EventKind::Modify(kind), &[&sub_dir])];

                utils::cache::handle_fs_events(&events, &state.store).await;
            }

            assert!(!state.store.has_directory(&root));
            assert!(state.store.has_directory(&nested));
        }

        #[tokio::test]
        async fn unrelated_event_kinds_do_not_invalidate_anything() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let root = primed(&state, "").await;

            let touched = state.store.base().join("test_file.txt");
            let events = [event(
                EventKind::Access(notify::event::AccessKind::Read),
                &[&touched],
            )];

            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(
                state.store.has_directory(&root),
                "a plain access should not evict anything"
            );
        }
    }

    mod change_feed {
        use super::*;
        use generated::blorg_meta_flat::ChangeBatch;
        use notify::event::{CreateKind, DataChange, Flag, ModifyKind, RemoveKind, RenameMode};
        use notify::{Event, EventKind};

        #[derive(Debug, PartialEq, Eq)]
        struct Batch {
            epoch: u64,
            generation: u64,
            reset: bool,
            modified: Vec<String>,
            created: Vec<String>,
            removed: Vec<String>,
        }

        fn event(kind: EventKind, paths: &[&std::path::Path]) -> Event {
            paths.iter().fold(Event::new(kind), |event, path| {
                event.add_path(path.to_path_buf())
            })
        }

        fn modified(state: &AppState, relative: &str) -> Event {
            event(
                EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                &[&canonical(state, relative)],
            )
        }

        fn created(state: &AppState, relative: &str) -> Event {
            fs::create_dir(canonical(state, relative)).unwrap();

            event(
                EventKind::Create(CreateKind::Folder),
                &[&canonical(state, relative)],
            )
        }

        fn renamed(state: &AppState, from: &str, to: &str) -> Event {
            fs::rename(canonical(state, from), canonical(state, to)).unwrap();

            event(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &[&canonical(state, from), &canonical(state, to)],
            )
        }

        fn removed(state: &AppState, relative: &str) -> Event {
            fs::remove_file(canonical(state, relative)).unwrap();

            event(
                EventKind::Remove(RemoveKind::File),
                &[&canonical(state, relative)],
            )
        }

        fn live(config: utils::cache::Config) -> (tempfile::TempDir, Arc<AppState>) {
            let temp = tempfile::tempdir().unwrap();
            fs::create_dir(temp.path().join("test_dir")).unwrap();
            fs::create_dir(temp.path().join("other_test_dir")).unwrap();
            File::create(temp.path().join("test_dir/file_in_dir.txt"))
                .unwrap()
                .write_all(b"nested content")
                .unwrap();

            let state = state_with_config(temp.path(), config);
            state.store.feed().go_live();

            (temp, state)
        }

        async fn get(state: &Arc<AppState>, uri: &str) -> axum::response::Response {
            build_router(state.clone())
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }

        fn no_store(response: &axum::response::Response) -> bool {
            response
                .headers()
                .get(http::header::CACHE_CONTROL)
                .is_some_and(|value| value == "no-store")
        }

        async fn poll(state: &Arc<AppState>, epoch: u64, since: u64) -> Batch {
            let response = get(state, &format!("/get_changes?epoch={epoch}&since={since}")).await;
            assert_eq!(response.status(), http::StatusCode::OK);

            let bytes = response.collect().await.unwrap().to_bytes();
            let batch = flatbuffers::root::<ChangeBatch>(&bytes).unwrap();
            let strings =
                |paths: Option<flatbuffers::Vector<'_, flatbuffers::ForwardsUOffset<&str>>>| {
                    let mut paths: Vec<String> = paths.unwrap().iter().map(str::to_owned).collect();
                    paths.sort();
                    paths
                };

            Batch {
                epoch: batch.epoch(),
                generation: batch.generation(),
                reset: batch.reset(),
                modified: strings(batch.modified()),
                created: strings(batch.created()),
                removed: strings(batch.removed()),
            }
        }

        #[tokio::test]
        async fn refuses_to_answer_until_the_watcher_is_live() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            let response = get(&state, "/get_changes").await;
            assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn a_new_client_is_told_to_reset_at_the_current_generation() {
            let (_temp, state) = live(utils::cache::Config::default());

            let batch = poll(&state, 0, 0).await;

            assert!(batch.reset);
            assert_eq!(batch.epoch, state.store.feed().epoch());
            assert_eq!(batch.generation, 0);
        }

        #[tokio::test]
        async fn a_batch_names_what_changed_the_way_a_client_asked_for_it() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let events = [
                modified(&state, "test_dir/file_in_dir.txt"),
                created(&state, "test_dir/new_dir"),
            ];
            utils::cache::handle_fs_events(&events, &state.store).await;

            assert_eq!(
                poll(&state, epoch, 0).await,
                Batch {
                    epoch,
                    generation: 1,
                    reset: false,
                    modified: vec!["test_dir/file_in_dir.txt".to_owned()],
                    created: vec!["test_dir/new_dir".to_owned()],
                    removed: Vec::new(),
                }
            );
        }

        #[tokio::test]
        async fn a_rename_reports_its_old_path_removed_and_its_new_one_created() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let events = [renamed(&state, "test_dir", "moved_dir")];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert_eq!(batch.modified, Vec::<String>::new());
            assert_eq!(batch.created, vec!["moved_dir".to_owned()]);
            assert_eq!(batch.removed, vec!["test_dir".to_owned()]);
        }

        #[tokio::test]
        async fn a_change_of_existence_outranks_a_later_modification() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let events = [created(&state, "test_dir/new_dir")];
            utils::cache::handle_fs_events(&events, &state.store).await;
            let events = [modified(&state, "test_dir/new_dir")];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert_eq!(batch.generation, 2);
            assert_eq!(batch.modified, Vec::<String>::new());
            assert_eq!(batch.created, vec!["test_dir/new_dir".to_owned()]);

            let since_the_create = poll(&state, epoch, 1).await;
            assert_eq!(
                since_the_create.modified,
                vec!["test_dir/new_dir".to_owned()]
            );
            assert_eq!(since_the_create.created, Vec::<String>::new());
        }

        #[tokio::test]
        async fn a_removal_is_reported_as_one() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let events = [removed(&state, "test_dir/file_in_dir.txt")];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert!(batch.modified.is_empty() && batch.created.is_empty());
            assert_eq!(batch.removed, vec!["test_dir/file_in_dir.txt".to_owned()]);
        }

        #[tokio::test]
        async fn a_path_changed_in_several_generations_is_sent_once() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            for _ in 0..3 {
                let events = [modified(&state, "test_dir/file_in_dir.txt")];
                utils::cache::handle_fs_events(&events, &state.store).await;
            }

            let batch = poll(&state, epoch, 0).await;

            assert_eq!(batch.generation, 3);
            assert_eq!(batch.modified, vec!["test_dir/file_in_dir.txt".to_owned()]);
        }

        #[tokio::test(start_paused = true)]
        async fn a_client_that_is_up_to_date_is_held_until_something_changes() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let waiting = tokio::spawn({
                let state = state.clone();
                async move { poll(&state, epoch, 0).await }
            });

            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let events = [modified(&state, "test_dir/file_in_dir.txt")];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
                .await
                .expect("the held poll should be answered by the change, not the hold")
                .unwrap();

            assert_eq!(batch.generation, 1);
            assert_eq!(batch.modified, vec!["test_dir/file_in_dir.txt".to_owned()]);
        }

        #[tokio::test(start_paused = true)]
        async fn the_heartbeat_is_an_empty_batch_at_the_same_generation() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let batch = poll(&state, epoch, 0).await;

            assert!(!batch.reset);
            assert_eq!(batch.generation, 0);
            assert!(
                batch.modified.is_empty() && batch.created.is_empty() && batch.removed.is_empty()
            );
        }

        #[tokio::test]
        async fn a_client_behind_what_is_retained_is_told_to_reset() {
            let (_temp, state) = live(utils::cache::Config {
                feed_retained: 1,
                ..utils::cache::Config::default()
            });
            let epoch = state.store.feed().epoch();

            for relative in ["test_dir", "other_test_dir"] {
                let events = [modified(&state, relative)];
                utils::cache::handle_fs_events(&events, &state.store).await;
            }

            assert!(poll(&state, epoch, 0).await.reset);

            let caught_up = poll(&state, epoch, 1).await;
            assert!(!caught_up.reset);
            assert_eq!(caught_up.modified, vec!["other_test_dir".to_owned()]);
        }

        #[tokio::test]
        async fn another_epoch_is_told_to_reset() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            assert!(poll(&state, epoch ^ 2, 0).await.reset);
        }

        #[tokio::test]
        async fn a_rescan_resets_every_client() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let rescan = Event::new(EventKind::Other).set_flag(Flag::Rescan);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            tx.send(Ok(rescan)).unwrap();
            drop(tx);
            receive_fs_events(notify::NullWatcher, rx, &state)
                .await
                .unwrap();

            let batch = poll(&state, epoch, 0).await;
            assert!(batch.reset);
            assert_eq!(batch.generation, 1);
        }

        const SLACK: std::time::Duration = std::time::Duration::from_millis(100);

        async fn content(state: &AppState, path: &str) -> bytes::Bytes {
            match state.store.file_content(path).await.unwrap().0 {
                utils::cache::Served::Resident(node) => node.data.clone(),
                utils::cache::Served::Streamed(..) => unreachable!(),
            }
        }

        #[tokio::test(start_paused = true)]
        async fn nothing_is_kept_on_the_word_of_the_watcher_alone() {
            let temp = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let (file, other) = ("test_dir/file_in_dir.txt", outside.path().join("name"));
            state.store.go_live();
            let (epoch, mut since) = (state.store.feed().epoch(), 1);

            start_fs_watcher(state.clone());

            for bytes in ["new", "newer"] {
                content(&state, file).await;
                fs::hard_link(temp.path().join(file), &other).unwrap();
                fs::write(&other, bytes).unwrap();
                fs::remove_file(&other).unwrap();
                tokio::time::sleep(KEPT_FOR + SLACK).await;
                assert_eq!(content(&state, file).await, bytes);

                if state.store.feed().is_live() {
                    let batch = poll(&state, epoch, since).await;
                    assert!(batch.reset);
                    since = batch.generation;
                }
            }
        }

        struct Asked(
            Arc<AppState>,
            Arc<std::sync::Mutex<Vec<(&'static str, u64)>>>,
        );

        impl Asked {
            fn ask(&self, what: &'static str) {
                let generation = self.0.store.feed().current();
                self.1.lock().unwrap().push((what, generation));
            }
        }

        impl notify::Watcher for Asked {
            fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
                unreachable!()
            }

            fn watch(
                &mut self,
                path: &std::path::Path,
                mode: notify::RecursiveMode,
            ) -> notify::Result<()> {
                assert_eq!(path, self.0.store.base());
                assert_eq!(mode, notify::RecursiveMode::Recursive);
                self.ask("watch");
                Ok(())
            }

            fn unwatch(&mut self, path: &std::path::Path) -> notify::Result<()> {
                assert_eq!(path, self.0.store.base());
                self.ask("unwatch");
                Ok(())
            }

            fn watched_paths(&self) -> notify::Result<Vec<notify::WatchedPath>> {
                self.ask("watched_paths");
                Ok(Vec::new())
            }

            fn kind() -> notify::WatcherKind {
                notify::WatcherKind::NullWatcher
            }
        }

        #[tokio::test]
        async fn a_generation_begins_only_once_its_directories_are_watched() {
            for (kind, asked) in [
                (
                    EventKind::Create(CreateKind::Folder),
                    vec![("watched_paths", 0)],
                ),
                (EventKind::Other, vec![("unwatch", 0), ("watch", 0)]),
            ] {
                let (_temp, state) = live(utils::cache::Config::default());
                let mut reported = event(kind, &[&state.store.base().join("new")]);
                if kind == EventKind::Other {
                    reported = reported.set_flag(Flag::Rescan);
                }
                let calls = Arc::default();
                let watcher = Asked(state.clone(), Arc::clone(&calls));

                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                tx.send(Ok(reported)).unwrap();
                drop(tx);
                receive_fs_events(watcher, rx, &state).await.unwrap();

                assert_eq!(*calls.lock().unwrap(), asked);
                assert_eq!(state.store.feed().current(), 1);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_file_that_never_stops_changing_is_reported() {
            let (_temp, state) = live(utils::cache::Config::default());
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

            let writes = async {
                for _ in 0..30 {
                    tx.send(Ok(modified(&state, "test_dir/file_in_dir.txt")))
                        .unwrap();
                    tokio::time::sleep(BATCH_WINDOW / 10).await;
                }
            };

            tokio::select! {
                _ = receive_fs_events(notify::NullWatcher, rx, &state) => unreachable!(),
                () = writes => {}
            }

            assert!(state.store.feed().current() >= 2);
        }

        #[tokio::test(start_paused = true)]
        async fn directories_it_missed_are_watched_in_the_end() {
            let (_temp, state) = live(utils::cache::Config::default());
            let calls = Arc::default();
            let watcher = Asked(state.clone(), Arc::clone(&calls));
            let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();

            let _ = tokio::time::timeout(
                REWATCH_INTERVAL * 5 / 2,
                receive_fs_events(watcher, rx, &state),
            )
            .await;

            assert_eq!(*calls.lock().unwrap(), [("watch", 0), ("watch", 0)]);
        }

        #[cfg(not(windows))]
        #[tokio::test(start_paused = true)]
        async fn a_failed_watch_is_tried_again() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let (root, away) = (state.store.base(), temp.path().with_extension("away"));
            fs::rename(root, &away).unwrap();

            start_fs_watcher(state.clone());
            tokio::time::sleep(REWATCH_INTERVAL / 2).await;
            assert!(!state.store.feed().is_live());

            fs::rename(&away, root).unwrap();
            tokio::time::sleep(REWATCH_INTERVAL).await;
            assert!(state.store.feed().is_live());
        }

        #[cfg(not(windows))]
        #[tokio::test(start_paused = true)]
        async fn nothing_is_kept_for_long_once_the_watcher_failed() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let (root, away) = (state.store.base(), temp.path().with_extension("away"));
            fs::rename(root, &away).unwrap();
            start_fs_watcher(state.clone());
            tokio::time::sleep(UNWATCHED_KEPT_FOR / 2).await;
            fs::rename(&away, root).unwrap();

            for bytes in ["new", "newer"] {
                content(&state, "test_dir/file_in_dir.txt").await;
                fs::write(temp.path().join("test_dir/file_in_dir.txt"), bytes).unwrap();
                tokio::time::sleep(UNWATCHED_KEPT_FOR + SLACK).await;
                assert_eq!(content(&state, "test_dir/file_in_dir.txt").await, bytes);
            }
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn every_name_that_changed_is_reported() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            for link in 0..12 {
                std::os::unix::fs::symlink("test_dir", temp.path().join(format!("link{link}")))
                    .unwrap();
            }

            start_fs_watcher(state.clone());

            while !state.store.feed().is_live() {
                tokio::task::yield_now().await;
            }

            let epoch = state.store.feed().epoch();
            let mut since = poll(&state, epoch, 0).await.generation;

            fs::write(temp.path().join("test_dir/partial"), b"new").unwrap();
            fs::rename(
                temp.path().join("test_dir/partial"),
                temp.path().join("other_test_dir/whole"),
            )
            .unwrap();
            fs::write(temp.path().join("test_dir/file_in_dir.txt"), b"new").unwrap();

            let expected = [
                "created other_test_dir/whole",
                "modified test_dir/file_in_dir.txt",
                "removed test_dir/partial",
            ];
            let mut reported = std::collections::BTreeSet::new();

            while reported.len() < expected.len() {
                let batch = poll(&state, epoch, since).await;
                assert!(!batch.reset);
                since = batch.generation;

                for (kind, paths) in [
                    ("created", batch.created),
                    ("modified", batch.modified),
                    ("removed", batch.removed),
                ] {
                    reported.extend(paths.iter().map(|path| format!("{kind} {path}")));
                }
            }

            assert!(reported.iter().eq(expected));
        }

        #[tokio::test]
        async fn a_change_is_not_looked_up_outside() {
            let (temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("file_in_dir.txt"), b"outside").unwrap();
            let file = removed(&state, "test_dir/file_in_dir.txt");
            fs::remove_dir(temp.path().join("test_dir")).unwrap();
            link_dir(outside.path(), &temp.path().join("test_dir"));
            let link = event(
                EventKind::Create(CreateKind::Any),
                &[&canonical(&state, "test_dir")],
            );

            utils::cache::handle_fs_events(&[file, link], &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert_eq!(batch.removed, ["test_dir", "test_dir/file_in_dir.txt"]);
        }

        #[tokio::test]
        async fn a_watcher_failure_drops_cached_answers_and_stops_the_feed() {
            let (temp, state) = live(utils::cache::Config::default());
            let file_uri = "/get_file?path=test_dir/file_in_dir.txt";
            let listing_uri = "/get_dir_info?path=test_dir";
            let metadata_uri = "/get_dir_entry_info?path=test_dir/file_in_dir.txt";

            for uri in [file_uri, listing_uri, metadata_uri] {
                let response = get(&state, uri).await;
                assert_eq!(response.status(), http::StatusCode::OK);
                let _ = response.collect().await.unwrap();
            }
            assert!(
                state
                    .store
                    .has_content(&canonical(&state, "test_dir/file_in_dir.txt"))
            );
            assert!(state.store.has_directory(&canonical(&state, "test_dir")));

            fs::rename(temp.path().join("test_dir"), temp.path().join("old_dir")).unwrap();
            fs::create_dir(temp.path().join("test_dir")).unwrap();
            fs::write(temp.path().join("test_dir/file_in_dir.txt"), b"replacement").unwrap();
            fs::write(temp.path().join("test_dir/new.txt"), b"new").unwrap();

            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            tx.send(Err(notify::Error::generic("lost events"))).unwrap();
            drop(tx);
            assert!(
                receive_fs_events(notify::NullWatcher, rx, &state)
                    .await
                    .is_err()
            );
            state.store.fail();

            let response = get(&state, file_uri).await;
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.collect().await.unwrap().to_bytes(), "replacement");

            let response = get(&state, listing_uri).await;
            assert_eq!(response.status(), http::StatusCode::OK);
            let bytes = response.collect().await.unwrap().to_bytes();
            let listing = flatbuffers::root::<Directory>(&bytes).unwrap();
            let mut names: Vec<_> = listing
                .files()
                .unwrap()
                .iter()
                .map(|entry| entry.name().unwrap())
                .collect();
            names.sort_unstable();
            assert_eq!(names, ["file_in_dir.txt", "new.txt"]);

            let response = get(&state, metadata_uri).await;
            assert_eq!(response.status(), http::StatusCode::OK);
            let bytes = response.collect().await.unwrap().to_bytes();
            assert_eq!(
                flatbuffers::root::<DirectoryEntryMetadata>(&bytes)
                    .unwrap()
                    .size(),
                11
            );

            let response = get(&state, "/get_changes").await;
            assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn a_modification_of_unknown_kind_is_reported_as_modified() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let events = [event(
                EventKind::Modify(ModifyKind::Any),
                &[&canonical(&state, "test_dir/file_in_dir.txt")],
            )];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert_eq!(batch.modified, vec!["test_dir/file_in_dir.txt".to_owned()]);
            assert!(batch.created.is_empty() && batch.removed.is_empty());
        }

        #[tokio::test]
        async fn a_path_repeated_in_one_batch_takes_one_retained_slot() {
            let (_temp, state) = live(utils::cache::Config {
                feed_retained: 1,
                ..utils::cache::Config::default()
            });
            let epoch = state.store.feed().epoch();

            let events = [
                created(&state, "test_dir/new_dir"),
                event(
                    EventKind::Modify(ModifyKind::Name(RenameMode::To)),
                    &[&canonical(&state, "test_dir/new_dir")],
                ),
            ];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert!(!batch.reset);
            assert_eq!(batch.created, vec!["test_dir/new_dir".to_owned()]);
        }

        #[tokio::test]
        async fn a_batch_naming_a_path_outside_the_root_is_a_reset() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();
            let outside = tempfile::tempdir().unwrap();

            let events = [
                modified(&state, "test_dir/file_in_dir.txt"),
                event(
                    EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                    &[&outside.path().join("elsewhere.txt")],
                ),
            ];
            utils::cache::handle_fs_events(&events, &state.store).await;

            let batch = poll(&state, epoch, 0).await;
            assert!(batch.reset);
            assert_eq!(batch.generation, 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_held_poll_is_refused_when_the_watcher_fails() {
            let (_temp, state) = live(utils::cache::Config::default());
            let epoch = state.store.feed().epoch();

            let waiting = tokio::spawn({
                let state = state.clone();
                async move { get(&state, &format!("/get_changes?epoch={epoch}&since=0")).await }
            });

            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            state.store.fail();

            let response = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
                .await
                .expect("the held poll should be answered by the failure, not the hold")
                .unwrap();

            assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn going_live_drops_what_was_loaded_before_the_watch() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());
            let epoch = state.store.feed().epoch();
            let directory = canonical(&state, "test_dir");

            state.store.directory_listing("test_dir").await.unwrap();
            assert!(state.store.has_directory(&directory));

            state.store.go_live();

            assert!(!state.store.has_directory(&directory));

            let batch = poll(&state, epoch, 0).await;
            assert!(batch.reset);
            assert_eq!(batch.generation, 1);
        }

        #[cfg(not(windows))]
        #[tokio::test(start_paused = true)]
        async fn the_watcher_takes_the_feed_live_once_it_is_watching() {
            let temp = tempfile::tempdir().unwrap();
            let state = setup_test_env(temp.path());

            start_fs_watcher(state.clone());

            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !state.store.feed().is_live() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the feed should go live once the watch is in place");
        }

        #[tokio::test]
        async fn a_load_overtaken_by_a_generation_is_served_once_and_not_kept() {
            let (_temp, state) = live(utils::cache::Config::default());
            let directory = canonical(&state, "test_dir");

            state.store.overtake_load(1);

            let response = get(&state, "/get_dir_info?path=test_dir").await;
            assert_eq!(response.status(), http::StatusCode::OK);
            assert!(no_store(&response));
            assert!(!state.store.has_directory(&directory));

            let reloaded = get(&state, "/get_dir_info?path=test_dir").await;
            assert!(!no_store(&reloaded));
            assert!(state.store.has_directory(&directory));
        }

        #[tokio::test]
        async fn a_vouched_entry_outlives_a_generation_that_did_not_touch_it() {
            let (_temp, state) = live(utils::cache::Config::default());
            let directory = canonical(&state, "test_dir");

            assert!(!no_store(&get(&state, "/get_dir_info?path=test_dir").await));

            let events = [modified(&state, "other_test_dir")];
            utils::cache::handle_fs_events(&events, &state.store).await;

            assert!(state.store.has_directory(&directory));
            assert!(!no_store(&get(&state, "/get_dir_info?path=test_dir").await));
            assert!(!no_store(
                &get(&state, "/get_dir_entry_info?path=test_dir/file_in_dir.txt").await
            ));
        }
    }
}
