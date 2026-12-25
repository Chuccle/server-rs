//! Request-path handling.
//!
//! Normalisation is purely lexical: no syscalls, and no heap traffic at all
//! when the request is already in canonical form (the overwhelmingly common
//! case). The resulting key is what the resolution cache is keyed on, which is
//! what lets a warm request reach its payload without ever calling
//! `canonicalize`.

use crate::error::AppError;
#[cfg(test)]
use crate::utils::interleave::{Shared, step};
use std::borrow::Cow;
use std::path::{Path, PathBuf};

/// Filesystem access stays beneath this opened export root even when a cached
/// pathname is renamed or replaced. Canonicalisation selects an in-root name;
/// capability operations enforce the boundary at the actual access.
pub(crate) struct Root {
    base: PathBuf,
    directory: cap_std::fs::Dir,
    /// Whether an open whose path is cached never waits; see [`Self::open_now`].
    #[cfg(target_os = "linux")]
    local: bool,
    /// Accesses made through the root, retries included, but not an
    /// [`Self::open_now`] that opened nothing.
    #[cfg(test)]
    pub(crate) walks: std::sync::atomic::AtomicUsize,
}

impl Root {
    pub(crate) fn new(base: &Path) -> std::io::Result<Self> {
        let directory = cap_std::fs::Dir::open_ambient_dir(base, cap_std::ambient_authority())?;

        Ok(Self {
            base: base.to_path_buf(),
            #[cfg(target_os = "linux")]
            local: is_local(&directory),
            directory,
            #[cfg(test)]
            walks: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn relative<'a>(&self, path: &'a Path) -> std::io::Result<&'a Path> {
        let relative = path
            .strip_prefix(&self.base)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::PermissionDenied))?;
        Ok(if relative.as_os_str().is_empty() {
            Path::new(".")
        } else {
            relative
        })
    }

    /// cap-std rejects absolute symlinks. A warm name may now contain one
    /// pointing inside the root, so retry once using its current canonical
    /// spelling. The retry still accesses through the capability, never an
    /// ambient open of the newly canonicalised pathname.
    ///
    /// cap-std refuses an escape with an error of its own, which carries no
    /// OS code; one that does is the filesystem denying access, which a second
    /// spelling cannot change.
    fn access<T>(
        &self,
        path: &Path,
        operation: impl Fn(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let result = self.walk(path, &operation);
        if result.as_ref().is_err_and(|error| {
            error.kind() == std::io::ErrorKind::PermissionDenied && error.raw_os_error().is_none()
        }) {
            #[cfg(test)]
            step(Shared::Disk);
            let canonical = std::fs::canonicalize(path)?;
            return self.walk(&canonical, &operation);
        }
        result
    }

    fn walk<T>(
        &self,
        path: &Path,
        operation: impl Fn(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        step(Shared::Disk);
        operation(self.relative(path)?)
    }

    pub(crate) fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        self.access(path, |relative| {
            self.directory
                .open(relative)
                .map(cap_std::fs::File::into_std)
        })
    }

    /// Opens a regular file whose path the kernel has cached, without waiting.
    ///
    /// `None` says only that this did not open it: [`Self::open`] settles why,
    /// and everything a caller hears about a failure comes from there. That
    /// covers a kernel or a sandbox without `openat2` or `RESOLVE_CACHED`.
    ///
    /// The path is confined as cap-std confines it. Mounts beneath the root are
    /// left to [`Self::open`] too, as their filesystems were not checked.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_now(&self, path: &Path) -> Option<std::fs::File> {
        use rustix::fs::{Mode, OFlags, ResolveFlags};

        if !self.local {
            return None;
        }

        #[cfg(test)]
        step(Shared::Disk);
        let file = rustix::fs::openat2(
            &self.directory,
            self.relative(path).ok()?,
            // Without `NONBLOCK`, a FIFO would hold the caller until something
            // wrote to it, and a lease until its holder let go.
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_XDEV
                | ResolveFlags::CACHED,
        )
        .map(std::fs::File::from)
        .ok()?;

        // `NONBLOCK` means nothing to a regular file, and only to one.
        if !file.metadata().ok()?.is_file() {
            return None;
        }

        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(file)
    }

    /// Only Linux can be asked for an open that does not wait.
    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)]
    pub(crate) const fn open_now(&self, _path: &Path) -> Option<std::fs::File> {
        None
    }

    pub(crate) fn open_dir(&self, path: &Path) -> std::io::Result<cap_std::fs::Dir> {
        self.access(path, |relative| self.directory.open_dir(relative))
    }

    pub(crate) fn metadata(&self, path: &Path) -> std::io::Result<cap_std::fs::Metadata> {
        self.access(path, |relative| self.directory.metadata(relative))
    }
}

/// Whether `directory` is on a filesystem that opens a cached file from memory.
/// A network or FUSE one asks its server even then, and one not named here
/// might.
#[cfg(target_os = "linux")]
fn is_local(directory: &cap_std::fs::Dir) -> bool {
    rustix::fs::fstatfs(directory).is_ok_and(|filesystem| {
        matches!(
            filesystem.f_type,
            libc::EXT4_SUPER_MAGIC
                | libc::XFS_SUPER_MAGIC
                | libc::BTRFS_SUPER_MAGIC
                | libc::F2FS_SUPER_MAGIC
                | libc::TMPFS_MAGIC
                | libc::OVERLAYFS_SUPER_MAGIC
        )
    })
}

/// Upper bound on path segments. Bounds the on-stack segment table and stops a
/// pathological request from making the normaliser do unbounded work.
const MAX_SEGMENTS: usize = 96;

/// Upper bound on the raw request path.
const MAX_LEN: usize = 4096;

/// Reduce a request path to its canonical relative form.
///
/// Separators are unified to `/`, `.` and empty segments are dropped, and `..`
/// pops a segment - underflowing past the root is a traversal attempt. The
/// empty string denotes the served root itself.
///
/// # Errors
///
/// [`AppError::PathTraversal`] if the path escapes the root, is absurdly long
/// or deep, or contains a segment that the OS would resolve outside the tree.
pub fn normalize(raw: &str) -> Result<Cow<'_, str>, AppError> {
    if raw.len() > MAX_LEN {
        return Err(AppError::PathTraversal);
    }

    let bytes = raw.as_bytes();
    let mut segments = [(0usize, 0usize); MAX_SEGMENTS];
    let mut depth = 0usize;

    // Stays false only while `raw` is byte-for-byte its own normal form, in
    // which case the key can borrow straight out of the query string.
    let mut rewrite = false;

    let mut start = 0usize;
    for index in 0..=bytes.len() {
        // Both separators split segments; only `/` survives into the key.
        // Splitting on ASCII bytes can never land mid-codepoint, so the slices
        // below are always on char boundaries.
        let separator = match bytes.get(index) {
            None | Some(b'/') => true,
            Some(b'\\') => {
                rewrite = true;
                true
            }
            Some(_) => false,
        };

        if !separator {
            continue;
        }

        match &raw[start..index] {
            "" | "." => rewrite = true,
            ".." => {
                rewrite = true;
                depth = depth.checked_sub(1).ok_or(AppError::PathTraversal)?;
            }
            segment => {
                check_segment(segment)?;

                if depth == MAX_SEGMENTS {
                    return Err(AppError::PathTraversal);
                }

                segments[depth] = (start, index);
                depth += 1;
            }
        }

        start = index + 1;
    }

    if !rewrite {
        return Ok(Cow::Borrowed(raw));
    }

    let mut normalized = String::with_capacity(raw.len());
    for &(from, to) in &segments[..depth] {
        if !normalized.is_empty() {
            normalized.push('/');
        }
        normalized.push_str(&raw[from..to]);
    }

    Ok(Cow::Owned(normalized))
}

fn check_segment(segment: &str) -> Result<(), AppError> {
    if segment.as_bytes().contains(&0) {
        return Err(AppError::PathTraversal);
    }

    // On Windows a segment holding ':' is a drive qualifier or an alternate
    // data stream, and `Path::join` honours it by discarding the base entirely.
    // On unix ':' is an ordinary filename byte, so this stays platform-gated.
    #[cfg(windows)]
    {
        if segment.as_bytes().contains(&b':') {
            return Err(AppError::PathTraversal);
        }
    }

    Ok(())
}

/// Turn a normalised key into an absolute path proven to live under `base`.
///
/// `canonicalize` resolves symlinks, junctions and 8.3 aliases to select an
/// in-root spelling. Hardlinks do not redirect a pathname. Cached resolutions
/// save this work; [`Root`] enforces containment again at each actual access.
///
/// `base` must already be canonical; [`crate::utils::cache::Store::new`]
/// guarantees it.
///
/// # Errors
///
/// [`AppError::PathTraversal`] if the resolved path leaves `base`, plus the
/// usual I/O mappings if it cannot be resolved at all.
pub fn resolve_blocking(base: &Path, key: &str) -> Result<PathBuf, AppError> {
    let target = if key.is_empty() {
        base.to_path_buf()
    } else {
        base.join(key)
    };

    let canonical = std::fs::canonicalize(target)?;

    if canonical.starts_with(base) {
        Ok(canonical)
    } else {
        Err(AppError::PathTraversal)
    }
}

/// The request key that names `path`.
///
/// Relative to `base`, segments joined by `/`, the empty string for `base`
/// itself. `None` if `path` is not under `base` or a segment is not UTF-8,
/// since no request could spell it.
pub fn key_of(base: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(base).ok()?;
    let mut key = String::with_capacity(relative.as_os_str().len());

    for segment in relative.components() {
        let std::path::Component::Normal(segment) = segment else {
            return None;
        };

        if !key.is_empty() {
            key.push('/');
        }

        key.push_str(segment.to_str()?);
    }

    Some(key)
}

/// Whether `canonical` is `key` spelled under `base`.
///
/// False when resolving went through a symlink. On Windows, where the
/// filesystem is case-insensitive and canonicalisation restores the on-disk
/// case, a key that differs only by ASCII case still spells it; a non-ASCII
/// case difference counts as an alias, which only costs the client a cache
/// entry.
pub fn spells(base: &Path, canonical: &Path, key: &str) -> bool {
    key_of(base, canonical).is_some_and(|spelled| {
        if cfg!(windows) {
            spelled.eq_ignore_ascii_case(key)
        } else {
            spelled == key
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> String {
        normalize(raw).expect("should normalise").into_owned()
    }

    fn rejected(raw: &str) -> bool {
        matches!(normalize(raw), Err(AppError::PathTraversal))
    }

    #[test]
    fn already_canonical_paths_are_borrowed() {
        // The point of the fast path: no allocation for the common request.
        assert!(matches!(normalize("a/b/c.txt"), Ok(Cow::Borrowed(_))));
        assert!(matches!(normalize("file.txt"), Ok(Cow::Borrowed(_))));
    }

    #[test]
    fn separators_and_noise_are_folded() {
        assert_eq!(key("a\\b\\c.txt"), "a/b/c.txt");
        assert_eq!(key("/a//b/"), "a/b");
        assert_eq!(key("./a/./b"), "a/b");
        assert_eq!(key("a/b/../c"), "a/c");
    }

    #[test]
    fn the_root_normalises_to_the_empty_key() {
        assert_eq!(key(""), "");
        assert_eq!(key("."), "");
        assert_eq!(key("/"), "");
        assert_eq!(key("a/.."), "");
        assert_eq!(key("a/../"), "");
    }

    #[test]
    fn dotdot_may_not_escape_the_root() {
        assert!(rejected(".."));
        assert!(rejected("../passwd"));
        assert!(rejected("/../passwd"));
        assert!(rejected("a/../../passwd"));
        assert!(rejected("..\\passwd"));
        assert!(rejected("a\\..\\..\\passwd"));
        assert!(rejected("a/./../../passwd"));
    }

    #[test]
    fn absurd_inputs_are_rejected_rather_than_worked_on() {
        assert!(rejected(&"a/".repeat(MAX_SEGMENTS + 1)));
        assert!(rejected(&"a".repeat(MAX_LEN + 1)));
        assert!(rejected("a\0b"));
    }

    #[test]
    #[cfg(windows)]
    fn drive_and_stream_qualifiers_are_rejected() {
        // `Path::join` honours these and would discard the base entirely.
        assert!(rejected("C:/Windows/win.ini"));
        assert!(rejected("C:\\Windows\\win.ini"));
        assert!(rejected("file.txt:hidden"));
    }

    /// The code the filesystem denies access with.
    #[cfg(unix)]
    const ACCESS_DENIED: i32 = libc::EACCES;

    #[cfg(windows)]
    const ACCESS_DENIED: i32 = windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED.cast_signed();

    /// How many times `access` walks the root for an operation that always
    /// fails with `error`.
    fn walks(error: impl Fn() -> std::io::Error) -> usize {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::write(base.join("file"), b"x").unwrap();
        let root = Root::new(&base).unwrap();
        let result = root.access(&base.join("file"), |_| Err::<(), _>(error()));
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        root.walks.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn a_denial_by_the_filesystem_is_not_retried() {
        assert_eq!(
            walks(|| std::io::Error::from_raw_os_error(ACCESS_DENIED)),
            1
        );
    }

    #[test]
    fn an_escape_refused_by_the_root_is_retried_once() {
        let escape = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "a path led outside of the filesystem",
            )
        };
        assert_eq!(walks(escape), 2);
    }

    #[cfg(target_os = "linux")]
    mod open_now {
        use super::*;
        use crate::utils::interleave::{self, Thread};
        use std::collections::BTreeSet;
        use std::io::Read as _;
        use std::os::unix::fs::symlink;
        use std::sync::{Arc, Mutex};

        /// What an open came to: the file's bytes, or why there are none.
        type Outcome = Result<String, std::io::ErrorKind>;

        fn text(mut file: std::fs::File) -> String {
            let mut text = String::new();
            file.read_to_string(&mut text).unwrap();
            text
        }

        /// A root holding `dir/file`, and beside it a directory outside the
        /// root with a `file` of its own.
        fn tree() -> (tempfile::TempDir, PathBuf, Root) {
            let temp = tempfile::tempdir().unwrap();
            let above = std::fs::canonicalize(temp.path()).unwrap();
            let base = above.join("root");
            std::fs::create_dir_all(base.join("dir")).unwrap();
            std::fs::create_dir(above.join("outside")).unwrap();
            std::fs::write(base.join("dir/file"), "inside").unwrap();
            std::fs::write(above.join("outside/file"), "outside").unwrap();
            let root = Root::new(&base).unwrap();
            (temp, base, root)
        }

        /// A symlink the kernel can follow without waiting: it will not have to
        /// write down when the link was last read, as that is in the future.
        fn link(target: impl AsRef<Path>, link: &Path) {
            use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, UTIME_OMIT, utimensat};

            symlink(target, link).unwrap();
            let soon = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
            let soon = soon.duration_since(std::time::UNIX_EPOCH).unwrap();
            let times = Timestamps {
                last_access: Timespec {
                    tv_sec: soon.as_secs().try_into().unwrap(),
                    tv_nsec: 0,
                },
                last_modification: Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                },
            };
            utimensat(CWD, link, &times, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        }

        #[test]
        fn a_cached_file_is_opened() {
            let (_temp, base, root) = tree();
            link("dir", &base.join("link"));

            for path in ["dir/file", "link/file"] {
                assert_eq!(
                    root.open_now(&base.join(path)).map(text).as_deref(),
                    Some("inside"),
                    "{path}"
                );
            }
        }

        #[test]
        fn nothing_outside_the_root_is_opened() {
            let (_temp, base, root) = tree();
            let outside = base.with_file_name("outside");
            link(&outside, &base.join("absolute"));
            link("../outside", &base.join("relative"));
            link("../../outside/file", &base.join("dir/file link"));
            link("/proc/self/root", &base.join("magic"));

            let magic = format!("magic{}/file", outside.display());

            for path in [
                "../outside/file",
                "dir/../../outside/file",
                "absolute/file",
                "relative/file",
                "dir/file link",
                &magic,
            ] {
                let path = base.join(path);
                assert_eq!(std::fs::read_to_string(&path).unwrap(), "outside");
                assert!(root.open_now(&path).is_none(), "{}", path.display());
            }
            assert!(root.open_now(&outside.join("file")).is_none());
        }

        #[test]
        fn only_a_regular_file_is_opened() {
            let (_temp, base, root) = tree();
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                base.join("fifo"),
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .unwrap();

            for path in ["fifo", "dir", "missing"] {
                assert!(root.open_now(&base.join(path)).is_none(), "{path}");
            }
        }

        #[test]
        fn a_filesystem_that_may_wait_is_left_alone() {
            assert!(!Root::new(Path::new("/proc")).unwrap().local);

            let (_temp, base, mut root) = tree();
            root.local = false;
            assert!(root.open_now(&base.join("dir/file")).is_none());
        }

        /// Makes `openat2` fail with `error` for the rest of this thread, and
        /// for the threads it starts.
        fn refuse_openat2(error: i32) {
            let statement = |code: u32, k: u32, skip: u8| libc::sock_filter {
                code: code.try_into().unwrap(),
                jt: 0,
                jf: skip,
                k,
            };
            let openat2 = libc::SYS_openat2.try_into().unwrap();
            let error = error.unsigned_abs();
            // The number of the call is what a filter's input starts with.
            let mut filter = [
                statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
                statement(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, openat2, 1),
                statement(libc::BPF_RET, libc::SECCOMP_RET_ERRNO | error, 0),
                statement(libc::BPF_RET, libc::SECCOMP_RET_ALLOW, 0),
            ];
            let program = libc::sock_fprog {
                len: filter.len().try_into().unwrap(),
                filter: filter.as_mut_ptr(),
            };

            // SAFETY: the program outlives the call, which copies it.
            let refused = unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                    && libc::prctl(
                        libc::PR_SET_SECCOMP,
                        libc::SECCOMP_MODE_FILTER,
                        &raw const program,
                    ) == 0
            };
            assert!(refused, "{}", std::io::Error::last_os_error());
        }

        // A kernel before 5.6 has no `openat2`, one before 5.12 refuses
        // `RESOLVE_CACHED`, and some sandboxes deny a call they do not know.
        #[test]
        fn without_the_call_the_open_is_left_to_the_other() {
            for error in [libc::ENOSYS, libc::EINVAL, libc::EPERM] {
                std::thread::spawn(move || {
                    let (_temp, base, root) = tree();
                    let path = base.join("dir/file");
                    assert!(root.open_now(&path).is_some());
                    refuse_openat2(error);
                    assert!(root.open_now(&path).is_none(), "{error}");

                    // cap-std has a way round this one, which it would keep to
                    // in every other test after `ENOSYS`.
                    if error == libc::EPERM {
                        assert_eq!(root.open(&path).map(text).unwrap(), "inside");
                    }
                })
                .join()
                .unwrap();
            }
        }

        // The directory of a file being opened is moved away, replaced by a
        // link out of the root, and then by a link to where it went. Whichever
        // of those steps an open falls between, in either way of opening, it
        // finds the file inside or nothing.
        #[test]
        fn no_order_of_a_swap_and_an_open_leads_outside() {
            let now = Arc::new(Mutex::new(BTreeSet::<Option<String>>::new()));
            let waited = Arc::new(Mutex::new(BTreeSet::<Outcome>::new()));

            interleave::explore(|| {
                let (temp, base, root) = tree();
                link("../outside", &base.join("out"));
                link(base.join("old"), &base.join("in"));
                let (seen_now, seen_waiting) = (Arc::clone(&now), Arc::clone(&waited));
                let path = base.join("dir/file");

                // Always both, so that what the kernel happens to have cached
                // does not change the steps there are.
                let open = Box::new(move || {
                    let opened = root.open_now(&path).map(text);
                    seen_now.lock().unwrap().insert(opened);
                    let opened = root.open(&path).map(text).map_err(|error| error.kind());
                    seen_waiting.lock().unwrap().insert(opened);
                }) as Thread;

                let swap = Box::new(move || {
                    for (from, to) in [
                        ("dir", "old"),
                        ("out", "dir"),
                        ("dir", "out"),
                        ("in", "dir"),
                    ] {
                        step(Shared::Disk);
                        std::fs::rename(base.join(from), base.join(to)).unwrap();
                    }
                }) as Thread;

                (vec![open, swap], move || drop(temp))
            });

            let inside = || "inside".to_owned();
            assert_eq!(*now.lock().unwrap(), [None, Some(inside())].into());
            assert_eq!(
                *waited.lock().unwrap(),
                [
                    Ok(inside()),
                    Err(std::io::ErrorKind::NotFound),
                    Err(std::io::ErrorKind::PermissionDenied),
                ]
                .into()
            );
        }
    }

    #[test]
    fn multibyte_names_survive_normalisation() {
        assert_eq!(key("/файл.txt"), "файл.txt");
        assert_eq!(key("a/😀.md"), "a/😀.md");
    }
}
