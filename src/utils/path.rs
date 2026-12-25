//! Request-path handling.
//!
//! Normalisation is purely lexical: no syscalls, and no heap traffic at all
//! when the request is already in canonical form (the overwhelmingly common
//! case). The resulting key is what the caches are keyed on, which is what lets
//! a warm request reach its payload without ever calling `canonicalize`.

use crate::error::AppError;
#[cfg(all(test, feature = "loom"))]
use loom::sync::atomic::AtomicUsize;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
#[cfg(all(test, not(feature = "loom")))]
use std::sync::atomic::AtomicUsize;

/// Filesystem access stays beneath this opened export root even when a cached
/// pathname is renamed or replaced. Canonicalisation selects an in-root name;
/// capability operations enforce the boundary at the actual access.
pub(crate) struct Root {
    base: PathBuf,
    directory: cap_std::fs::Dir,
    /// Whether an open whose path is cached never waits; see [`Self::open_now`].
    #[cfg(target_os = "linux")]
    local: bool,
    /// Times the disk was gone to, retries included, but not an
    /// [`Self::open_now`] that opened nothing. It also shows loom that each is a
    /// step, and one that a change to the files does not commute with.
    #[cfg(test)]
    pub(crate) walks: AtomicUsize,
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
            walks: AtomicUsize::new(0),
        })
    }

    /// The canonical path of `path`, both below the root.
    ///
    /// `canonicalize` resolves symlinks, junctions and 8.3 aliases to select an
    /// in-root spelling. Hardlinks do not redirect a pathname. The containment
    /// check here is not what enforces it: every access does so again.
    ///
    /// # Errors
    ///
    /// [`AppError::PathTraversal`] if it leaves the root, plus the usual I/O
    /// mappings if it cannot be resolved at all.
    pub(crate) fn resolve(&self, path: &Path) -> Result<PathBuf, AppError> {
        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let canonical = if path.as_os_str().is_empty() {
            std::fs::canonicalize(&self.base)
        } else {
            std::fs::canonicalize(self.base.join(path))
        }?;

        canonical
            .strip_prefix(&self.base)
            .map(Path::to_path_buf)
            .map_err(|_| AppError::PathTraversal)
    }

    /// cap-std rejects absolute symlinks. A name may contain one pointing inside
    /// the root, so retry once using its current canonical spelling. The retry
    /// still accesses through the capability, never an ambient open of the
    /// newly canonicalised pathname.
    ///
    /// cap-std refuses an escape with an error of its own, which carries no
    /// OS code; one that does is the filesystem denying access, which a second
    /// spelling cannot change.
    fn access<T>(
        &self,
        path: &Path,
        operation: impl Fn(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let walk = |path: &Path| {
            #[cfg(test)]
            self.walks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            operation(if path.as_os_str().is_empty() {
                Path::new(".")
            } else {
                path
            })
        };

        let result = walk(path);

        if result.as_ref().is_err_and(|error| {
            error.kind() == std::io::ErrorKind::PermissionDenied && error.raw_os_error().is_none()
        }) && let Ok(canonical) = self.resolve(path)
        {
            return walk(&canonical);
        }

        result
    }

    pub(crate) fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        self.access(path, |relative| self.open_regular(relative))
    }

    /// Opening a FIFO waits for a writer, which would keep the thread for good.
    #[cfg(unix)]
    fn open_regular(&self, relative: &Path) -> std::io::Result<std::fs::File> {
        use cap_std::fs::OpenOptionsExt as _;

        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);

        let file = match self
            .directory
            .open_with(relative, options.clone().custom_flags(libc::O_NONBLOCK))
        {
            // Only a regular file can be leased, and its holder has to let go.
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                self.directory.open_with(relative, &options)?
            }
            opened => opened?,
        };

        if file.metadata()?.is_file() {
            Ok(file.into_std())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    }

    #[cfg(not(unix))]
    fn open_regular(&self, relative: &Path) -> std::io::Result<std::fs::File> {
        self.directory
            .open(relative)
            .map(cap_std::fs::File::into_std)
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

        let file = rustix::fs::openat2(
            &self.directory,
            path,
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

/// Whether `canonical` is `path` itself.
///
/// False when resolving went through a symlink. On Windows, where the
/// filesystem is case-insensitive and canonicalisation restores the on-disk
/// case, a path that differs only by ASCII case still is; a non-ASCII case
/// difference counts as an alias, which only costs the client a cache entry.
pub fn spells(canonical: &Path, path: &Path) -> bool {
    canonical == path
        || cfg!(windows)
            // Collected, so that both have the same separators.
            && path
                .components()
                .collect::<PathBuf>()
                .as_os_str()
                .eq_ignore_ascii_case(canonical)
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
        let result = root.access(Path::new("file"), |_| Err::<(), _>(error()));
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
        // Its path is resolved in between.
        assert_eq!(walks(escape), 3);
    }

    #[cfg(target_os = "linux")]
    mod open_now {
        use super::*;
        use std::cell::Cell;
        use std::collections::BTreeSet;
        use std::io::Read as _;
        use std::os::unix::fs::symlink;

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
                    root.open_now(Path::new(path)).map(text).as_deref(),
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
                let led_to = std::fs::read_to_string(base.join(path)).unwrap();
                assert_eq!(led_to, "outside");
                assert!(root.open_now(Path::new(path)).is_none(), "{path}");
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
                assert!(root.open_now(Path::new(path)).is_none(), "{path}");
            }
        }

        #[test]
        fn a_filesystem_that_may_wait_is_left_alone() {
            assert!(!Root::new(Path::new("/proc")).unwrap().local);

            let (_temp, _, mut root) = tree();
            root.local = false;
            assert!(root.open_now(Path::new("dir/file")).is_none());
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
                    let (_temp, _, root) = tree();
                    let path = Path::new("dir/file");
                    assert!(root.open_now(path).is_some());
                    refuse_openat2(error);
                    assert!(root.open_now(path).is_none(), "{error}");

                    // cap-std has a way round this one, which it would keep to
                    // in every other test after `ENOSYS`.
                    if error == libc::EPERM {
                        assert_eq!(root.open(path).map(text).unwrap(), "inside");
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
            const STEPS: [(&str, &str); 4] = [
                ("dir", "old"),
                ("out", "dir"),
                ("dir", "out"),
                ("in", "dir"),
            ];
            let mut now = BTreeSet::<Option<String>>::new();
            let mut waited = BTreeSet::<Outcome>::new();

            // How many steps are done by the first look, by when the root asks
            // where the path leads, and by the second look.
            for first in 0..=STEPS.len() {
                for asked in first..=STEPS.len() {
                    for second in asked..=STEPS.len() {
                        let (_temp, base, root) = tree();
                        link("../outside", &base.join("out"));
                        link(base.join("old"), &base.join("in"));
                        let path = Path::new("dir/file");
                        let done = Cell::new(0);
                        let swap = |until| {
                            for (from, to) in &STEPS[done.replace(until)..until] {
                                std::fs::rename(base.join(from), base.join(to)).unwrap();
                            }
                        };
                        let looks = Cell::new(0);

                        swap(first);
                        now.insert(root.open_now(path).map(text));
                        let opened = root.access(path, |relative| {
                            if looks.replace(looks.get() + 1) == 1 {
                                swap(second);
                            }
                            let opened = root.directory.open(relative);
                            if looks.get() == 1 {
                                swap(asked);
                            }
                            opened.map(cap_std::fs::File::into_std)
                        });
                        waited.insert(opened.map(text).map_err(|error| error.kind()));
                    }
                }
            }

            let inside = || "inside".to_owned();
            assert_eq!(now, [None, Some(inside())].into());
            assert_eq!(
                waited,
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
    #[cfg(unix)]
    fn a_fifo_is_refused_rather_than_waited_for() {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let fifo = base.join("fifo");
        let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: the name is a C string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let (sent, opened) = std::sync::mpsc::channel();
        std::thread::spawn(move || sent.send(Root::new(&base).unwrap().open(Path::new("fifo"))));

        let opened = opened
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("it waits for a writer");
        assert_eq!(opened.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn multibyte_names_survive_normalisation() {
        assert_eq!(key("/файл.txt"), "файл.txt");
        assert_eq!(key("a/😀.md"), "a/😀.md");
    }
}
