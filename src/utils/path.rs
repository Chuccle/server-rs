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
    /// Times the disk was gone to, retries included. It also shows loom that
    /// each is a step, and one that a change to the files does not commute with.
    #[cfg(test)]
    pub(crate) walks: AtomicUsize,
}

impl Root {
    pub(crate) fn new(base: &Path) -> std::io::Result<Self> {
        Ok(Self {
            base: base.to_path_buf(),
            directory: cap_std::fs::Dir::open_ambient_dir(base, cap_std::ambient_authority())?,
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

    pub(crate) fn open_dir(&self, path: &Path) -> std::io::Result<cap_std::fs::Dir> {
        self.access(path, |relative| self.directory.open_dir(relative))
    }

    pub(crate) fn metadata(&self, path: &Path) -> std::io::Result<cap_std::fs::Metadata> {
        self.access(path, |relative| self.directory.metadata(relative))
    }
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
