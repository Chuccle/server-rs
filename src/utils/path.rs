use crate::error::AppError;
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
#[cfg(all(test, feature = "loom"))]
use loom::sync::atomic::AtomicUsize;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
#[cfg(all(test, not(feature = "loom")))]
use std::sync::atomic::AtomicUsize;

/// Every directory is opened from the one above it, and no link is followed.
pub(crate) struct Root {
    #[cfg(windows)]
    base: PathBuf,
    directory: cap_std::fs::Dir,
    #[cfg(target_os = "linux")]
    local: bool,
    #[cfg(test)]
    pub(crate) walks: AtomicUsize,
}

impl Root {
    pub(crate) fn new(base: &Path) -> std::io::Result<Self> {
        let directory = cap_std::fs::Dir::open_ambient_dir(base, cap_std::ambient_authority())?;

        Ok(Self {
            #[cfg(windows)]
            base: base.to_path_buf(),
            #[cfg(target_os = "linux")]
            local: is_local(&directory),
            directory,
            #[cfg(test)]
            walks: AtomicUsize::new(0),
        })
    }

    #[cfg(windows)]
    pub(crate) fn spelling(&self, path: &Path) -> Result<PathBuf, AppError> {
        self.metadata(path)?;

        let canonical = if path.as_os_str().is_empty() {
            std::fs::canonicalize(&self.base)
        } else {
            std::fs::canonicalize(self.base.join(path))
        }?;

        canonical
            .strip_prefix(&self.base)
            .map(Path::to_path_buf)
            .map_err(|_| AppError::NotFound)
    }

    #[cfg(not(windows))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    pub(crate) fn spelling(&self, path: &Path) -> Result<PathBuf, AppError> {
        Ok(path.to_path_buf())
    }

    fn walk<T>(
        &self,
        path: &Path,
        operation: impl FnOnce(&cap_std::fs::Dir, &Path) -> std::io::Result<T>,
    ) -> Result<T, AppError> {
        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut above = None;

        for name in path.parent().into_iter().flat_map(Path::components) {
            let directory = above.as_ref().unwrap_or(&self.directory);
            let opened = directory
                .open_dir_nofollow(name)
                .map_err(|error| match error.into() {
                    AppError::NotFound => AppError::FolderNotFound,
                    error => error,
                })?;
            above = Some(opened);
        }

        Ok(operation(
            above.as_ref().unwrap_or(&self.directory),
            path.file_name().unwrap_or_else(|| ".".as_ref()).as_ref(),
        )?)
    }

    pub(crate) fn open(&self, path: &Path) -> Result<std::fs::File, AppError> {
        self.walk(path, |directory, name| {
            let file = open_regular(directory, name)?;

            if is_link(&file.metadata()?) {
                return Err(std::io::ErrorKind::NotFound.into());
            }

            Ok(file.into_std())
        })
    }

    /// `None` says only that this did not open it; [`Self::open`] settles why.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_now(&self, path: &Path) -> Option<std::fs::File> {
        use rustix::fs::{Mode, OFlags, ResolveFlags};

        if !self.local {
            return None;
        }

        let file = rustix::fs::openat2(
            &self.directory,
            path,
            // Without `NONBLOCK`, a FIFO or a lease would hold the caller.
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_XDEV
                | ResolveFlags::CACHED,
        )
        .map(std::fs::File::from)
        .ok()?;

        // `NONBLOCK` means nothing to a regular file, and only to one.
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || std::os::unix::fs::MetadataExt::nlink(&metadata) > 1 {
            return None;
        }

        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(file)
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)]
    pub(crate) const fn open_now(&self, _path: &Path) -> Option<std::fs::File> {
        None
    }

    pub(crate) fn open_dir(&self, path: &Path) -> Result<cap_std::fs::Dir, AppError> {
        self.walk(path, |directory, name| directory.open_dir_nofollow(name))
    }

    pub(crate) fn metadata(&self, path: &Path) -> Result<cap_std::fs::Metadata, AppError> {
        let metadata = self.walk(path, |directory, name| directory.symlink_metadata(name))?;

        if is_link(&metadata) {
            return Err(AppError::NotFound);
        }

        Ok(metadata)
    }
}

/// A directory's links are its own and its children's `..`.
pub(crate) fn is_link(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink() || !metadata.is_dir() && cap_fs_ext::MetadataExt::nlink(metadata) > 1
}

/// Opening a FIFO waits for a writer.
#[cfg(unix)]
fn open_regular(directory: &cap_std::fs::Dir, name: &Path) -> std::io::Result<cap_std::fs::File> {
    use cap_std::fs::OpenOptionsExt as _;

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);

    let file = match directory.open_with(name, options.clone().custom_flags(libc::O_NONBLOCK)) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            directory.open_with(name, &options)?
        }
        opened => opened?,
    };

    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(std::io::ErrorKind::NotFound.into())
    }
}

#[cfg(not(unix))]
fn open_regular(directory: &cap_std::fs::Dir, name: &Path) -> std::io::Result<cap_std::fs::File> {
    let mut options = cap_std::fs::OpenOptions::new();
    directory.open_with(name, options.read(true).follow(FollowSymlinks::No))
}

/// A network or FUSE filesystem asks its server even for a cached file.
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

const MAX_SEGMENTS: usize = 96;

const MAX_LEN: usize = 4096;

pub fn normalize(raw: &str) -> Result<Cow<'_, str>, AppError> {
    if raw.len() > MAX_LEN {
        return Err(AppError::PathTraversal);
    }

    let bytes = raw.as_bytes();
    let mut segments = [(0usize, 0usize); MAX_SEGMENTS];
    let mut depth = 0usize;

    let mut rewrite = false;

    let mut start = 0usize;
    for index in 0..=bytes.len() {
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

    // ':' is a drive or a stream on Windows, and `Path::join` would discard the
    // base.
    #[cfg(windows)]
    {
        if segment.as_bytes().contains(&b':') {
            return Err(AppError::PathTraversal);
        }
    }

    Ok(())
}

pub fn push(key: &mut String, name: &str) {
    if !key.is_empty() {
        key.push('/');
    }

    key.push_str(name);
}

pub fn key_of(base: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(base).ok()?;
    let mut key = String::with_capacity(relative.as_os_str().len());

    for segment in relative.components() {
        let std::path::Component::Normal(segment) = segment else {
            return None;
        };

        push(&mut key, segment.to_str()?);
    }

    Some(key)
}

pub fn spells(canonical: &Path, path: &Path) -> bool {
    canonical == path
        || cfg!(windows)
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
        assert!(rejected("C:/Windows/win.ini"));
        assert!(rejected("C:\\Windows\\win.ini"));
        assert!(rejected("file.txt:hidden"));
    }

    #[cfg(target_os = "linux")]
    mod open_now {
        use super::*;
        use std::cell::Cell;
        use std::collections::BTreeSet;
        use std::io::Read as _;
        use std::os::unix::fs::symlink;

        fn text(mut file: std::fs::File) -> String {
            let mut text = String::new();
            file.read_to_string(&mut text).unwrap();
            text
        }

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
            let (_temp, _, root) = tree();
            let file = root.open_now(Path::new("dir/file"));
            assert_eq!(file.map(text).as_deref(), Some("inside"));
        }

        #[test]
        fn no_link_is_opened_wherever_it_leads() {
            let (_temp, base, root) = tree();
            let outside = base.with_file_name("outside");
            link(&outside, &base.join("absolute"));
            link("../outside", &base.join("relative"));
            link("../../outside/file", &base.join("dir/file link"));
            link("/proc/self/root", &base.join("magic"));
            link("dir", &base.join("within"));
            std::fs::hard_link(outside.join("file"), base.join("hard")).unwrap();

            let magic = format!("magic{}/file", outside.display());

            for (path, missing) in [
                ("absolute/file", AppError::FolderNotFound),
                ("relative/file", AppError::FolderNotFound),
                ("dir/file link", AppError::NotFound),
                (&magic, AppError::FolderNotFound),
                ("within/file", AppError::FolderNotFound),
                ("hard", AppError::NotFound),
            ] {
                assert!(std::fs::read_to_string(base.join(path)).is_ok());
                let path = Path::new(path);
                assert!(root.open_now(path).is_none(), "{}", path.display());

                for error in [
                    root.open(path).unwrap_err(),
                    root.metadata(path).unwrap_err(),
                ] {
                    assert_eq!(error, missing);
                }
            }
        }

        #[test]
        fn nothing_above_the_root_is_opened() {
            let (_temp, base, root) = tree();
            let outside = base.with_file_name("outside/file");

            for path in [
                Path::new("../outside/file"),
                Path::new("dir/../../outside/file"),
                &outside,
            ] {
                assert!(root.open_now(path).is_none(), "{}", path.display());
                assert!(root.open(path).is_err(), "{}", path.display());
            }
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

        fn refuse_openat2(error: i32) {
            let statement = |code: u32, k: u32, skip: u8| libc::sock_filter {
                code: code.try_into().unwrap(),
                jt: 0,
                jf: skip,
                k,
            };
            let openat2 = libc::SYS_openat2.try_into().unwrap();
            let error = error.unsigned_abs();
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

        #[test]
        fn without_the_call_the_open_is_left_to_the_other() {
            for error in [libc::ENOSYS, libc::EINVAL, libc::EPERM] {
                std::thread::spawn(move || {
                    let (_temp, _, root) = tree();
                    let path = Path::new("dir/file");
                    assert!(root.open_now(path).is_some());
                    refuse_openat2(error);
                    assert!(root.open_now(path).is_none(), "{error}");

                    if error == libc::EPERM {
                        assert_eq!(root.open(path).map(text).unwrap(), "inside");
                    }
                })
                .join()
                .unwrap();
            }
        }

        #[test]
        fn no_order_of_a_swap_and_an_open_leads_outside() {
            const STEPS: [(&str, &str); 4] = [
                ("dir", "old"),
                ("out", "dir"),
                ("dir", "out"),
                ("in", "dir"),
            ];
            let mut now = BTreeSet::<Option<String>>::new();
            let mut waited = Vec::new();

            for first in 0..=STEPS.len() {
                for second in first..=STEPS.len() {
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

                    swap(first);
                    now.insert(root.open_now(path).map(text));
                    let opened = root.walk(path, |directory, name| {
                        swap(second);
                        open_regular(directory, name).map(cap_std::fs::File::into_std)
                    });
                    waited.push(opened.map(text));
                }
            }

            let inside = || "inside".to_owned();
            assert_eq!(now, [None, Some(inside())].into());
            assert!(waited.contains(&Ok(inside())));
            assert!(waited.contains(&Err(AppError::FolderNotFound)));
            waited.retain(|opened| ![Ok(inside()), Err(AppError::FolderNotFound)].contains(opened));
            assert_eq!(waited, []);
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
        assert_eq!(opened.unwrap_err(), AppError::NotFound);
    }

    #[test]
    fn multibyte_names_survive_normalisation() {
        assert_eq!(key("/файл.txt"), "файл.txt");
        assert_eq!(key("a/😀.md"), "a/😀.md");
    }
}
