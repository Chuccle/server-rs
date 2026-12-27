//! The flat metadata record listings and lookups are answered from.

use crate::utils::windows::time::file_time;

/// One filesystem entry, reduced to the five scalars the wire schema carries
/// and whether they are a symlink's own.
///
/// `Copy` and free of pointers on purpose: directory children are held in one
/// slice, each beside its name, so a listing walk reads metadata in order
/// instead of chasing a pointer per entry for it.
///
/// Timestamps are Windows `FILETIME` ticks (100 ns since 1601) because that is
/// what the schema declares; see [`file_time`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RawMeta {
    pub size: u64,
    pub created: u64,
    pub modified: u64,
    pub accessed: u64,
    pub is_dir: bool,
    /// Nothing but a listing's own child is: every other lookup follows it.
    pub is_link: bool,
}

impl RawMeta {
    /// A filesystem that does not record when an entry was created or read
    /// answers with when it was modified, so that an entry nobody touched
    /// reads the same every time it is asked for.
    #[inline]
    pub(crate) fn from_cap(metadata: &cap_std::fs::Metadata) -> Self {
        let modified = metadata
            .modified()
            .map_or(std::time::UNIX_EPOCH, cap_std::time::SystemTime::into_std);
        let or_modified = |time: std::io::Result<cap_std::time::SystemTime>| {
            file_time(time.map_or(modified, cap_std::time::SystemTime::into_std))
        };

        Self {
            size: metadata.len(),
            created: or_modified(metadata.created()),
            modified: file_time(modified),
            accessed: or_modified(metadata.accessed()),
            is_dir: metadata.is_dir(),
            is_link: metadata.is_symlink(),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    // procfs records no creation times, so it stands in for a filesystem that
    // does not: "now" there would give an unchanged entry a new creation time
    // with every scan.
    #[test]
    fn an_unrecorded_creation_time_is_the_modification_time() {
        let proc =
            cap_std::fs::Dir::open_ambient_dir("/proc", cap_std::ambient_authority()).unwrap();
        let metadata = proc.metadata("version").unwrap();
        assert!(metadata.created().is_err(), "procfs records one after all");

        let meta = RawMeta::from_cap(&metadata);
        assert_eq!(meta.created, meta.modified);
    }
}
