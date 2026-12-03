//! OCI/crun mount option string → MS_* flag bits (C `libcrun_str2mount_flags`).
//!
//! Stored as raw `u64` so this module compiles on non-Linux hosts; convert with
//! rustix `MountFlags` only at the Linux mount call site.

bitflags::bitflags! {
    /// Extra crun mount options beyond kernel MS_* bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ExtraMountFlags: u32 {
        const TMPCOPYUP = 1 << 0;
        const RECURSIVE = 1 << 1;
        const IDMAP = 1 << 2;
        const COPY_SYMLINK = 1 << 3;
        const SRC_NOFOLLOW = 1 << 4;
        const DEST_NOFOLLOW = 1 << 5;
    }
}

/// Linux `MS_*` values used by crun (from `<sys/mount.h>`).
pub mod ms {
    pub const RDONLY: u64 = 1;
    pub const NOSUID: u64 = 2;
    pub const NODEV: u64 = 4;
    pub const NOEXEC: u64 = 8;
    pub const SYNCHRONOUS: u64 = 16;
    pub const REMOUNT: u64 = 32;
    pub const MANDLOCK: u64 = 64;
    pub const DIRSYNC: u64 = 128;
    pub const NOATIME: u64 = 1024;
    pub const NODIRATIME: u64 = 2048;
    pub const BIND: u64 = 4096;
    pub const REC: u64 = 16384;
    pub const SILENT: u64 = 32768;
    pub const POSIXACL: u64 = 1 << 16;
    pub const UNBINDABLE: u64 = 1 << 17;
    pub const PRIVATE: u64 = 1 << 18;
    pub const SLAVE: u64 = 1 << 19;
    pub const SHARED: u64 = 1 << 20;
    pub const RELATIME: u64 = 1 << 21;
    pub const STRICTATIME: u64 = 1 << 24;
    pub const LAZYTIME: u64 = 1 << 25;
}

const PROPAGATION: u64 = ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE | ms::REC;

#[derive(Debug, Clone, Copy)]
struct MountOption {
    clear: bool,
    flags: u64,
    extra: ExtraMountFlags,
}

/// Parsed aggregate of OCI mount `options`.
#[derive(Debug, Clone, Default)]
pub struct ParsedMountOptions {
    pub flags: u64,
    pub propagation: u64,
    pub extra: ExtraMountFlags,
    /// Recursive clear bits from `r*` options (C `rec_clear` / `OPTION_RECURSIVE`).
    pub rec_clear: u64,
    /// Recursive set bits from `r*` options (C `rec_set` / `OPTION_RECURSIVE`).
    pub rec_set: u64,
    /// Data/options not consumed as flags (e.g. `size=…` for tmpfs).
    pub data: Vec<String>,
    /// True when any option other than bind/rbind/propagation was parsed
    /// (C `has_mount_flag_options`) — including clears like `dev`/`suid`/`exec`.
    pub has_flag_options: bool,
}

fn lookup(name: &str) -> Option<MountOption> {
    let (clear, flags, extra) = match name {
        "defaults" => (false, 0, ExtraMountFlags::empty()),
        "bind" => (false, ms::BIND, ExtraMountFlags::empty()),
        "rbind" => (false, ms::BIND | ms::REC, ExtraMountFlags::empty()),
        "ro" => (false, ms::RDONLY, ExtraMountFlags::empty()),
        "rw" => (true, ms::RDONLY, ExtraMountFlags::empty()),
        "suid" => (true, ms::NOSUID, ExtraMountFlags::empty()),
        "nosuid" => (false, ms::NOSUID, ExtraMountFlags::empty()),
        "dev" => (true, ms::NODEV, ExtraMountFlags::empty()),
        "nodev" => (false, ms::NODEV, ExtraMountFlags::empty()),
        "exec" => (true, ms::NOEXEC, ExtraMountFlags::empty()),
        "noexec" => (false, ms::NOEXEC, ExtraMountFlags::empty()),
        "sync" => (false, ms::SYNCHRONOUS, ExtraMountFlags::empty()),
        "async" => (true, ms::SYNCHRONOUS, ExtraMountFlags::empty()),
        "dirsync" => (false, ms::DIRSYNC, ExtraMountFlags::empty()),
        "remount" => (false, ms::REMOUNT, ExtraMountFlags::empty()),
        "mand" => (false, ms::MANDLOCK, ExtraMountFlags::empty()),
        "nomand" => (true, ms::MANDLOCK, ExtraMountFlags::empty()),
        "atime" => (true, ms::NOATIME, ExtraMountFlags::empty()),
        "noatime" => (false, ms::NOATIME, ExtraMountFlags::empty()),
        "diratime" => (true, ms::NODIRATIME, ExtraMountFlags::empty()),
        "nodiratime" => (false, ms::NODIRATIME, ExtraMountFlags::empty()),
        "relatime" => (false, ms::RELATIME, ExtraMountFlags::empty()),
        "norelatime" => (true, ms::RELATIME, ExtraMountFlags::empty()),
        "strictatime" => (false, ms::STRICTATIME, ExtraMountFlags::empty()),
        "nostrictatime" => (true, ms::STRICTATIME, ExtraMountFlags::empty()),
        "shared" => (false, ms::SHARED, ExtraMountFlags::empty()),
        "rshared" => (false, ms::SHARED | ms::REC, ExtraMountFlags::empty()),
        "slave" => (false, ms::SLAVE, ExtraMountFlags::empty()),
        "rslave" => (false, ms::SLAVE | ms::REC, ExtraMountFlags::empty()),
        "private" => (false, ms::PRIVATE, ExtraMountFlags::empty()),
        "rprivate" => (false, ms::PRIVATE | ms::REC, ExtraMountFlags::empty()),
        "unbindable" => (false, ms::UNBINDABLE, ExtraMountFlags::empty()),
        "runbindable" => (false, ms::UNBINDABLE | ms::REC, ExtraMountFlags::empty()),
        "rro" => (false, ms::RDONLY, ExtraMountFlags::RECURSIVE),
        "rrw" => (true, ms::RDONLY, ExtraMountFlags::RECURSIVE),
        "rnosuid" => (false, ms::NOSUID, ExtraMountFlags::RECURSIVE),
        "rsuid" => (true, ms::NOSUID, ExtraMountFlags::RECURSIVE),
        "rnodev" => (false, ms::NODEV, ExtraMountFlags::RECURSIVE),
        "rdev" => (true, ms::NODEV, ExtraMountFlags::RECURSIVE),
        "rnoexec" => (false, ms::NOEXEC, ExtraMountFlags::RECURSIVE),
        "rexec" => (true, ms::NOEXEC, ExtraMountFlags::RECURSIVE),
        "tmpcopyup" => (false, 0, ExtraMountFlags::TMPCOPYUP),
        "idmap" => (false, 0, ExtraMountFlags::IDMAP),
        "copy-symlink" => (false, 0, ExtraMountFlags::COPY_SYMLINK),
        "src-nofollow" => (false, 0, ExtraMountFlags::SRC_NOFOLLOW),
        "dest-nofollow" => (false, 0, ExtraMountFlags::DEST_NOFOLLOW),
        "iversion" | "noiversion" | "silent" | "loud" => (false, 0, ExtraMountFlags::empty()),
        _ => return None,
    };
    Some(MountOption {
        clear,
        flags,
        extra,
    })
}

/// Whether `options` describe a bind/rbind mount (C `is_bind_mount`).
///
/// Returns `(is_bind, recursive, src_nofollow)`.
pub fn is_bind_mount(options: Option<&[String]>) -> (bool, bool, bool) {
    let Some(options) = options else {
        return (false, false, false);
    };
    let mut is_bind = false;
    let mut recursive = false;
    let mut src_nofollow = false;
    for opt in options {
        match opt.as_str() {
            "bind" => is_bind = true,
            "rbind" => {
                is_bind = true;
                recursive = true;
            }
            "src-nofollow" => src_nofollow = true,
            _ => {}
        }
    }
    (is_bind, recursive, src_nofollow)
}

/// Flags explicitly cleared by mount options (C loop in `get_bind_mount_locked_flags`).
///
/// Skips recursive (`r*`) option variants, matching C `OPTION_RECURSIVE`.
pub fn cleared_mount_flags(options: &[String]) -> u64 {
    let mut cleared = 0u64;
    for opt in options {
        let Some(o) = lookup(opt) else {
            continue;
        };
        if o.extra.contains(ExtraMountFlags::RECURSIVE) {
            continue;
        }
        if o.clear {
            cleared |= o.flags;
        } else {
            cleared &= !o.flags;
        }
    }
    cleared
}

/// C `mount_flags_from_statfs` — map `statfs`/`statvfs` mount flags to `MS_*`.
///
/// When neither `noatime` nor `relatime` is set, adds `MS_STRICTATIME` (C).
pub fn mount_flags_from_statfs(f_flags: u64) -> u64 {
    // `statfs.f_flags` carries ST_* values (<sys/statvfs.h>); several differ
    // from the MS_* bit of the same name.
    const ST_RDONLY: u64 = 0x0001;
    const ST_NOSUID: u64 = 0x0002;
    const ST_NODEV: u64 = 0x0004;
    const ST_NOEXEC: u64 = 0x0008;
    const ST_NOATIME: u64 = 0x0400;
    const ST_NODIRATIME: u64 = 0x0800;
    const ST_RELATIME: u64 = 0x1000;
    const ST_NOSYMFOLLOW: u64 = 0x2000;
    const MS_NOSYMFOLLOW: u64 = 256;

    let map = [
        (ST_RDONLY, ms::RDONLY),
        (ST_NOSUID, ms::NOSUID),
        (ST_NODEV, ms::NODEV),
        (ST_NOEXEC, ms::NOEXEC),
        (ST_NOSYMFOLLOW, MS_NOSYMFOLLOW),
        (ST_NOATIME, ms::NOATIME),
        (ST_NODIRATIME, ms::NODIRATIME),
        (ST_RELATIME, ms::RELATIME),
    ];
    let mut flags = 0u64;
    for (st, ms_bit) in map {
        if f_flags & st != 0 {
            flags |= ms_bit;
        }
    }
    if flags & (ms::NOATIME | ms::RELATIME) == 0 {
        flags |= ms::STRICTATIME;
    }
    flags
}

/// C `get_bind_mount_locked_flags` — in a userns, keep source `ro/nosuid/nodev/noexec`
/// that the mount options did not clear (kernel forbids dropping them on inherited mounts).
#[cfg(target_os = "linux")]
pub fn get_bind_mount_locked_flags(
    source: &str,
    source_fd: Option<&std::os::fd::OwnedFd>,
    options: &[String],
) -> u64 {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{fstatfs, statfs};

    let sfs = if let Some(fd) = source_fd {
        fstatfs(fd.as_fd()).ok()
    } else {
        statfs(source).ok()
    };
    let Some(sfs) = sfs else {
        return 0;
    };
    let src_flags = sfs.f_flags as u64;
    let lockable = ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC;
    let cleared = cleared_mount_flags(options);
    src_flags & lockable & !cleared
}

#[cfg(not(target_os = "linux"))]
pub fn get_bind_mount_locked_flags(
    _source: &str,
    _source_fd: Option<&std::os::fd::OwnedFd>,
    _options: &[String],
) -> u64 {
    0
}

/// C `get_default_flags` — used only when OCI mount `options` is omitted (`None`).
///
/// Returns `(flags, data)`. Empty `options: []` must **not** call this (C treats
/// a present empty array as no defaults).
pub fn get_default_flags(destination: &str, host_uid: u32) -> (u64, Vec<String>) {
    match destination {
        "/proc" => (0, Vec::new()),
        "/dev/cgroup" | "/sys/fs/cgroup" => (
            ms::NOEXEC | ms::NOSUID | ms::STRICTATIME,
            vec!["none,name=".into()],
        ),
        "/dev" => (ms::NOEXEC | ms::STRICTATIME, vec!["mode=755".into()]),
        "/dev/shm" => (
            ms::NOEXEC | ms::NOSUID | ms::NODEV,
            vec!["mode=1777,size=65536k".into()],
        ),
        "/dev/mqueue" => (ms::NOEXEC | ms::NOSUID | ms::NODEV, Vec::new()),
        "/dev/pts" => {
            let data = if host_uid == 0 {
                "newinstance,ptmxmode=0666,mode=620,gid=5"
            } else {
                "newinstance,ptmxmode=0666,mode=620"
            };
            (ms::NOEXEC | ms::NOSUID, vec![data.into()])
        }
        "/sys" => (ms::NOEXEC | ms::NOSUID | ms::NODEV, Vec::new()),
        _ => (0, Vec::new()),
    }
}

/// Parse OCI mount options into kernel flags + leftover data strings.
pub fn parse_mount_options(options: &[String]) -> ParsedMountOptions {
    let mut out = ParsedMountOptions::default();
    for opt in options {
        if let Some(o) = lookup(opt) {
            out.extra |= o.extra;
            // C `get_mount_flags`: recursive options also feed `rec_clear`/`rec_set`.
            if o.extra.contains(ExtraMountFlags::RECURSIVE) {
                if o.clear {
                    out.rec_clear |= o.flags;
                } else {
                    out.rec_set |= o.flags;
                }
            }
            if o.flags != 0 && (o.flags & !PROPAGATION) == 0 {
                if !o.clear {
                    out.propagation |= o.flags;
                }
            } else if o.clear {
                // Clear options (dev/suid/exec/rw/…) still count as flag options.
                if o.flags & !(ms::BIND | PROPAGATION) != 0 {
                    out.has_flag_options = true;
                }
                out.flags &= !o.flags;
            } else {
                if o.flags & !(ms::BIND | PROPAGATION) != 0 {
                    out.has_flag_options = true;
                }
                // C `get_mount_flag_from_option`: MS_SYNCHRONOUS / MS_DIRSYNC cannot
                // be set via fsmount attr_flags alone — also pass as fsconfig data.
                if !o.clear {
                    if o.flags & ms::SYNCHRONOUS != 0 && out.flags & ms::SYNCHRONOUS == 0 {
                        out.data.push("sync".into());
                    }
                    if o.flags & ms::DIRSYNC != 0 && out.flags & ms::DIRSYNC == 0 {
                        out.data.push("dirsync".into());
                    }
                }
                out.flags |= o.flags;
            }
        } else {
            out.data.push(opt.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_flags_from_statfs_strictatime() {
        const ST_NOSUID: u64 = 0x0002;
        const ST_RELATIME: u64 = 0x1000;
        let only_nosuid = mount_flags_from_statfs(ST_NOSUID);
        assert_eq!(only_nosuid & ms::NOSUID, ms::NOSUID);
        assert_eq!(only_nosuid & ms::STRICTATIME, ms::STRICTATIME);
        let with_relatime = mount_flags_from_statfs(ST_NOSUID | ST_RELATIME);
        assert_eq!(with_relatime & ms::STRICTATIME, 0);
        assert_eq!(with_relatime & ms::RELATIME, ms::RELATIME);
    }

    #[test]
    fn mount_flags_from_statfs_uses_st_values() {
        // btrfs root as reported by the kernel: ST_VALID | ST_RELATIME.
        let f = mount_flags_from_statfs(0x0020 | 0x1000);
        assert_eq!(f, ms::RELATIME);
        // ST_NOSYMFOLLOW (0x2000) maps to MS_NOSYMFOLLOW (256); ST_APPEND (256) does not.
        assert_eq!(mount_flags_from_statfs(0x2000 | 0x1000) & 256, 256);
        assert_eq!(mount_flags_from_statfs(0x0100 | 0x1000) & 256, 0);
        assert_eq!(
            mount_flags_from_statfs(0x0001 | 0x0004 | 0x0400),
            ms::RDONLY | ms::NODEV | ms::NOATIME
        );
    }

    #[test]
    fn parses_bind_ro() {
        let opts = parse_mount_options(&[
            "rbind".into(),
            "ro".into(),
            "nosuid".into(),
            "size=64m".into(),
        ]);
        assert_eq!(opts.flags & ms::BIND, ms::BIND);
        assert_eq!(opts.flags & ms::RDONLY, ms::RDONLY);
        assert_eq!(opts.flags & ms::NOSUID, ms::NOSUID);
        assert_eq!(opts.flags & ms::REC, ms::REC);
        assert_eq!(opts.data, vec!["size=64m".to_string()]);
    }

    #[test]
    fn rw_clears_ro() {
        let opts = parse_mount_options(&["ro".into(), "rw".into()]);
        assert_eq!(opts.flags & ms::RDONLY, 0);
    }

    #[test]
    fn recursive_options_feed_rec_clear_set() {
        // C `get_mount_flags` only ORs into `rec_set` / `rec_clear`; a later
        // `rrw` does not retract the bit an earlier `rro` put in `rec_set`.
        let opts = parse_mount_options(&["rbind".into(), "rro".into(), "rrw".into()]);
        assert_eq!(opts.rec_set & ms::RDONLY, ms::RDONLY);
        assert_eq!(opts.rec_clear & ms::RDONLY, ms::RDONLY);
        assert_eq!(opts.flags & ms::RDONLY, 0);
        let set_only = parse_mount_options(&["rro".into(), "rnosuid".into()]);
        assert_eq!(
            set_only.rec_set & (ms::RDONLY | ms::NOSUID),
            ms::RDONLY | ms::NOSUID
        );
        assert_eq!(set_only.rec_clear, 0);
    }

    #[test]
    fn default_flags_dev_shm_and_pts() {
        let (flags, data) = get_default_flags("/dev/shm", 0);
        assert_eq!(
            flags & (ms::NOEXEC | ms::NOSUID | ms::NODEV),
            ms::NOEXEC | ms::NOSUID | ms::NODEV
        );
        assert_eq!(data, vec!["mode=1777,size=65536k".to_string()]);
        let (_, pts_root) = get_default_flags("/dev/pts", 0);
        assert!(pts_root[0].contains("gid=5"));
        let (_, pts_user) = get_default_flags("/dev/pts", 1000);
        assert!(!pts_user[0].contains("gid=5"));
        assert_eq!(get_default_flags("/proc", 0), (0, Vec::new()));
    }

    #[test]
    fn detects_bind_mount() {
        assert_eq!(
            is_bind_mount(Some(&["rbind".into(), "src-nofollow".into()])),
            (true, true, true)
        );
        assert_eq!(is_bind_mount(Some(&["ro".into()])), (false, false, false));
        assert_eq!(is_bind_mount(Some(&["bind".into()])), (true, false, false));
    }

    #[test]
    fn cleared_flags_track_rw_dev() {
        let cleared = cleared_mount_flags(&["ro".into(), "rw".into(), "dev".into()]);
        assert_eq!(cleared & ms::RDONLY, ms::RDONLY);
        assert_eq!(cleared & ms::NODEV, ms::NODEV);
        // Recursive clears are ignored.
        let cleared = cleared_mount_flags(&["rrw".into()]);
        assert_eq!(cleared, 0);
    }
}
