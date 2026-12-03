//! Deferred readonly remounts (C `schedule_or_do_remount` / `finalize_mounts`).

use std::os::fd::OwnedFd;

use crate::mount::MountError;
use crate::mount_flags::ms;

/// Flags cleared then re-applied on remount (C `REMOUNT_CLEAR_FLAGS`).
#[cfg(target_os = "linux")]
const REMOUNT_CLEAR_FLAGS: u64 = ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC | 256; /* MS_NOSYMFOLLOW */

/// One queued remount (C `struct remount_s`).
#[derive(Debug)]
pub struct DeferredRemount {
    pub target: String,
    pub target_fd: Option<OwnedFd>,
    pub flags: u64,
}

/// Queue of RDONLY remounts applied after pivot (C `private_data->remounts`).
#[derive(Debug, Default)]
pub struct RemountQueue {
    items: Vec<DeferredRemount>,
}

impl RemountQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// C `schedule_or_do_remount` for RDONLY: queue with an `O_PATH` fd when
    /// possible; non-readonly remounts run immediately via `do_remount`.
    pub fn schedule_or_do(
        &mut self,
        target: &str,
        remount_flags: u64,
        defer_readonly: bool,
    ) -> Result<(), MountError> {
        let flags = (remount_flags | ms::REMOUNT)
            & !(ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE);
        if flags & ms::RDONLY == 0 || !defer_readonly {
            return do_remount(None, target, flags);
        }
        #[cfg(target_os = "linux")]
        {
            use libcrun_sys::rustix::fs::{Mode, OFlags, open};
            // The queue runs after pivot_root, where `target` no longer
            // resolves; without the fd the remount cannot be applied.
            let fd = open(target, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
                .map_err(|e| MountError::syscall(format!("open `{target}`"), e.raw_os_error()))?;
            self.items.push(DeferredRemount {
                target: target.to_string(),
                target_fd: Some(fd),
                flags,
            });
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            do_remount(None, target, flags)
        }
    }

    /// C `finalize_mounts` — prefer `mount_setattr` on the kept fd, else remount.
    pub fn finalize(mut self) -> Result<(), MountError> {
        let items = std::mem::take(&mut self.items);
        for r in items {
            do_remount(r.target_fd.as_ref(), &r.target, r.flags)?;
        }
        Ok(())
    }
}

const ALL_PROPAGATIONS_NO_REC: u64 = ms::SHARED | ms::PRIVATE | ms::SLAVE | ms::UNBINDABLE;
const ALL_PROPAGATIONS: u64 = ms::REC | ALL_PROPAGATIONS_NO_REC;

/// C `ms_flags_to_mount_attr`.
#[cfg(target_os = "linux")]
pub(crate) fn ms_flags_to_mount_attr(ms_flags: u64) -> u64 {
    use libcrun_sys::{
        MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME, MOUNT_ATTR_NOEXEC,
        MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY, MOUNT_ATTR_STRICTATIME,
    };

    let mut attr = 0u64;
    if ms_flags & ms::RDONLY != 0 {
        attr |= MOUNT_ATTR_RDONLY;
    }
    if ms_flags & ms::NOSUID != 0 {
        attr |= MOUNT_ATTR_NOSUID;
    }
    if ms_flags & ms::NODEV != 0 {
        attr |= MOUNT_ATTR_NODEV;
    }
    if ms_flags & ms::NOEXEC != 0 {
        attr |= MOUNT_ATTR_NOEXEC;
    }
    if ms_flags & ms::NOATIME != 0 {
        attr |= MOUNT_ATTR_NOATIME;
    }
    if ms_flags & ms::STRICTATIME != 0 {
        attr |= MOUNT_ATTR_STRICTATIME;
    }
    if ms_flags & ms::NODIRATIME != 0 {
        attr |= MOUNT_ATTR_NODIRATIME;
    }
    if ms_flags & 256 != 0 {
        attr |= MOUNT_ATTR_NOSYMFOLLOW;
    }
    attr
}

/// C `do_mount_setattr` — apply MS_* via `mount_setattr` on an open_tree fd.
#[cfg(target_os = "linux")]
pub fn do_mount_setattr(
    recursive: bool,
    target: &str,
    target_fd: impl std::os::fd::AsFd,
    clear: u64,
    set: u64,
) -> Result<(), MountError> {
    use libcrun_sys::{
        MOUNT_ATTR_ATIME, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODIRATIME, MOUNT_ATTR_RELATIME,
        MOUNT_ATTR_STRICTATIME, MountAttr, mount_setattr,
    };

    let set = set & !ms::BIND;
    let clear = clear & !ms::BIND;

    let mut attr = MountAttr {
        propagation: set & ALL_PROPAGATIONS_NO_REC,
        attr_set: ms_flags_to_mount_attr(set & !ALL_PROPAGATIONS),
        attr_clr: ms_flags_to_mount_attr(clear & !ALL_PROPAGATIONS),
        ..MountAttr::default()
    };

    // C: if any atime flag is set, rewrite ATIME anew (relatime default).
    let atime = ms::NOATIME | ms::NODIRATIME | ms::RELATIME | ms::STRICTATIME;
    if set & atime != 0 {
        attr.attr_set &= !(MOUNT_ATTR_ATIME | MOUNT_ATTR_NODIRATIME);
        if set & ms::STRICTATIME != 0 {
            attr.attr_set |= MOUNT_ATTR_STRICTATIME;
        } else if set & ms::NOATIME != 0 {
            attr.attr_set |= MOUNT_ATTR_NOATIME;
        } else {
            attr.attr_set |= MOUNT_ATTR_RELATIME;
        }
        if set & ms::NODIRATIME != 0 {
            attr.attr_set |= MOUNT_ATTR_NODIRATIME;
        }
        attr.attr_clr |= MOUNT_ATTR_ATIME | MOUNT_ATTR_NODIRATIME;
    } else if clear & (ms::NOATIME | ms::RELATIME | ms::STRICTATIME) != 0 {
        attr.attr_clr |= MOUNT_ATTR_ATIME;
    }

    mount_setattr(target_fd.as_fd(), recursive, &attr)
        .map_err(|e| MountError::syscall(format!("mount_setattr `/{target}`"), e.raw_os_error()))
}

#[cfg(not(target_os = "linux"))]
pub fn do_mount_setattr(
    _recursive: bool,
    _target: &str,
    _target_fd: i32,
    _clear: u64,
    _set: u64,
) -> Result<(), MountError> {
    Err(MountError::Message(
        "do_mount_setattr requires Linux".into(),
    ))
}

/// C `do_remount` — `mount_setattr` when an fd is available, else `mount(2)`.
pub fn do_remount(target_fd: Option<&OwnedFd>, target: &str, flags: u64) -> Result<(), MountError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsFd, AsRawFd};

        if let Some(fd) = target_fd {
            let set_flags = flags & !(ms::REMOUNT | ms::BIND);
            let clear_flags = REMOUNT_CLEAR_FLAGS & !set_flags;
            if do_mount_setattr(false, target, fd.as_fd(), clear_flags, set_flags).is_ok() {
                return Ok(());
            }
            let via = format!("/proc/self/fd/{}", fd.as_raw_fd());
            return remount_path(&via, flags);
        }

        remount_path(target, flags)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target_fd, target, flags);
        Err(MountError::Message("do_remount requires Linux".into()))
    }
}

#[cfg(target_os = "linux")]
fn remount_path(target: &str, flags: u64) -> Result<(), MountError> {
    use libcrun_sys::rustix::fs::statfs;
    use libcrun_sys::rustix::mount::{self, MountFlags};

    let remount = |f: u64| {
        mount::mount_remount(
            target,
            MountFlags::from_bits_truncate((f & !ms::REC) as u32),
            "",
        )
    };
    let Err(mut err) = remount(flags) else {
        return Ok(());
    };

    // C: merge locked flags from current mount and retry.
    let sfs = statfs(target)
        .map_err(|e| MountError::syscall(format!("statfs `{target}`"), e.raw_os_error()))?;
    let current = crate::mount_flags::mount_flags_from_statfs(sfs.f_flags as u64);
    let mut remount_flags = current & (ms::NOSUID | ms::NODEV | ms::NOEXEC | 256/* NOSYMFOLLOW */);
    let atime = ms::NOATIME | ms::NODIRATIME | ms::RELATIME | ms::STRICTATIME;
    if flags & atime == 0 {
        remount_flags |= current & atime;
    }
    if (flags | remount_flags) != flags {
        match remount(flags | remount_flags) {
            Ok(()) => return Ok(()),
            Err(e) => err = e,
        }
        if current & ms::RDONLY != 0 {
            match remount(flags | remount_flags | ms::RDONLY) {
                Ok(()) => return Ok(()),
                Err(e) => err = e,
            }
        }
    }
    Err(MountError::syscall(
        format!("remount `{target}`"),
        err.raw_os_error(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_finalize_ok() {
        assert!(RemountQueue::new().finalize().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ms_flags_maps_rdonly_nosuid() {
        let a = ms_flags_to_mount_attr(ms::RDONLY | ms::NOSUID);
        assert_ne!(a & libcrun_sys::MOUNT_ATTR_RDONLY, 0);
        assert_ne!(a & libcrun_sys::MOUNT_ATTR_NOSUID, 0);
    }
}
