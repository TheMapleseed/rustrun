//! Deferred readonly remounts (C `schedule_or_do_remount` / `finalize_mounts`).

use std::os::fd::OwnedFd;

use crate::mount::MountError;
use crate::mount_flags::ms;

/// Flags cleared then re-applied on remount (C `REMOUNT_CLEAR_FLAGS`).
#[cfg(target_os = "linux")]
const REMOUNT_CLEAR_FLAGS: u64 =
    ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC | 256; /* MS_NOSYMFOLLOW */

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
        let flags =
            (remount_flags | ms::REMOUNT) & !(ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE);
        if flags & ms::RDONLY == 0 || !defer_readonly {
            return do_remount(None, target, flags);
        }
        #[cfg(target_os = "linux")]
        {
            use libcrun_sys::rustix::fs::{Mode, OFlags, open};
            let fd = open(target, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok();
            self.items.push(DeferredRemount {
                target: target.to_string(),
                target_fd: fd,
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

/// C `ms_flags_to_mount_attr` (subset used for remount).
#[cfg(target_os = "linux")]
fn ms_flags_to_mount_attr(ms_flags: u64) -> u64 {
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

/// C `do_remount` — `mount_setattr` when an fd is available, else `mount(2)`.
pub fn do_remount(
    target_fd: Option<&OwnedFd>,
    target: &str,
    flags: u64,
) -> Result<(), MountError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsFd, AsRawFd};

        use libcrun_sys::{MountAttr, mount_setattr};

        if let Some(fd) = target_fd {
            let set_flags = flags & !(ms::REMOUNT | ms::BIND);
            let clear_flags = REMOUNT_CLEAR_FLAGS & !set_flags;
            let mut attr = MountAttr::default();
            attr.attr_set = ms_flags_to_mount_attr(set_flags);
            attr.attr_clr = ms_flags_to_mount_attr(clear_flags);
            if mount_setattr(fd.as_fd(), false, &attr).is_ok() {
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

    let mf = MountFlags::from_bits_truncate((flags & !ms::REC) as u32);
    if mount::mount_remount(target, mf, "").is_ok() {
        return Ok(());
    }

    // C: merge locked flags from current mount and retry.
    let Ok(sfs) = statfs(target) else {
        return Err(MountError::Message(format!("remount `{target}` failed")));
    };
    let current = crate::mount_flags::mount_flags_from_statfs(sfs.f_flags as u64);
    let mut remount_flags = current & (ms::NOSUID | ms::NODEV | ms::NOEXEC | 256 /* NOSYMFOLLOW */);
    let atime = ms::NOATIME | ms::NODIRATIME | ms::RELATIME | ms::STRICTATIME;
    if flags & atime == 0 {
        remount_flags |= current & atime;
    }
    if (flags | remount_flags) != flags {
        let merged = MountFlags::from_bits_truncate(((flags | remount_flags) & !ms::REC) as u32);
        if mount::mount_remount(target, merged, "").is_ok() {
            return Ok(());
        }
        if current & ms::RDONLY != 0 {
            let with_ro = MountFlags::from_bits_truncate(
                ((flags | remount_flags | ms::RDONLY) & !ms::REC) as u32,
            );
            if mount::mount_remount(target, with_ro, "").is_ok() {
                return Ok(());
            }
        }
    }
    Err(MountError::Message(format!("remount `{target}`")))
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
