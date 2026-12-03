//! Apply OCI mounts into a prepared rootfs (subset; expand toward C `libcrun_set_mounts`).

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use crun_oci_spec::{IdMapping, Mount};
use crun_utils::{join_under, validate_relative_components};

use std::os::fd::{AsRawFd, OwnedFd};

use crate::idmap::IdmapMountMaps;
use crate::mount::{MountError, mount_bind_with_remounts, mount_fs};

#[cfg(target_os = "linux")]
fn mount_bind(
    source: &str,
    target: &str,
    options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), MountError> {
    mount_bind_with_remounts(source, target, options, None)
}
use crate::mount_flags::{
    ExtraMountFlags, ParsedMountOptions, is_bind_mount, ms, parse_mount_options,
};

#[derive(Debug)]
pub enum RootfsError {
    Mount(MountError),
    Message(String),
}

impl std::fmt::Display for RootfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RootfsError::Mount(e) => write!(f, "{e}"),
            RootfsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RootfsError {}

/// Whether `err` is the given errno (prefer stored raw errno, else strerror text).
#[cfg(target_os = "linux")]
fn mount_err_is(err: &MountError, errno: libcrun_sys::rustix::io::Errno) -> bool {
    let code = errno.raw_os_error();
    if let Some(e) = err.raw_os_error() {
        return e == code;
    }
    crun_utils::errno_message_matches(&err.to_string(), code)
}

impl From<MountError> for RootfsError {
    fn from(value: MountError) -> Self {
        RootfsError::Mount(value)
    }
}

/// Options controlling mount application (annotations / delayed pidns).
#[derive(Debug, Clone, Default)]
pub struct ApplyMountsOpts<'a> {
    /// Prefer `fsopen` for non-bind mounts; required for correct proc with delayed pidns.
    pub prefer_fsopen: bool,
    /// Defer non-bind `proc` mounts (apply later after pidns fork).
    pub defer_proc: bool,
    /// Defer `cgroup` / `cgroup2` mounts until after `enter_cgroup_ns` (C order).
    pub defer_cgroup: bool,
    /// `run.oci.mount_context_type` (e.g. `context`, `rootcontext`).
    pub context_type: Option<&'a str>,
    /// SELinux/AppArmor mount label from `linux.mountLabel`.
    pub mount_label: Option<&'a str>,
    /// `run.oci.systemd.force_cgroup_v1` value — destination to override as name=systemd.
    pub force_cgroup_v1_dest: Option<&'a str>,
    /// Absolute process cgroup (C `unified_cgroup_path`) for cgroup2 bind fallback.
    pub unified_cgroup_path: Option<&'a str>,
    /// Container unshares a cgroup namespace — use `unified_cgroup_path` as bind src.
    pub has_cgroup_ns: bool,
    /// Host is legacy/hybrid cgroup (not unified). Selects C `do_mount_cgroup_v1`.
    pub cgroup_legacy: bool,
    /// Container cgroup path (C reads it from `/proc/self/cgroup` after the parent
    /// moved the child); used for the v1 per-controller binds, because here the
    /// parent enters the cgroup only after the child has mounted.
    pub cgroup_v1_path: Option<&'a str>,
    /// OCI mount destinations that already cover a v1 subsystem
    /// (C `find_mount_for` skip list, e.g. `/sys/fs/cgroup/memory`).
    pub cgroup_subsystem_mounts: &'a [&'a str],
    /// OCI has a mount whose destination is `/sys/fs/cgroup` (C `find_mount_for`).
    pub has_sys_fs_cgroup_mount: bool,
    /// That cgroup mount requests `ro` / `rro` (C `mount_option_exists`).
    pub sys_fs_cgroup_readonly: bool,
    /// Queue RDONLY remounts until after pivot (C `schedule_or_do_remount`).
    pub remounts: Option<&'a RefCell<crate::remount::RemountQueue>>,
    /// Host uid for `get_default_flags` `/dev/pts` `gid=5` (C `container->host_uid`).
    pub host_uid: u32,
    /// After OPEN_TREE_NAMESPACE `setns`, host paths are unreachable — refuse
    /// path-based mount fallbacks (C `host_root_switched`).
    pub host_root_switched: bool,
    /// C `delayed_pidns_fork` — proc was pre-opened for a late pidns fork; a
    /// failed `move_mount` of proc must not fall back to mount(2).
    pub delayed_pidns_fork: bool,
    /// Cached host `/` `O_PATH` fd opened before OPEN_TREE `setns` (C
    /// `get_old_root_fd` / `private_data->old_root_fd`). `RefCell` so create
    /// can `close_and_reset` before pivot without ending the opts borrow.
    pub old_root_fd: Option<&'a RefCell<Option<OwnedFd>>>,
    /// Cached procfs root (C `get_procfd` / `private_data->procfd`) via
    /// `fsopen("proc")` or `open(/proc)`.
    pub proc_fd: Option<&'a OwnedFd>,
    /// Pre-read `copy-symlink` targets (C `copy_symlink_targets`), indexed by
    /// mount order. Used when host `/` is gone after OPEN_TREE `setns`.
    pub copy_symlink_targets: Option<&'a [Option<String>]>,
    /// Current mount index into `copy_symlink_targets` (set by apply loops).
    pub mount_index: usize,
}

/// C `close_and_reset(&old_root_fd)` — drop the host `/` O_PATH before pivot.
pub fn close_old_root_fd(old_root_fd: Option<&RefCell<Option<OwnedFd>>>) {
    if let Some(cell) = old_root_fd {
        drop(cell.borrow_mut().take());
    }
}

/// Borrow the cached host `/` fd for one call (C `get_old_root_fd`).
fn with_old_root_fd<R>(
    old_root_fd: Option<&RefCell<Option<OwnedFd>>>,
    f: impl FnOnce(Option<&OwnedFd>) -> R,
) -> R {
    match old_root_fd {
        Some(cell) => {
            let guard = cell.borrow();
            f(guard.as_ref())
        }
        None => f(None),
    }
}

/// Mounts held back by [`apply_mounts_with_opts`] for a later phase.
#[derive(Debug, Default, Clone)]
pub struct DeferredMounts {
    pub proc: Vec<Mount>,
    pub cgroup: Vec<Mount>,
}

fn dest_under_root(rootfs: &Path, destination: &str) -> Result<PathBuf, RootfsError> {
    let dest = destination.trim_start_matches('/');
    if dest.is_empty() {
        return Ok(rootfs.to_path_buf());
    }
    let rel = Path::new(dest);
    validate_relative_components(rel).map_err(|e| RootfsError::Message(e.to_string()))?;
    join_under(rootfs, rel).map_err(|e| RootfsError::Message(e.to_string()))
}

/// Absolute host source path relative to cached old-root fd (C `get_old_root_fd`
/// + `source + 1`). `None` when `source` is not absolute.
fn abs_source_under_old_root(source: &str) -> Option<&str> {
    let path = source.strip_prefix('/')?;
    Some(if path.is_empty() { "." } else { path })
}

/// C bind-source `get_file_type` / `get_file_type_at(old_root_fd, ...)`.
fn get_bind_source_mode(
    source: &str,
    old_root_fd: Option<&RefCell<Option<OwnedFd>>>,
    nofollow: bool,
) -> Result<u32, RootfsError> {
    with_old_root_fd(old_root_fd, |old| {
        use std::os::fd::AsFd;

        if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source)) {
            return crun_utils::get_file_type_at(old.as_fd(), nofollow, rel).map_err(|e| {
                let msg = e
                    .raw_os_error()
                    .map(crun_utils::errno_message)
                    .unwrap_or_else(|| e.to_string());
                RootfsError::Message(format!("cannot stat `{source}`: {msg}"))
            });
        }
        crun_utils::get_file_type(nofollow, source).map_err(|e| {
            let msg = e
                .raw_os_error()
                .map(crun_utils::errno_message)
                .unwrap_or_else(|| e.to_string());
            RootfsError::Message(format!("cannot stat `{source}`: {msg}"))
        })
    })
}

/// C `handle_copy_symlink` readlink half — prefer `old_root_fd` for absolute
/// sources (host `/` may be gone after OPEN_TREE `setns`).
fn read_bind_source_link(
    source: &str,
    old_root_fd: Option<&RefCell<Option<OwnedFd>>>,
) -> Result<String, RootfsError> {
    with_old_root_fd(old_root_fd, |old| {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;

            use libcrun_sys::rustix::fs::readlinkat;

            if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source)) {
                let c = readlinkat(old.as_fd(), rel, Vec::new()).map_err(|e| {
                    RootfsError::Message(format!(
                        "readlink `{source}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                return Ok(c.to_string_lossy().into_owned());
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = old;
        fs::read_link(source)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| {
                RootfsError::Message(format!(
                    "readlink `{source}`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })
    })
}

/// Move an `open_tree` bind onto `target`, optionally without following a
/// final symlink (`dest-nofollow`). Returns a reopened mountpoint fd for
/// post-move propagation/setattr (C `open_mount_target` after the previous
/// `targetfd` sits underneath the new mount).
#[cfg(target_os = "linux")]
fn move_bind_onto_dest(
    source_fd: &OwnedFd,
    target: &Path,
    dest_nofollow: bool,
) -> Result<OwnedFd, RootfsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    let mut oflags = OFlags::PATH | OFlags::CLOEXEC;
    if dest_nofollow {
        oflags |= OFlags::NOFOLLOW;
    }
    let target_fd = open(target, oflags | OFlags::DIRECTORY, Mode::empty())
        .or_else(|_| open(target, oflags, Mode::empty()))
        .map_err(|e| {
            RootfsError::Message(format!(
                "open `{}`: {}",
                target.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    move_mount(
        source_fd.as_fd(),
        "",
        target_fd.as_fd(),
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "move_mount to `{}`: {}",
            target.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    // Drop the shadowed pre-move fd; reopen the path (C `open_mount_target`).
    drop(target_fd);
    let reopen = OFlags::PATH | OFlags::CLOEXEC;
    open(target, reopen | OFlags::DIRECTORY, Mode::empty())
        .or_else(|_| open(target, reopen, Mode::empty()))
        .map_err(|e| {
            RootfsError::Message(format!(
                "reopen target `{}` after move_mount: {e}",
                target.display()
            ))
        })
}

#[cfg(not(target_os = "linux"))]
fn move_bind_onto_dest(
    _source_fd: &OwnedFd,
    _target: &Path,
    _dest_nofollow: bool,
) -> Result<OwnedFd, RootfsError> {
    Err(RootfsError::Message("move_mount requires Linux".into()))
}

/// C `process_single_mount` after failed `fs_move_mount_to` of a preopened fd:
/// hard-fail when host root is gone or delayed-pidns proc; otherwise warn
/// (unless ENOSYS) and let the caller fall back to mount(2).
fn preopened_move_mount_outcome(
    err: &RootfsError,
    source: &str,
    dest: &str,
    fstype: &str,
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    if opts.host_root_switched {
        return Err(RootfsError::Message(format!(
            "move_mount `{source}` to `{dest}`"
        )));
    }
    if opts.delayed_pidns_fork && fstype == "proc" {
        return Err(RootfsError::Message(format!(
            "the proc mount `{dest}` was not opened in the target PID namespace"
        )));
    }
    let msg = err.to_string();
    // C: only ENOSYS is silent (kernel lacks the new mount API).
    let nosys =
        msg.contains("Function not implemented") || msg.contains("NOSYS") || msg.contains("nosys");
    if !nosys {
        eprintln!("move_mount `{source}` to `{dest}` failed, falling back to mount(2): {msg}");
    }
    Ok(())
}

/// C end of `process_single_mount`: recursive `r*` attrs via `do_mount_setattr`.
#[cfg(target_os = "linux")]
fn apply_recursive_mount_attrs(
    target: &str,
    target_fd: Option<&OwnedFd>,
    options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    use std::os::fd::AsFd;

    if options.rec_clear == 0 && options.rec_set == 0 {
        return Ok(());
    }
    if let Some(fd) = target_fd {
        return crate::remount::do_mount_setattr(
            true,
            target,
            fd.as_fd(),
            options.rec_clear,
            options.rec_set,
        )
        .map_err(|e| RootfsError::Message(e.to_string()));
    }
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    let fd = open(
        target,
        OFlags::RDONLY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "open `/{target}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    crate::remount::do_mount_setattr(true, target, fd.as_fd(), options.rec_clear, options.rec_set)
        .map_err(|e| RootfsError::Message(e.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn apply_recursive_mount_attrs(
    _target: &str,
    _target_fd: Option<&OwnedFd>,
    _options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    Ok(())
}

/// C `do_mount_replace_rootfs` (path half): re-enter the current mntns after a
/// mount replaced rootfs so subsequent opens see the new mount. No cached
/// `rootfsfd` to refresh (Rust apply is path-based). Prefers `proc_fd`
/// (C `get_procfd`) for `self/ns/mnt`.
#[cfg(target_os = "linux")]
fn do_mount_replace_rootfs(rootfs: &Path, proc_fd: Option<&OwnedFd>) -> Result<(), RootfsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open, openat};

    let nsfd = if let Some(proc) = proc_fd {
        openat(
            proc.as_fd(),
            "self/ns/mnt",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RootfsError::Message(format!(
                "open `/proc/self/ns/mnt`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    } else {
        open(
            "/proc/self/ns/mnt",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RootfsError::Message(format!(
                "open `/proc/self/ns/mnt`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    };
    libcrun_sys::setns_flags(nsfd.as_fd(), crate::namespace::clone_flags::NEWNS).map_err(|e| {
        RootfsError::Message(format!(
            "setns `CLONE_NEWNS`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    open(rootfs, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(|e| {
        RootfsError::Message(format!(
            "reopen rootfs after mount on /: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn do_mount_replace_rootfs(_rootfs: &Path, _proc_fd: Option<&OwnedFd>) -> Result<(), RootfsError> {
    Ok(())
}

/// C `do_mount` order: apply propagation on the mountpoint, then remount flags.
/// When `replace_rootfs`, also run [`do_mount_replace_rootfs`] (C empty target).
#[cfg(target_os = "linux")]
fn after_bind_move(
    target: &Path,
    target_fd: &OwnedFd,
    options: &crate::mount_flags::ParsedMountOptions,
    remounts: Option<&RefCell<crate::remount::RemountQueue>>,
    replace_rootfs: bool,
    rootfs: &Path,
    proc_fd: Option<&OwnedFd>,
) -> Result<(), RootfsError> {
    use std::os::fd::AsFd;

    let target_s = target.to_string_lossy();
    if options.propagation != 0 {
        crate::mount::apply_propagation_flags(
            &target_s,
            Some(target_fd.as_fd()),
            options.propagation,
        )
        .map_err(|e| RootfsError::Message(e.to_string()))?;
    }
    let need_remount = options.has_flag_options || options.flags & !(ms::BIND | ms::REC) != 0;
    if need_remount {
        let remount = crate::mount_flags::ParsedMountOptions {
            flags: (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC,
            has_flag_options: true,
            propagation: 0,
            ..options.clone()
        };
        mount_bind_with_remounts(&target_s, &target_s, &remount, remounts)?;
    }
    apply_recursive_mount_attrs(&target_s, Some(target_fd), options)?;
    if replace_rootfs {
        do_mount_replace_rootfs(rootfs, proc_fd)?;
    }
    Ok(())
}

/// Linux `SYSFS_MAGIC` / `DEVPTS_SUPER_MAGIC` (not all exported by rustix).
#[cfg(target_os = "linux")]
const SYSFS_MAGIC: u64 = 0x6265_6572;
#[cfg(target_os = "linux")]
const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;

/// C `check_valid_no_follow_file_system` — reject overlaying proc/sysfs/devpts.
#[cfg(target_os = "linux")]
fn check_valid_no_follow_file_system(
    fd: impl std::os::fd::AsFd,
    destination: &str,
) -> Result<(), RootfsError> {
    use libcrun_sys::rustix::fs::{PROC_SUPER_MAGIC, fstatfs};

    let sfs = fstatfs(fd).map_err(|e| {
        RootfsError::Message(format!(
            "statfs `{destination}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let f_type = sfs.f_type as u64;
    if f_type == PROC_SUPER_MAGIC as u64 || f_type == SYSFS_MAGIC || f_type == DEVPTS_SUPER_MAGIC {
        return Err(RootfsError::Message(format!(
            "override of the mount destination `/{destination}` is not allowed"
        )));
    }
    Ok(())
}

/// C `prepare_sysfs_or_proc_mount` — only a single-component dir under rootfs.
fn prepare_sysfs_or_proc_mount(rootfs: &Path, dest_rel: &str) -> Result<(), RootfsError> {
    let rel = dest_rel.trim_start_matches('/');
    if rel.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::fs::{Mode, OFlags, mkdirat, open, openat};
        use libcrun_sys::rustix::io::Errno;

        let root_fd = open(
            rootfs,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| {
            RootfsError::Message(format!(
                "open `{}`: {}",
                rootfs.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;

        match openat(
            &root_fd,
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(_fd) => Ok(()),
            Err(e) if e == Errno::NOENT => {
                if rel.contains('/') {
                    return Err(RootfsError::Message(format!(
                        "invalid target `{rel}`: it must be mounted at the root"
                    )));
                }
                mkdirat(&root_fd, rel, Mode::from_bits_truncate(0o755)).map_err(|e| {
                    RootfsError::Message(format!(
                        "mkdirat `{rel}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                openat(
                    &root_fd,
                    rel,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| {
                    RootfsError::Message(format!(
                        "open `{rel}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })
                .map(|_| ())
            }
            Err(e) if e == Errno::NOTDIR => Err(RootfsError::Message(format!(
                "the target `/{rel}` is invalid"
            ))),
            Err(e) => Err(RootfsError::Message(format!(
                "open `{rel}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))),
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        if rel.contains('/') {
            return Err(RootfsError::Message(format!(
                "invalid target `{rel}`: it must be mounted at the root"
            )));
        }
        ensure_dest_in_root(rootfs, &rootfs.join(rel), false).map(|_| ())
    }
}

/// Ensure mount destination exists (directory for most mounts).
///
/// Matches C `crun_safe_create_and_open_ref_at`: dangling symlinks on the way
/// are resolved within `rootfs` and their targets created. Returns the
/// destination as resolved inside `rootfs`, so later path-based calls never
/// follow a rootfs symlink out to the host.
fn ensure_dest_in_root(
    rootfs: &Path,
    path: &Path,
    is_file_like: bool,
) -> Result<Option<PathBuf>, RootfsError> {
    let mode = libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755);
    if let Ok(rel) = path.strip_prefix(rootfs) {
        let rel_s = rel.to_string_lossy();
        if rel_s.is_empty() {
            return Ok(None);
        }
        let fd = crun_utils::safe_create_and_open_ref_under(rootfs, &rel_s, !is_file_like, mode)
            .map_err(|e| RootfsError::Message(e.to_string()))?;
        return in_root_target(rootfs, &fd, &rel_s).map(Some);
    }
    if is_file_like {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                RootfsError::Message(format!(
                    "create directory `{}`: {}",
                    parent.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        fs::File::create(path).map_err(|e| {
            RootfsError::Message(format!(
                "create file `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    } else {
        fs::create_dir_all(path).map_err(|e| {
            RootfsError::Message(format!(
                "create directory `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    Ok(None)
}

/// Host path of an fd opened inside `rootfs`, re-rooted on `rootfs` so later
/// path-based mount calls hit the same in-root object (C `real_target` =
/// `/proc/self/fd/N`). Fails when the object is not below the rootfs.
fn in_root_target(rootfs: &Path, fd: &OwnedFd, dest: &str) -> Result<PathBuf, RootfsError> {
    let outside = || {
        RootfsError::Message(format!(
            "mount destination `/{dest}` resolves outside the rootfs"
        ))
    };
    let real = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|e| {
        RootfsError::Message(format!(
            "readlink mount destination `/{dest}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let canonical_root = fs::canonicalize(rootfs).map_err(|e| {
        RootfsError::Message(format!(
            "realpath `{}`: {}",
            rootfs.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let rel = real.strip_prefix(&canonical_root).map_err(|_| outside())?;
    if rel
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(outside());
    }
    Ok(rootfs.join(rel))
}

/// True when this is a non-bind `proc` mount (C `is_proc_mount`).
pub fn is_proc_mount(m: &Mount) -> bool {
    let fstype = m.r#type.as_deref().unwrap_or("");
    if fstype != "proc" {
        return false;
    }
    let (is_bind, _, _) = is_bind_mount(m.options.as_deref());
    !is_bind
}

/// True when this is a non-bind `cgroup` / `cgroup2` mount.
pub fn is_cgroup_mount(m: &Mount) -> bool {
    let fstype = m.r#type.as_deref().unwrap_or("");
    if fstype != "cgroup" && fstype != "cgroup2" {
        return false;
    }
    let (is_bind, _, _) = is_bind_mount(m.options.as_deref());
    !is_bind
}

/// True when this process is in a user namespace (C `check_running_in_user_namespace`).
#[cfg(target_os = "linux")]
fn in_user_namespace() -> bool {
    crate::userns::check_running_in_user_namespace().unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn in_user_namespace() -> bool {
    false
}

/// C: reopen destination before a tmpfs mount so contents can be copied up.
#[cfg(target_os = "linux")]
fn open_tmpcopyup_source(
    dest_s: &str,
    target: &Path,
    fstype: &str,
    want: bool,
) -> Result<Option<OwnedFd>, RootfsError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::io::Errno;

    if !want {
        return Ok(None);
    }
    if fstype != "tmpfs" {
        return Err(RootfsError::Message(
            "tmpcopyup can be used only with tmpfs".into(),
        ));
    }
    if dest_s.trim_matches('/').is_empty() {
        return Err(RootfsError::Message(
            "tmpcopyup on `/` is not supported".into(),
        ));
    }
    match open(
        target,
        OFlags::CLOEXEC | OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e == Errno::NOTDIR => Ok(None),
        Err(e) => Err(RootfsError::Message(format!(
            "cannot reopen `{}`: {e}",
            target.display()
        ))),
    }
}

#[cfg(not(target_os = "linux"))]
fn open_tmpcopyup_source(
    dest_s: &str,
    _target: &Path,
    fstype: &str,
    want: bool,
) -> Result<Option<OwnedFd>, RootfsError> {
    if !want {
        return Ok(None);
    }
    if fstype != "tmpfs" {
        return Err(RootfsError::Message(
            "tmpcopyup can be used only with tmpfs".into(),
        ));
    }
    if dest_s.trim_matches('/').is_empty() {
        return Err(RootfsError::Message(
            "tmpcopyup on `/` is not supported".into(),
        ));
    }
    Ok(None)
}

/// C `handle_tmpcopyup` — copy pre-mount directory into the new tmpfs.
#[cfg(target_os = "linux")]
fn finish_tmpcopyup(
    copy_from: Option<OwnedFd>,
    _rootfs: &Path,
    target: &str,
) -> Result<(), RootfsError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    let Some(srcfd) = copy_from else {
        return Ok(());
    };
    let destfd = open(target, OFlags::CLOEXEC | OFlags::DIRECTORY, Mode::empty()).map_err(|e| {
        // C `crun_error_wrap (err, "open `%s` to write for tmpcopyup", target)`.
        RootfsError::Message(format!(
            "open `{target}` to write for tmpcopyup: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    crun_utils::copy_recursive_fd_to_fd(srcfd, destfd, target, target)
        .map_err(|e| RootfsError::Message(e.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn finish_tmpcopyup(
    _copy_from: Option<OwnedFd>,
    _rootfs: &Path,
    _target: &str,
) -> Result<(), RootfsError> {
    Ok(())
}

/// Fstype of the topmost mount covering `path`, from `/proc/self/mountinfo`.
#[cfg(target_os = "linux")]
fn topmost_fstype(path: &str) -> Option<String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let canon = std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string());
    // mountinfo is ordered such that later entries are on top of earlier ones
    // when mountpoints nest/stack; keep the last exact match.
    let mut found = None;
    for line in info.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() < 9 {
            continue;
        }
        if parts[4] != path && parts[4] != canon.as_str() {
            continue;
        }
        if let Some(dash) = parts.iter().position(|p| *p == "-")
            && let Some(fstype) = parts.get(dash + 1)
        {
            found = Some((*fstype).to_string());
        }
    }
    found
}

/// True when the topmost mount at `path` is `cgroup` / `cgroup2`.
#[cfg(target_os = "linux")]
fn path_is_cgroup_mount(path: &str) -> bool {
    matches!(topmost_fstype(path).as_deref(), Some("cgroup" | "cgroup2"))
}

/// Split mounts into early vs deferred-proc when `defer_proc` is set.
pub fn partition_proc_mounts(mounts: &[Mount], defer_proc: bool) -> (Vec<Mount>, Vec<Mount>) {
    if !defer_proc {
        return (mounts.to_vec(), Vec::new());
    }
    let mut early = Vec::new();
    let mut deferred = Vec::new();
    for m in mounts {
        if is_proc_mount(m) {
            deferred.push(m.clone());
        } else {
            early.push(m.clone());
        }
    }
    (early, deferred)
}

/// Split out deferred proc/cgroup mounts (C: cgroup after `enter_cgroup_ns`).
pub fn partition_deferred_mounts(
    mounts: &[Mount],
    defer_proc: bool,
    defer_cgroup: bool,
) -> (Vec<Mount>, DeferredMounts) {
    let mut early = Vec::new();
    let mut deferred = DeferredMounts::default();
    for m in mounts {
        if defer_proc && is_proc_mount(m) {
            deferred.proc.push(m.clone());
        } else if defer_cgroup && is_cgroup_mount(m) {
            deferred.cgroup.push(m.clone());
        } else {
            early.push(m.clone());
        }
    }
    (early, deferred)
}

/// After `fsopen`+`move_mount`, apply MS_* flags that the new API does not set.
///
/// C `do_mount` strips `MS_RDONLY` on the initial mount and queues a remount
/// (`schedule_or_do_remount`) so later mounts can still mkdir under e.g. a
/// read-only `/dev` tmpfs (infra pause containers).
#[cfg(target_os = "linux")]
fn apply_fsopen_mount_flags(
    target: &str,
    source: &str,
    fstype: &str,
    options: &crate::mount_flags::ParsedMountOptions,
    remounts: Option<&RefCell<crate::remount::RemountQueue>>,
) -> Result<(), RootfsError> {
    let want_ro = options.flags & ms::RDONLY != 0;
    let flag_bits = options.flags & !(ms::BIND | ms::REC | ms::RDONLY);
    // C: remount when `remaining_flags || has_mount_flag_options` so clears
    // like `dev`/`suid`/`exec` drop inherited source bits even if empty.
    if flag_bits != 0 || options.has_flag_options {
        let remount = crate::mount_flags::ParsedMountOptions {
            flags: flag_bits | ms::REMOUNT,
            data: options.data.clone(),
            propagation: 0,
            extra: options.extra,
            rec_clear: options.rec_clear,
            rec_set: options.rec_set,
            has_flag_options: true,
        };

        // Prefer a filesystem remount (no MS_BIND); fall back to bind remount.
        if mount_fs(source, target, fstype, &remount).is_err() {
            crate::mount::mount_remount(target, &remount)?;
        }
    }
    // C: RDONLY, or proc with mount data → `needs_remount` (+ `single_instance`).
    let need_remount = want_ro || (fstype == "proc" && !options.data.is_empty());
    if need_remount {
        defer_or_do_rdonly_remount(target, options.flags, remounts, fstype == "proc")?;
    }
    if options.propagation != 0 {
        crate::mount::mount_set_propagation(target, options.propagation)?;
    }
    apply_recursive_mount_attrs(target, None, options)?;
    Ok(())
}

/// C `schedule_or_do_remount` after a non-bind filesystem mount (RDONLY and/or
/// proc-with-data). `single_instance` (C proc): remount without `MS_BIND`.
fn defer_or_do_rdonly_remount(
    target: &str,
    mountflags: u64,
    remounts: Option<&RefCell<crate::remount::RemountQueue>>,
    single_instance: bool,
) -> Result<(), RootfsError> {
    // C: `MS_REMOUNT | (single_instance ? 0 : MS_BIND) | (mountflags & ~ALL_PROPAGATIONS)`.
    let bind = if single_instance { 0 } else { ms::BIND };
    let remount_flags = (ms::REMOUNT | bind | mountflags)
        & !(ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE | ms::REC);
    if let Some(q) = remounts {
        q.borrow_mut()
            .schedule_or_do(target, remount_flags, true)
            .map_err(|e| RootfsError::Message(e.to_string()))?;
    } else {
        let remount = crate::mount_flags::ParsedMountOptions {
            flags: remount_flags,
            has_flag_options: true,
            ..Default::default()
        };
        crate::mount::mount_remount(target, &remount)?;
    }
    Ok(())
}
/// When overlay `upperdir`/`workdir` sit on overlayfs (nested Docker), stage
/// them onto a tmpfs under `rootfs` so the backing store survives pivot_root.
/// `lowerdir` may remain on overlay. Staging stays mounted for the container
/// lifetime (cleaned with the mount namespace).
#[cfg(target_os = "linux")]
fn stage_overlay_upper_work_on_tmpfs(rootfs: &Path, data: &[String]) -> Option<Vec<String>> {
    let mut lower = None;
    let mut upper = None;
    let mut work = None;
    let mut rest = Vec::new();
    for opt in data {
        if let Some(v) = opt.strip_prefix("lowerdir=") {
            lower = Some(v.to_string());
        } else if let Some(v) = opt.strip_prefix("upperdir=") {
            upper = Some(v.to_string());
        } else if let Some(v) = opt.strip_prefix("workdir=") {
            work = Some(v.to_string());
        } else {
            rest.push(opt.clone());
        }
    }
    let (Some(lower), Some(upper), Some(_work)) = (lower, upper, work) else {
        return None;
    };
    let stage_mnt = rootfs.join(".crun-ovl-stage");
    fs::create_dir_all(&stage_mnt).ok()?;
    let tmp_opts = ParsedMountOptions {
        data: vec!["mode=0755".into()],
        ..Default::default()
    };
    mount_fs("tmpfs", &stage_mnt.to_string_lossy(), "tmpfs", &tmp_opts).ok()?;
    let new_upper = stage_mnt.join("upper");
    let new_work = stage_mnt.join("work");
    fs::create_dir_all(&new_upper).ok()?;
    fs::create_dir_all(&new_work).ok()?;
    // Best-effort: copy existing upper files (tests usually start empty).
    if let Ok(entries) = fs::read_dir(&upper) {
        for ent in entries.flatten() {
            let from = ent.path();
            let to = new_upper.join(ent.file_name());
            if ent.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = fs::copy(&from, &to);
            }
        }
    }
    // Prefer realpaths so fsconfig sees stable absolute paths.
    let upper_s = new_upper
        .canonicalize()
        .unwrap_or(new_upper)
        .to_string_lossy()
        .into_owned();
    let work_s = new_work
        .canonicalize()
        .unwrap_or_else(|_| stage_mnt.join("work"))
        .to_string_lossy()
        .into_owned();
    let mut staged = rest;
    staged.push(format!("lowerdir={lower}"));
    staged.push(format!("upperdir={upper_s}"));
    staged.push(format!("workdir={work_s}"));
    Some(staged)
}

#[cfg(target_os = "linux")]
fn try_fsopen_move(
    fstype: &str,
    source: &str,
    target: &str,
    context_type: Option<&str>,
    mount_label: Option<&str>,
    data: &[String],
) -> Result<bool, RootfsError> {
    try_fsopen_move_under(
        None,
        fstype,
        source,
        target,
        context_type,
        mount_label,
        data,
    )
}

#[cfg(target_os = "linux")]
fn try_fsopen_move_under(
    rootfs: Option<&Path>,
    fstype: &str,
    source: &str,
    target: &str,
    context_type: Option<&str>,
    mount_label: Option<&str>,
    data: &[String],
) -> Result<bool, RootfsError> {
    use std::os::fd::AsFd;

    use crate::idmap::move_mount_fd_to_path;

    // Only attach SELinux fs context when the host has SELinux (C gate).
    let (ctx_key, ctx_val) = if crate::lsm::is_selinux_enabled() {
        (
            context_type.filter(|k| !k.is_empty()),
            mount_label.filter(|v| !v.is_empty()),
        )
    } else {
        (None, None)
    };
    let src = if source.is_empty() { fstype } else { source };
    let fd = match libcrun_sys::fsopen_mount_with_data(fstype, Some(src), ctx_key, ctx_val, data) {
        Ok(fd) => fd,
        Err(_) if fstype == "overlay" => {
            let Some(root) = rootfs else {
                return Ok(false);
            };
            let Some(staged_data) = stage_overlay_upper_work_on_tmpfs(root, data) else {
                return Ok(false);
            };
            match libcrun_sys::fsopen_mount_with_data(
                fstype,
                Some(src),
                ctx_key,
                ctx_val,
                &staged_data,
            ) {
                Ok(fd) => fd,
                Err(_) => return Ok(false),
            }
        }
        Err(_) => return Ok(false),
    };
    // move_mount can EPERM inside a fresh user namespace; fall back to mount(2).
    match move_mount_fd_to_path(fd.as_fd(), target) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(not(target_os = "linux"))]
fn try_fsopen_move(
    _fstype: &str,
    _source: &str,
    _target: &str,
    _context_type: Option<&str>,
    _mount_label: Option<&str>,
    _data: &[String],
) -> Result<bool, RootfsError> {
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
fn try_fsopen_move_under(
    _rootfs: Option<&Path>,
    fstype: &str,
    source: &str,
    target: &str,
    context_type: Option<&str>,
    mount_label: Option<&str>,
    data: &[String],
) -> Result<bool, RootfsError> {
    try_fsopen_move(fstype, source, target, context_type, mount_label, data)
}

/// C `setup_mount_namespace` bind hole-fill: detached `get_bind_mount` while the
/// host tree is reachable (safe before OPEN_TREE `setns`). Soft-fail per mount.
#[cfg(target_os = "linux")]
pub fn premount_bind_fds(rootfs: &Path, mounts: &[Mount], preopened: &mut [Option<OwnedFd>]) {
    use crate::mount_flags::is_bind_mount;

    for (i, m) in mounts.iter().enumerate() {
        if i >= preopened.len() || preopened[i].is_some() {
            continue;
        }
        let (is_bind, recursive_bind, nofollow) = is_bind_mount(m.options.as_deref());
        let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let bind = is_bind || opts.flags & ms::BIND != 0 || m.r#type.as_deref() == Some("bind");
        if !bind {
            continue;
        }
        if opts.extra.contains(ExtraMountFlags::COPY_SYMLINK) {
            continue;
        }
        let source = m.source.as_deref().unwrap_or("");
        if source.is_empty() || crate::mount::path_under_rootfs(rootfs, source) {
            continue;
        }
        let recursive = recursive_bind || opts.flags & ms::REC != 0;
        let wants_peer = opts.propagation & (ms::SHARED | ms::SLAVE | ms::UNBINDABLE) != 0;
        let prop = if wants_peer { 0 } else { ms::PRIVATE };
        if let Ok(fd) = crate::mount::get_bind_mount(None, source, recursive, false, nofollow, prop)
        {
            preopened[i] = Some(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn premount_bind_fds(_rootfs: &Path, _mounts: &[Mount], _preopened: &mut [Option<OwnedFd>]) {}

/// C premount loop: fill remaining holes for overlay (`fsopen`) and binds.
/// Overlay staging mounts under `rootfs` — call only after `unshare(NEWNS)`.
#[cfg(target_os = "linux")]
pub fn premount_fill_fds(rootfs: &Path, mounts: &[Mount], preopened: &mut [Option<OwnedFd>]) {
    premount_bind_fds(rootfs, mounts, preopened);
    for (i, m) in mounts.iter().enumerate() {
        if i >= preopened.len() || preopened[i].is_some() {
            continue;
        }
        let (is_bind, _, _) = is_bind_mount(m.options.as_deref());
        let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let bind = is_bind || opts.flags & ms::BIND != 0 || m.r#type.as_deref() == Some("bind");
        if bind {
            continue;
        }
        let fstype = m.r#type.as_deref().unwrap_or("");
        // Only premount types that embed host paths in fs options (overlay).
        // tmpfs/devpts need destination-mode inheritance at apply time.
        if fstype != "overlay" {
            continue;
        }
        let source = m.source.as_deref().unwrap_or("");
        let src = if source.is_empty() {
            None
        } else {
            Some(source)
        };
        if let Ok(fd) = libcrun_sys::fsopen_mount_with_data(fstype, src, None, None, &opts.data) {
            preopened[i] = Some(fd);
        } else if let Some(staged) = stage_overlay_upper_work_on_tmpfs(rootfs, &opts.data)
            && let Ok(fd) = libcrun_sys::fsopen_mount_with_data(fstype, src, None, None, &staged)
        {
            preopened[i] = Some(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn premount_fill_fds(_rootfs: &Path, _mounts: &[Mount], _preopened: &mut [Option<OwnedFd>]) {}

/// C `open_proc_mounts_in_pidns` / `mount_fds`: `fsopen` proc so `move_mount`
/// can place it in config order before a delayed pidns fork (avoids classic
/// `mount(2)` EPERM in a userns and keeps OCI mount order).
#[cfg(target_os = "linux")]
pub fn premount_proc_fds(mounts: &[Mount], preopened: &mut [Option<OwnedFd>]) {
    for (i, m) in mounts.iter().enumerate() {
        if i >= preopened.len() || preopened[i].is_some() {
            continue;
        }
        if !is_proc_mount(m) {
            continue;
        }
        let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let source = m.source.as_deref().unwrap_or("");
        let src = if source.is_empty() {
            None
        } else {
            Some(source)
        };
        if let Ok(fd) = libcrun_sys::fsopen_mount_with_data("proc", src, None, None, &opts.data) {
            preopened[i] = Some(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn premount_proc_fds(_mounts: &[Mount], _preopened: &mut [Option<OwnedFd>]) {}

/// C `mount_inherits_mountpoint_mode` — tmpfs without an explicit `mode=`.
pub fn mount_inherits_mountpoint_mode(m: &Mount) -> bool {
    if m.r#type.as_deref() != Some("tmpfs") {
        return false;
    }
    !m.options
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|o| o.starts_with("mode="))
}

/// C fchmod of a premounted tmpfs to the destination dir mode (ignore errors).
#[cfg(target_os = "linux")]
fn inherit_tmpfs_mountpoint_mode(rootfs: &Path, m: &Mount, mnt_fd: &OwnedFd) {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::fs::{Mode, OFlags, chmod, fstat, open};

    let dest = m.destination.as_deref().unwrap_or("/");
    let rel = crun_utils::consume_slashes(dest);
    let Ok(root_fd) = open(
        rootfs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let root_s = rootfs.to_string_lossy();
    let Ok(dest_fd) = crun_utils::safe_openat(
        root_fd.as_fd(),
        Some(root_s.as_ref()),
        rel,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let Ok(st) = fstat(&dest_fd) else {
        return;
    };
    let mode = Mode::from_bits_truncate(st.st_mode & 0o7777);
    // C `fchmodat(procfd, self/fd/N, st_mode & 07777)` via `get_procfd`.
    if let Ok(proc) = libcrun_sys::open_proc() {
        use libcrun_sys::rustix::fs::{AtFlags, chmodat};
        let rel = format!("self/fd/{}", mnt_fd.as_raw_fd());
        let _ = chmodat(&proc, rel.as_str(), mode, AtFlags::empty());
    } else {
        let proc_path = format!("/proc/self/fd/{}", mnt_fd.as_raw_fd());
        let _ = chmod(proc_path.as_str(), mode);
    }
}

#[cfg(not(target_os = "linux"))]
fn inherit_tmpfs_mountpoint_mode(_rootfs: &Path, _m: &Mount, _mnt_fd: &OwnedFd) {}

/// C `setup_mount_namespace` non-bind hole-fill: `open_mount_of_type` + optional
/// tmpfs mode inheritance. Soft-fail per mount (safe before OPEN_TREE `setns`).
/// Skip overlay staging here — that must stay after `unshare(NEWNS)`.
#[cfg(target_os = "linux")]
pub fn premount_fs_fds(
    rootfs: &Path,
    mounts: &[Mount],
    preopened: &mut [Option<OwnedFd>],
    mount_label: Option<&str>,
    context_type: Option<&str>,
) {
    use crate::lsm::{MountLabelHow, get_mount_label_how, is_selinux_enabled};
    use crate::mount_flags::is_bind_mount;

    for (i, m) in mounts.iter().enumerate() {
        if i >= preopened.len() || preopened[i].is_some() {
            continue;
        }
        let (is_bind, _, _) = is_bind_mount(m.options.as_deref());
        let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let bind = is_bind || opts.flags & ms::BIND != 0 || m.r#type.as_deref() == Some("bind");
        if bind {
            continue;
        }
        // Keep cgroup holes empty so `defer_cgroup` still waits for
        // `enter_cgroup_ns` (a preopened fd would force early apply).
        if is_cgroup_mount(m) {
            continue;
        }
        let mut fstype = m.r#type.as_deref().unwrap_or("").to_string();
        if fstype.is_empty() {
            continue;
        }
        // Overlay lower/upper paths need post-unshare staging — soft-skip.
        if fstype == "overlay" {
            continue;
        }
        if fstype == "cgroup" && Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            fstype = "cgroup2".into();
        }
        let source = m.source.as_deref().unwrap_or("");
        let src = if source.is_empty() {
            None
        } else {
            Some(source)
        };
        let label = mount_label.filter(|s| !s.is_empty());
        let (ctx_key, ctx_val) = if label.is_some()
            && is_selinux_enabled()
            && get_mount_label_how(&fstype) == MountLabelHow::Mount
        {
            (Some(context_type.unwrap_or("context")), label)
        } else {
            (None, None)
        };
        let fd =
            match libcrun_sys::fsopen_mount_with_data(&fstype, src, ctx_key, ctx_val, &opts.data) {
                Ok(fd) => fd,
                Err(_) if ctx_key.is_some() => {
                    match libcrun_sys::fsopen_mount_with_data(&fstype, src, None, None, &opts.data)
                    {
                        Ok(fd) => fd,
                        Err(_) => continue,
                    }
                }
                Err(_) => continue,
            };
        if mount_inherits_mountpoint_mode(m) {
            inherit_tmpfs_mountpoint_mode(rootfs, m, &fd);
        }
        preopened[i] = Some(fd);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn premount_fs_fds(
    _rootfs: &Path,
    _mounts: &[Mount],
    _preopened: &mut [Option<OwnedFd>],
    _mount_label: Option<&str>,
    _context_type: Option<&str>,
) {
}

/// C `init_container` before NEWUSER: `fsopen` proc (join pidns, not delayed)
/// and mqueue (join ipcns) while the joined namespace is still reachable, so
/// mounts survive the userns credential switch (`linux.c` ~6840–6865).
///
/// Errors are ignored per-mount (same as C); missing fds fail later at apply.
#[cfg(target_os = "linux")]
pub fn premount_join_ns_fds(
    mounts: &[Mount],
    join_pidns: bool,
    join_ipcns: bool,
    delayed_pidns_fork: bool,
) -> Vec<(usize, OwnedFd)> {
    let mut out = Vec::new();
    if !join_pidns && !join_ipcns {
        return out;
    }
    for (i, m) in mounts.iter().enumerate() {
        let Some(ty) = m.r#type.as_deref() else {
            continue;
        };
        let want =
            (join_pidns && !delayed_pidns_fork && ty == "proc") || (join_ipcns && ty == "mqueue");
        if !want {
            continue;
        }
        let source = m.source.as_deref().unwrap_or("");
        let src = if source.is_empty() {
            None
        } else {
            Some(source)
        };
        if let Ok(fd) = libcrun_sys::fsopen_mount(ty, src, None, None) {
            out.push((i, fd));
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn premount_join_ns_fds(
    _mounts: &[Mount],
    _join_pidns: bool,
    _join_ipcns: bool,
    _delayed_pidns_fork: bool,
) -> Vec<(usize, OwnedFd)> {
    Vec::new()
}

/// Result of [`open_proc_mounts_in_pidns`] (C return 1 vs 0 + filled `mount_fds`).
#[derive(Debug, Default)]
pub struct OpenProcMountsInPidns {
    /// `(mount index, fsopen fd)` pairs.
    pub fds: Vec<(usize, OwnedFd)>,
    /// True when every proc mount was opened (C returns 1 → may delay fork).
    pub all_opened: bool,
}

/// C `open_mount_of_type` for a proc mount (options + optional SELinux context).
#[cfg(target_os = "linux")]
fn open_proc_mount_of_type(
    m: &Mount,
    mount_label: Option<&str>,
    context_type: Option<&str>,
) -> Result<OwnedFd, RootfsError> {
    let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
    let source = m.source.as_deref().unwrap_or("");
    let src = if source.is_empty() {
        None
    } else {
        Some(source)
    };
    // proc → LABEL_NONE; still try context when caller asked (matches C retry).
    let (key, val) = match (
        crate::lsm::get_mount_label_how("proc"),
        mount_label,
        context_type,
    ) {
        (crate::lsm::MountLabelHow::Mount, Some(l), Some(k)) if !l.is_empty() => (Some(k), Some(l)),
        _ => (None, None),
    };
    match libcrun_sys::fsopen_mount_with_data("proc", src, key, val, &opts.data) {
        Ok(fd) => Ok(fd),
        Err(_) if key.is_some() => {
            libcrun_sys::fsopen_mount_with_data("proc", src, None, None, &opts.data).map_err(|e| {
                RootfsError::Message(format!(
                    "fsopen `proc`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })
        }
        Err(e) => Err(RootfsError::Message(format!(
            "fsopen `proc`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))),
    }
}

/// C `open_proc_mounts_in_pidns` — chroot into the bundle root, short-lived
/// child in the joined pidns opens proc mounts, parent restores `/`.
///
/// `creating_userns` mirrors C `unshare_flags & CLONE_NEWUSER` in the child
/// (unshare `CLONE_NEWNS` so fsopen works without host mnt privileges).
///
/// On `chroot` failure returns `all_opened: false` with no fds (C returns 0).
#[cfg(target_os = "linux")]
pub fn open_proc_mounts_in_pidns(
    rootfs: &Path,
    mounts: &[Mount],
    creating_userns: bool,
    mount_label: Option<&str>,
    context_type: Option<&str>,
) -> Result<OpenProcMountsInPidns, RootfsError> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::rustix::process::{WaitOptions, chroot, fchdir};
    use libcrun_sys::{ForkResult, fork, waitpid_ignore_stopped};

    let mut missing = 0usize;
    for m in mounts {
        if is_proc_mount(m) {
            missing += 1;
        }
    }
    if missing == 0 {
        return Ok(OpenProcMountsInPidns {
            fds: Vec::new(),
            all_opened: true,
        });
    }

    let root_fd = open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "open `/`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let cwd_fd = open(
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "open `.`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "socketpair: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // C: chroot failure → return 0 (create process now), not a hard error.
    if chroot(rootfs).is_err() {
        return Ok(OpenProcMountsInPidns {
            fds: Vec::new(),
            all_opened: false,
        });
    }

    let fork_result = fork();
    // Parent path (and fork-error path) must leave the chroot (C).
    let restore = || -> Result<(), RootfsError> {
        if fchdir(&root_fd).is_err() || chroot(".").is_err() || fchdir(&cwd_fd).is_err() {
            return Err(RootfsError::Message("restore the root directory".into()));
        }
        Ok(())
    };
    let child = match fork_result {
        Ok(ForkResult::Child) => {
            // Child remains chrooted into the bundle rootfs.
            drop(parent_sock);
            if creating_userns {
                let _ = crate::namespace::unshare_namespaces(crate::namespace::clone_flags::NEWNS);
            }
            for (i, m) in mounts.iter().enumerate() {
                if !is_proc_mount(m) {
                    continue;
                }
                let Ok(fd) = open_proc_mount_of_type(m, mount_label, context_type) else {
                    libcrun_sys::exit_immediately(1);
                };
                let idx = (i as u32).to_le_bytes();
                if libcrun_sys::send_fd(child_sock.as_fd(), fd.as_raw_fd(), &idx).is_err() {
                    libcrun_sys::exit_immediately(1);
                }
            }
            libcrun_sys::exit_immediately(0);
        }
        Ok(ForkResult::Parent(p)) => {
            restore()?;
            drop(child_sock);
            p
        }
        Err(e) => {
            let _ = restore();
            return Err(RootfsError::Message(format!(
                "fork: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    };

    let mut fds = Vec::new();
    let mut remaining = missing;
    while remaining > 0 {
        let mut idx_buf = [0u8; 4];
        match libcrun_sys::recv_fd_payload(parent_sock.as_fd(), &mut idx_buf) {
            Ok((Some(fd), n)) if n >= 4 => {
                let i = u32::from_le_bytes(idx_buf) as usize;
                if i < mounts.len() {
                    fds.push((i, fd));
                    remaining -= 1;
                }
            }
            _ => break,
        }
    }
    let _ = waitpid_ignore_stopped(Some(child), WaitOptions::empty());

    Ok(OpenProcMountsInPidns {
        all_opened: remaining == 0,
        fds,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn open_proc_mounts_in_pidns(
    _rootfs: &Path,
    _mounts: &[Mount],
    _creating_userns: bool,
    _mount_label: Option<&str>,
    _context_type: Option<&str>,
) -> Result<OpenProcMountsInPidns, RootfsError> {
    Err(RootfsError::Message(
        "open_proc_mounts_in_pidns requires Linux".into(),
    ))
}
/// Mount a single `name=systemd` cgroup under a tmpfs (force_cgroup_v1).
#[cfg(target_os = "linux")]
fn mount_cgroup_systemd_v1(
    target: &str,
    options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    let tmp = crate::mount_flags::ParsedMountOptions {
        flags: options.flags & !ms::BIND,
        data: vec!["size=1024k".into()],
        ..Default::default()
    };
    mount_fs("tmpfs", target, "tmpfs", &tmp)?;
    let sub = Path::new(target).join("systemd");
    fs::create_dir_all(&sub).map_err(|e| {
        RootfsError::Message(format!(
            "mkdirat `systemd`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let cg = crate::mount_flags::ParsedMountOptions {
        flags: options.flags & !ms::BIND,
        data: vec!["none,name=systemd,xattr".into()],
        ..Default::default()
    };
    mount_fs("cgroup", &sub.to_string_lossy(), "cgroup", &cg)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mount_cgroup_systemd_v1(
    _target: &str,
    _options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    Err(RootfsError::Message("cgroup mount requires Linux".into()))
}

/// C `libcrun_cgroups_create_symlinks`.
#[cfg(target_os = "linux")]
fn cgroups_create_symlinks(target: &Path) -> Result<(), RootfsError> {
    use std::os::unix::fs::symlink;
    const PAIRS: &[(&str, &str)] = &[
        ("cpu", "cpu,cpuacct"),
        ("cpuacct", "cpu,cpuacct"),
        ("net_cls", "net_cls,net_prio"),
        ("net_prio", "net_cls,net_prio"),
    ];
    for &(name, dest) in PAIRS {
        let link = target.join(name);
        match symlink(dest, &link) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(RootfsError::Message(format!(
                    "symlinkat `{}`: {e}",
                    link.display()
                )));
            }
        }
    }
    Ok(())
}

/// C `do_mount_cgroup_v1` — tmpfs at target, then per-controller mounts.
#[cfg(target_os = "linux")]
fn mount_oci_cgroup_v1(
    target: &str,
    options: &crate::mount_flags::ParsedMountOptions,
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, mkdirat, open, openat};

    let flags = options.flags & !ms::RDONLY;
    let mut tmpfs_data = vec!["size=1024k".into()];
    // C LABEL_MOUNT on the tmpfs — `options.data` already has the context=.
    tmpfs_data.extend(options.data.iter().cloned());
    let tmpfs = crate::mount_flags::ParsedMountOptions {
        flags,
        data: tmpfs_data,
        ..Default::default()
    };
    mount_fs("tmpfs", target, "tmpfs", &tmpfs)?;

    let target_fd = open(
        target,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        RootfsError::Message(format!(
            "open `{target}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let content = fs::read_to_string("/proc/self/cgroup").map_err(|e| {
        RootfsError::Message(format!(
            "read from file `self/cgroup`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    if content.is_empty() {
        return Err(RootfsError::Message(
            "invalid content from `/proc/self/cgroup`".into(),
        ));
    }

    for line in content.lines() {
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((mut subsystem, subpath)) = rest.split_once(':') else {
            continue;
        };
        if subsystem.is_empty() {
            continue;
        }
        let subsystem_fqn = subsystem;
        if let Some(stripped) = subsystem.strip_prefix("name=") {
            subsystem = stripped;
        }
        let subsystem = match subsystem {
            "net_prio,net_cls" => "net_cls,net_prio",
            "cpuacct,cpu" => "cpu,cpuacct",
            other => other,
        };
        let source_subsystem = format!("/sys/fs/cgroup/{subsystem}");
        if opts
            .cgroup_subsystem_mounts
            .iter()
            .any(|d| *d == source_subsystem)
        {
            continue;
        }
        let subpath = if opts.has_cgroup_ns {
            subpath
        } else {
            opts.cgroup_v1_path.unwrap_or(subpath)
        };
        let source_path = if subpath == "/" {
            source_subsystem.clone()
        } else {
            format!("{source_subsystem}{subpath}")
        };
        let subsystem_path = format!("{target}/{subsystem}");
        mkdirat(&target_fd, subsystem, Mode::from_bits_truncate(0o755)).map_err(|e| {
            RootfsError::Message(format!(
                "mkdirat `{subsystem_path}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let subsystem_fd = openat(
            &target_fd,
            subsystem,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| {
            RootfsError::Message(format!(
                "open `{subsystem_path}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let mounted = if opts.has_cgroup_ns {
            let cg = crate::mount_flags::ParsedMountOptions {
                flags: options.flags & !ms::BIND,
                data: vec![subsystem_fqn.to_string()],
                ..Default::default()
            };
            match mount_fs(&source_path, &subsystem_path, "cgroup", &cg) {
                Ok(()) => true,
                Err(e) => {
                    // C soft-skip ENOENT / ENODEV for missing v1 controllers.
                    use libcrun_sys::rustix::io::Errno;
                    if mount_err_is(&e, Errno::NOENT) || mount_err_is(&e, Errno::NODEV) {
                        false
                    } else {
                        return Err(e.into());
                    }
                }
            }
        } else {
            let bind = crate::mount_flags::ParsedMountOptions {
                flags: ms::BIND | (options.flags & !ms::BIND),
                ..Default::default()
            };
            match mount_bind(&source_path, &subsystem_path, &bind) {
                Ok(()) => true,
                Err(_) => {
                    // Nested container: bind the subsystem root.
                    match mount_bind(&source_subsystem, &subsystem_path, &bind) {
                        Ok(()) => true,
                        Err(e) => {
                            use libcrun_sys::rustix::io::Errno;
                            if mount_err_is(&e, Errno::NOENT) {
                                false
                            } else {
                                return Err(e.into());
                            }
                        }
                    }
                }
            }
        };
        if mounted {
            // Keep subsystem_fd alive until after mount (dirent pin).
            let _ = subsystem_fd.as_fd();
        }
    }

    cgroups_create_symlinks(Path::new(target))?;
    let _ = target_fd;
    Ok(())
}

/// OCI `type=cgroup` / `cgroup2` (C `do_mount_cgroup` / `do_mount_cgroup_v2`).
///
/// Prefer a fresh `cgroup2` mount (correct after `enter_cgroup_ns`). On
/// `EPERM`/`EBUSY`, try a tiny tmpfs underlay then `cgroup2`, then bind-mount
/// `src_cgroup` (process cgroup when namespaced, else host root).
#[cfg(target_os = "linux")]
fn mount_oci_cgroup_from(
    target: &str,
    options: &crate::mount_flags::ParsedMountOptions,
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};

    if opts.cgroup_legacy {
        return mount_oci_cgroup_v1(target, options, opts);
    }

    let src_cgroup = if opts.has_cgroup_ns {
        opts.unified_cgroup_path
    } else {
        None
    };

    let flags = options.flags & !ms::BIND;
    let cg2 = crate::mount_flags::ParsedMountOptions {
        flags,
        data: options.data.clone(),
        ..Default::default()
    };
    // C `do_mount` uses fsopen/fsmount/move_mount first: unlike mount(2) it can
    // stack a new cgroup2 over an existing one (e.g. from an rbind of `/sys`).
    if try_fsopen_move("cgroup2", "cgroup2", target, None, None, &options.data)? {
        // cgroup mounts run after the deferred remount queue was flushed, so
        // apply the read-only remount right away.
        apply_fsopen_mount_flags(target, "cgroup2", "cgroup2", &cg2, None)?;
        return Ok(());
    }
    let direct_bind: bool;
    match mount_fs("cgroup2", target, "cgroup2", &cg2) {
        Ok(()) => return Ok(()),
        Err(e) => {
            // Match C strerror (not Rust `(os error N)`).
            use libcrun_sys::rustix::io::Errno;
            let busy = mount_err_is(&e, Errno::BUSY);
            let perm = mount_err_is(&e, Errno::PERM) || mount_err_is(&e, Errno::ACCESS);
            let inval = mount_err_is(&e, Errno::INVAL);
            // C: EPERM/EBUSY fall back. Some hosts (rbind of /sys covering
            // /sys/fs/cgroup as sysfs) return EINVAL instead of EBUSY — treat
            // that like busy when there are no cgroup data options (invalid
            // options must still fail; see cgroup-v2-mount-options).
            let cover_inval = inval && options.data.is_empty();
            // C: on EBUSY (a cgroup mount already covers the target, e.g. via
            // an rbind of `/sys`) stack a fresh cgroup2 over a tmpfs underlay;
            // on EPERM go straight to the bind fallback, which stacks a bind
            // of the container's cgroup over whatever is mounted there.
            direct_bind = perm && !busy;
            let try_underlay = busy || cover_inval;
            if !perm && !busy && !cover_inval {
                return Err(e.into());
            }
            if try_underlay {
                // C: `mount tmpfs … MS_PRIVATE, "nr_blocks=1,nr_inodes=1"`.
                // Keep PRIVATE in `propagation` (not mount flags).
                let tmpfs = crate::mount_flags::ParsedMountOptions {
                    flags: 0,
                    propagation: ms::PRIVATE,
                    data: vec!["nr_blocks=1".into(), "nr_inodes=1".into()],
                    ..Default::default()
                };
                if mount_fs("tmpfs", target, "tmpfs", &tmpfs).is_ok() {
                    let _ = crate::mount::mount_set_propagation(target, ms::PRIVATE);
                    match mount_fs("cgroup2", target, "cgroup2", &cg2) {
                        Ok(()) => return Ok(()),
                        Err(e2) => {
                            // Invalid options must still fail after underlay.
                            if mount_err_is(&e2, Errno::INVAL) {
                                let _ = unmount(target, UnmountFlags::DETACH);
                                return Err(e2.into());
                            }
                            // Peel the tmpfs when possible (C `try_umount`).
                            let _ = unmount(target, UnmountFlags::DETACH);
                            // In a user namespace umount may EPERM — if a tmpfs
                            // underlay remains, remount it read-only so
                            // `/sys/fs/cgroup` is still `ro` (mount-ro-cgroup).
                            if topmost_fstype(target).as_deref() == Some("tmpfs")
                                && options.flags & ms::RDONLY != 0
                            {
                                let remount = crate::mount_flags::ParsedMountOptions {
                                    flags: ms::BIND | ms::REMOUNT | ms::RDONLY,
                                    has_flag_options: true,
                                    ..Default::default()
                                };
                                let _ = mount_bind(target, target, &remount);
                                return Ok(());
                            }
                        }
                    }
                } else if !perm && !busy {
                    return Err(e.into());
                }
            }
        }
    }

    // If a cgroup/cgroup2 is already mounted here (e.g. via rbind of `/sys` or
    // after peeling a failed tmpfs underlay), remount flags in place. Binding
    // the path onto itself can peel the stack and expose the underlying sysfs.
    if !direct_bind && path_is_cgroup_mount(target) {
        if options.flags & !(ms::BIND | ms::REC) != 0 || options.has_flag_options {
            let remount = crate::mount_flags::ParsedMountOptions {
                flags: (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC,
                has_flag_options: true,
                ..options.clone()
            };
            let _ = mount_bind(target, target, &remount);
        }
        return Ok(());
    }

    let v1 = crate::mount_flags::ParsedMountOptions {
        flags,
        data: options.data.clone(),
        ..options.clone()
    };
    if mount_fs("cgroup", target, "cgroup", &v1).is_ok() {
        return Ok(());
    }

    let src = src_cgroup.unwrap_or("/sys/fs/cgroup");
    // Prefer open_tree + MOUNT_ATTR_RDONLY (avoids remount EPERM on a sysfs
    // bind under a user namespace).
    {
        let rdonly = options.flags & ms::RDONLY != 0;
        if let Ok(fd) = crate::mount::get_bind_mount(None, src, true, rdonly, false, ms::PRIVATE)
            && move_bind_onto_dest(&fd, Path::new(target), false).is_ok()
        {
            return Ok(());
        }
    }
    let bind = crate::mount_flags::ParsedMountOptions {
        flags: ms::BIND | ms::REC,
        ..Default::default()
    };
    match mount_bind(src, target, &bind) {
        Ok(()) => Ok(()),
        Err(e) => {
            // C `diagnose_mount_failure`: umask-blocked current cgroup.
            if let Some(path) = opts.unified_cgroup_path {
                let denied = match fs::metadata(path) {
                    Err(err) if err.raw_os_error() == Some(13) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
                    Ok(_) => fs::File::open(path)
                        .err()
                        .is_some_and(|err| err.raw_os_error() == Some(13)),
                    Err(_) => false,
                };
                if denied {
                    return Err(RootfsError::Message(format!(
                        "mount `{src}` to `{target}`: {e}: the current cgroup is not accessible (too restrictive umask?)"
                    )));
                }
            }
            Err(e.into())
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn mount_oci_cgroup_from(
    _target: &str,
    _options: &crate::mount_flags::ParsedMountOptions,
    _opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    Err(RootfsError::Message("cgroup mount requires Linux".into()))
}

/// Apply one OCI mount relative to `rootfs`.
pub fn apply_mount(
    rootfs: &Path,
    m: &Mount,
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
) -> Result<(), RootfsError> {
    apply_mount_with_opts(
        rootfs,
        m,
        container_uid_maps,
        container_gid_maps,
        &ApplyMountsOpts::default(),
        None,
    )
}

/// Apply one OCI mount with annotation / pidns options.
pub fn apply_mount_with_opts(
    rootfs: &Path,
    m: &Mount,
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
    opts: &ApplyMountsOpts<'_>,
    preopened_source: Option<&OwnedFd>,
) -> Result<(), RootfsError> {
    let dest_s = m.destination.as_deref().unwrap_or("/");
    let target = dest_under_root(rootfs, dest_s)?;
    // C empty mount target → replace rootfs (`do_mount_replace_rootfs`).
    let replace_rootfs = dest_s.trim_matches('/').is_empty();
    // C `process_single_mount`: defaults only when `options == NULL`.
    let mut options = if m.options.is_none() {
        let (flags, data) = crate::mount_flags::get_default_flags(dest_s, opts.host_uid);
        ParsedMountOptions {
            flags,
            data,
            ..Default::default()
        }
    } else {
        parse_mount_options(m.options.as_deref().unwrap_or(&[]))
    };
    let fstype = m.r#type.as_deref().unwrap_or("");
    let source = m.source.as_deref().unwrap_or("");

    let (is_bind_opt, recursive_bind, src_nofollow) = is_bind_mount(m.options.as_deref());
    // OCI: `type` is optional for binds; options with bind/rbind are enough.
    let bind = options.flags & ms::BIND != 0 || fstype == "bind" || is_bind_opt;
    let idmap = crate::idmap::find_idmap_option(m.options.as_deref());
    let has_mount_maps = m.uid_mappings.as_ref().is_some_and(|v| !v.is_empty())
        || m.gid_mappings.as_ref().is_some_and(|v| !v.is_empty());
    let dest_nofollow = options.extra.contains(ExtraMountFlags::DEST_NOFOLLOW);
    let copy_symlink = options.extra.contains(ExtraMountFlags::COPY_SYMLINK);
    // C: `copy-symlink` is mutually exclusive with `src-nofollow` / `dest-nofollow`.
    if copy_symlink && (src_nofollow || dest_nofollow) {
        return Err(RootfsError::Message(
            "`copy-symlink` is mutually exclusive with `src-nofollow` and `dest-nofollow`".into(),
        ));
    }
    // C handles `copy-symlink` of a real symlink before destination creation.
    // Creating a regular file via `ensure_dest` first makes `symlinkat` hit
    // EEXIST and `readlink` then fails with EINVAL. Prefer the host-cached
    // target (C `copy_symlink_targets`) once `host_root_switched`.
    if bind && copy_symlink && !source.is_empty() {
        let cached = opts
            .copy_symlink_targets
            .and_then(|t| t.get(opts.mount_index))
            .and_then(|o| o.as_deref());
        let is_symlink = if cached.is_some() {
            true
        } else {
            let mode = get_bind_source_mode(source, opts.old_root_fd, true)?;
            libcrun_sys::rustix::fs::FileType::from_raw_mode(mode)
                == libcrun_sys::rustix::fs::FileType::Symlink
        };
        if is_symlink {
            let owned;
            let link_s = if let Some(c) = cached {
                c
            } else {
                owned = read_bind_source_link(source, opts.old_root_fd)?;
                owned.as_str()
            };
            crun_utils::safe_create_symlink_under(rootfs, link_s, dest_s).map_err(|e| {
                RootfsError::Message(format!("copy-symlink `{source}` → `{dest_s}`: {e}"))
            })?;
            return Ok(());
        }
    }
    // C: ensure a file destination when the bind source is a non-directory.
    // With a preopened source fd, probe via `/proc/self/fd` (path may be mode 000).
    // `src-nofollow` treats a symlink source as a non-directory (bind the link).
    let file_dest = bind && {
        if src_nofollow {
            true
        } else if let Some(fd) = preopened_source {
            let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
            match fs::metadata(&path) {
                Ok(meta) => !meta.is_dir(),
                Err(_) => false,
            }
        } else if !source.is_empty() {
            match get_bind_source_mode(source, opts.old_root_fd, true) {
                Ok(mode) => {
                    libcrun_sys::rustix::fs::FileType::from_raw_mode(mode)
                        != libcrun_sys::rustix::fs::FileType::Directory
                }
                Err(_) => false,
            }
        } else {
            false
        }
    };
    // C `prepare_sysfs_or_proc_mount` before generic ensure for proc/sysfs.
    let is_sysfs_or_proc = matches!(fstype, "proc" | "sysfs") && !bind;
    let target = if is_sysfs_or_proc {
        prepare_sysfs_or_proc_mount(rootfs, dest_s)?;
        target
    } else if dest_nofollow {
        // C `OPTION_DEST_NOFOLLOW`: destination must already exist; do not
        // follow or recreate through a dangling symlink. Also reject overlays
        // of proc/sysfs/devpts (`check_valid_no_follow_file_system`).
        #[cfg(target_os = "linux")]
        {
            use libcrun_sys::rustix::fs::{Mode, OFlags};
            let dest_check = dest_s.trim_start_matches('/');
            if dest_check.is_empty() {
                target
            } else {
                let root_s = rootfs.to_string_lossy();
                let root_fd = libcrun_sys::rustix::fs::open(
                    rootfs,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    RootfsError::Message(format!(
                        "open `{}`: {}",
                        rootfs.display(),
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                let fd = crun_utils::safe_openat(
                    &root_fd,
                    Some(&root_s),
                    dest_check,
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    RootfsError::Message(format!(
                        "dest-nofollow: cannot open `{}`: {e}",
                        target.display()
                    ))
                })?;
                check_valid_no_follow_file_system(&fd, dest_check)?;
                in_root_target(rootfs, &fd, dest_check)?
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if fs::symlink_metadata(&target).is_err() {
                return Err(RootfsError::Message(format!(
                    "dest-nofollow: `{}` does not exist",
                    target.display()
                )));
            }
            target
        }
    } else {
        ensure_dest_in_root(rootfs, &target, file_dest)?.unwrap_or(target)
    };

    // C `append_tmpfs_mode_if_missing`: inherit destination mode when unset.
    if fstype == "tmpfs" && !options.data.iter().any(|d| d.starts_with("mode=")) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::symlink_metadata(&target)
                && meta.file_type().is_dir()
            {
                options
                    .data
                    .push(format!("mode={:o}", meta.permissions().mode() & 0o7777));
            }
        }
    }

    // C `maybe_get_idmapped_mount` applies to bind and non-bind mounts.
    let want_idmap = idmap.is_some() || has_mount_maps;
    if want_idmap {
        let maps = IdmapMountMaps {
            mount_uid: m.uid_mappings.as_deref(),
            mount_gid: m.gid_mappings.as_deref(),
            container_uid: container_uid_maps,
            container_gid: container_gid_maps,
            option_rest: idmap.as_ref().and_then(|id| id.rest.as_deref()),
        };
        let setattr_rec = idmap.as_ref().map(|id| id.recursive).unwrap_or(false);
        let target_s = target.to_string_lossy();

        // Prefer parent-prepared idmap fd (create prepare / runtime).
        if let Some(fd) = preopened_source {
            let target_fd = move_bind_onto_dest(fd, &target, dest_nofollow)?;
            #[cfg(target_os = "linux")]
            if bind {
                after_bind_move(
                    &target,
                    &target_fd,
                    &options,
                    opts.remounts,
                    replace_rootfs,
                    rootfs,
                    opts.proc_fd,
                )?;
            } else {
                let src = if source.is_empty() { fstype } else { source };
                apply_fsopen_mount_flags(&target_s, src, fstype, &options, opts.remounts)?;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (target_fd, &options);
            return Ok(());
        }

        if bind {
            if source.is_empty() {
                return Err(RootfsError::Message(format!(
                    "bind mount `{dest_s}` missing source"
                )));
            }
            let open_rec = recursive_bind || options.flags & ms::REC != 0;
            #[cfg(target_os = "linux")]
            {
                let tree = crate::idmap::prepare_idmapped_mount_fd(
                    source,
                    open_rec,
                    setattr_rec,
                    src_nofollow,
                    &maps,
                    None,
                )
                .map_err(|e| RootfsError::Message(e.to_string()))?;
                let target_fd = move_bind_onto_dest(&tree, &target, dest_nofollow)?;
                after_bind_move(
                    &target,
                    &target_fd,
                    &options,
                    opts.remounts,
                    replace_rootfs,
                    rootfs,
                    opts.proc_fd,
                )?;
                return Ok(());
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (open_rec, setattr_rec, &maps);
                return Err(RootfsError::Message("idmapped mounts require Linux".into()));
            }
        }

        // Non-bind: open_mount_type + MOUNT_ATTR_IDMAP (fail closed, not classic mount).
        if fstype.is_empty() {
            return Err(RootfsError::Message(format!(
                "idmapped mount `{dest_s}` missing type"
            )));
        }
        #[cfg(target_os = "linux")]
        {
            let fd = crate::idmap::prepare_idmapped_fs_mount_fd(fstype, setattr_rec, &maps, None)
                .map_err(|e| RootfsError::Message(e.to_string()))?;
            let target_fd = move_bind_onto_dest(&fd, &target, dest_nofollow)?;
            let src = if source.is_empty() { fstype } else { source };
            apply_fsopen_mount_flags(&target_s, src, fstype, &options, opts.remounts)?;
            let _ = target_fd;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (setattr_rec, &maps);
            return Err(RootfsError::Message("idmapped mounts require Linux".into()));
        }
    }

    if bind {
        if source.is_empty() {
            return Err(RootfsError::Message(format!(
                "bind mount `{dest_s}` missing source"
            )));
        }
        // C: `S_ISLNK` + `DEST_NOFOLLOW` without a parent-prepared fd →
        // `get_bind_mount(..., recursive=true, rdonly=true)` via `old_root_fd`
        // for absolute sources (host `/` may be gone after OPEN_TREE `setns`).
        let symlink_dest_nofollow_fd: Option<OwnedFd> = if preopened_source.is_none()
            && dest_nofollow
        {
            match get_bind_source_mode(source, opts.old_root_fd, true) {
                Ok(mode)
                    if libcrun_sys::rustix::fs::FileType::from_raw_mode(mode)
                        == libcrun_sys::rustix::fs::FileType::Symlink =>
                {
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::fd::AsFd;
                        let tree = with_old_root_fd(opts.old_root_fd, |old| {
                            if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source))
                            {
                                crate::mount::get_bind_mount(
                                    Some(old.as_fd()),
                                    rel,
                                    true,
                                    true,
                                    src_nofollow,
                                    ms::PRIVATE,
                                )
                                .map_err(|e| {
                                    RootfsError::Message(format!(
                                        "open mount source `{source}`: {e}"
                                    ))
                                })
                            } else if opts.host_root_switched {
                                Err(RootfsError::Message(format!(
                                    "move_mount `{source}` to `{dest_s}`"
                                )))
                            } else {
                                crate::mount::get_bind_mount(
                                    None,
                                    source,
                                    true,
                                    true,
                                    src_nofollow,
                                    ms::PRIVATE,
                                )
                                .map_err(|e| {
                                    RootfsError::Message(format!(
                                        "open mount source `{source}`: {e}"
                                    ))
                                })
                            }
                        })?;
                        Some(tree)
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        None
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let preopened_or_symlink = preopened_source.or(symlink_dest_nofollow_fd.as_ref());
        // C `get_bind_mount_locked_flags`: in a userns, keep source lock flags
        // that options did not clear (kernel forbids dropping them). Prefer
        // absolute sources via cached `old_root_fd` when host `/` is gone.
        if options.has_flag_options && in_user_namespace() {
            let opts_slice = m.options.as_deref().unwrap_or(&[]);
            let locked = if preopened_or_symlink.is_some() {
                crate::mount_flags::get_bind_mount_locked_flags(
                    source,
                    preopened_or_symlink,
                    opts_slice,
                )
            } else {
                with_old_root_fd(opts.old_root_fd, |old| {
                    if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source)) {
                        #[cfg(target_os = "linux")]
                        {
                            use std::os::fd::AsRawFd;
                            let via = format!("/proc/self/fd/{}/{}", old.as_raw_fd(), rel);
                            crate::mount_flags::get_bind_mount_locked_flags(&via, None, opts_slice)
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let _ = (old, rel);
                            crate::mount_flags::get_bind_mount_locked_flags(
                                source, None, opts_slice,
                            )
                        }
                    } else {
                        crate::mount_flags::get_bind_mount_locked_flags(source, None, opts_slice)
                    }
                })
            };
            options.flags |= locked;
        }
        if let Some(fd) = preopened_or_symlink {
            match move_bind_onto_dest(fd, &target, dest_nofollow) {
                Ok(target_fd) => {
                    #[cfg(target_os = "linux")]
                    after_bind_move(
                        &target,
                        &target_fd,
                        &options,
                        opts.remounts,
                        replace_rootfs,
                        rootfs,
                        opts.proc_fd,
                    )?;
                    #[cfg(not(target_os = "linux"))]
                    let _ = (target_fd, &options);
                    return Ok(());
                }
                Err(e) => {
                    // C: failed move of preopened bind → warn + mount(2) fallback.
                    preopened_move_mount_outcome(&e, source, dest_s, "bind", opts)?;
                }
            }
        }
        // C `get_path_in_rootfs`: bind sources inside the container rootfs must
        // be opened relative to the rootfs dirfd (sees prior mounts). Compare
        // canonical paths so a relative `rootfs` still matches an absolute
        // source written by the test suite (`os.path.realpath`).
        if let Some(rel) = crate::mount::path_relative_to_rootfs(rootfs, source) {
            let recursive = recursive_bind || options.flags & ms::REC != 0;
            let prop = if options.propagation != 0 {
                0
            } else {
                ms::PRIVATE
            };
            #[cfg(target_os = "linux")]
            {
                use libcrun_sys::rustix::fs::{Mode, OFlags, open};
                use std::os::fd::AsFd;
                let root_fd = open(
                    rootfs,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| {
                    RootfsError::Message(format!(
                        "open `{}`: {}",
                        rootfs.display(),
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                let tree = crate::mount::get_bind_mount(
                    Some(root_fd.as_fd()),
                    &rel,
                    recursive,
                    false,
                    src_nofollow,
                    prop,
                )
                .map_err(|e| {
                    // C `crun_error_wrap (err, "open mount source `%s`", source)`.
                    RootfsError::Message(format!("open mount source `{source}`: {e}"))
                })?;
                let target_fd = move_bind_onto_dest(&tree, &target, dest_nofollow)?;
                after_bind_move(
                    &target,
                    &target_fd,
                    &options,
                    opts.remounts,
                    replace_rootfs,
                    rootfs,
                    opts.proc_fd,
                )?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (rel, recursive, prop);
                mount_bind_with_remounts(
                    source,
                    &target.to_string_lossy(),
                    &options,
                    opts.remounts,
                )?;
            }
            return Ok(());
        }
        // dest-nofollow / src-nofollow: mount(2) follows destination symlinks;
        // use open_tree + move_mount onto an O_NOFOLLOW dest fd (C).
        // C #2122: shared/slave/unbindable keeps the source peer group (prop=0)
        // at apply time so mountinfo IDs stay in config order (not parent prepare).
        let recursive = recursive_bind || options.flags & ms::REC != 0;
        let wants_peer = options.propagation & (ms::SHARED | ms::SLAVE | ms::UNBINDABLE) != 0;
        if dest_nofollow || src_nofollow || wants_peer {
            let open_prop = if wants_peer { 0 } else { ms::PRIVATE };
            // C: absolute sources via `old_root_fd` after host root is gone.
            #[cfg(target_os = "linux")]
            let tree = {
                use std::os::fd::AsFd;
                with_old_root_fd(opts.old_root_fd, |old| {
                    if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source)) {
                        crate::mount::get_bind_mount(
                            Some(old.as_fd()),
                            rel,
                            recursive,
                            false,
                            src_nofollow,
                            open_prop,
                        )
                    } else if opts.host_root_switched {
                        Err(crate::mount::MountError::Message(format!(
                            "move_mount `{source}` to `{dest_s}`"
                        )))
                    } else {
                        crate::mount::get_bind_mount(
                            None,
                            source,
                            recursive,
                            false,
                            src_nofollow,
                            open_prop,
                        )
                    }
                })?
            };
            #[cfg(not(target_os = "linux"))]
            let tree = {
                let _ = open_prop;
                if opts.host_root_switched {
                    return Err(RootfsError::Message(format!(
                        "move_mount `{source}` to `{dest_s}`"
                    )));
                }
                crate::mount::get_bind_mount(
                    None,
                    source,
                    recursive,
                    false,
                    src_nofollow,
                    ms::PRIVATE,
                )?
            };
            let target_fd = move_bind_onto_dest(&tree, &target, dest_nofollow)?;
            #[cfg(target_os = "linux")]
            after_bind_move(
                &target,
                &target_fd,
                &options,
                opts.remounts,
                replace_rootfs,
                rootfs,
                opts.proc_fd,
            )?;
            #[cfg(not(target_os = "linux"))]
            let _ = target_fd;
            return Ok(());
        }
        let target_s = target.to_string_lossy();
        // C classic mount(2) fallback: absolute via `/proc/self/fd/<old_root>/…`.
        #[cfg(target_os = "linux")]
        {
            let via_old = with_old_root_fd(opts.old_root_fd, |old| {
                if let (Some(old), Some(rel)) = (old, abs_source_under_old_root(source)) {
                    use std::os::fd::AsRawFd;
                    Some(format!("/proc/self/fd/{}/{}", old.as_raw_fd(), rel))
                } else {
                    None
                }
            });
            if let Some(via) = via_old {
                mount_bind_with_remounts(&via, &target_s, &options, opts.remounts)?;
                apply_recursive_mount_attrs(&target_s, None, &options)?;
                if replace_rootfs {
                    do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
                }
                return Ok(());
            }
        }
        if opts.host_root_switched {
            return Err(RootfsError::Message(format!(
                "move_mount `{source}` to `{dest_s}`"
            )));
        }
        mount_bind_with_remounts(source, &target_s, &options, opts.remounts)?;
        apply_recursive_mount_attrs(&target_s, None, &options)?;
        if replace_rootfs {
            do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
        }
        return Ok(());
    }

    // force_cgroup_v1: replace matching cgroup destination with name=systemd layout.
    if let Some(v1_dest) = opts.force_cgroup_v1_dest
        && (dest_s == v1_dest || dest_s.trim_end_matches('/') == v1_dest.trim_end_matches('/'))
    {
        return mount_cgroup_systemd_v1(&target.to_string_lossy(), &options);
    }

    let label_how = crate::lsm::get_mount_label_how(fstype);
    // C `add_selinux_mount_label` only for LABEL_MOUNT (not proc/sysfs/mqueue).
    if matches!(label_how, crate::lsm::MountLabelHow::Mount)
        && let Some(ctype) = opts.context_type.filter(|c| !c.is_empty())
    {
        let joined = options.data.join(",");
        let with_label =
            crate::lsm::add_selinux_mount_label(Some(&joined), opts.mount_label, ctype);
        if with_label != joined {
            options.data.clear();
            if !with_label.is_empty() {
                options.data.push(with_label);
            }
        }
    }

    // C: parent/child premount fds for non-bind mounts (overlay, …) are
    // attached with move_mount — do this before the classic mount(2) path.
    // On failure: C warns (unless ENOSYS) and falls back unless host_root_switched
    // or delayed-pidns proc.
    if !bind && let Some(fd) = preopened_source {
        match move_bind_onto_dest(fd, &target, dest_nofollow) {
            Ok(target_fd) => {
                #[cfg(target_os = "linux")]
                {
                    let target_s = target.to_string_lossy();
                    let src = if source.is_empty() { fstype } else { source };
                    apply_fsopen_mount_flags(&target_s, src, fstype, &options, opts.remounts)?;
                    let _ = target_fd;
                    if replace_rootfs {
                        do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = (target_fd, replace_rootfs);
                return Ok(());
            }
            Err(e) => {
                let src = if source.is_empty() { fstype } else { source };
                preopened_move_mount_outcome(&e, src, dest_s, fstype, opts)?;
            }
        }
    }

    match fstype {
        "cgroup" | "cgroup2" => {
            // C `do_mount_cgroup` → v1/v2 by host mode; v2 bind uses
            // `unified_cgroup_path` when cgroupns is set.
            return mount_oci_cgroup_from(&target.to_string_lossy(), &options, opts);
        }
        "proc" | "sysfs" | "tmpfs" | "devpts" | "mqueue" => {
            let src = if source.is_empty() { fstype } else { source };
            let target_s = target.to_string_lossy();
            // C `OPTION_TMPCOPYUP`: snapshot destination contents before the
            // tmpfs mount covers them, then copy back afterward.
            let copy_from = open_tmpcopyup_source(
                dest_s,
                &target,
                fstype,
                options.extra.contains(ExtraMountFlags::TMPCOPYUP),
            )?;
            let (fs_ctx_type, fs_ctx_label) =
                if matches!(label_how, crate::lsm::MountLabelHow::Mount) {
                    (opts.context_type, opts.mount_label)
                } else {
                    (None, None)
                };
            // Prefer fsopen when possible. Skip when mount-flag options are set
            // without data that fsopen can express (C still uses mount(2) then).
            // C `do_mount`: strip MS_RDONLY for the initial mount; remount RO
            // later so children (e.g. `/dev/pts` under `/dev`) can still mkdir.
            let want_ro = options.flags & ms::RDONLY != 0;
            let mut mount_opts = options.clone();
            mount_opts.flags &= !ms::RDONLY;
            if opts.prefer_fsopen
                && try_fsopen_move(
                    fstype,
                    src,
                    &target_s,
                    fs_ctx_type,
                    fs_ctx_label,
                    &mount_opts.data,
                )?
            {
                #[cfg(target_os = "linux")]
                apply_fsopen_mount_flags(&target_s, src, fstype, &options, opts.remounts)?;
                if matches!(label_how, crate::lsm::MountLabelHow::Xattr) {
                    crate::lsm::apply_selinux_xattr(&target_s, opts.mount_label);
                }
                finish_tmpcopyup(copy_from, rootfs, &target_s)?;
                if replace_rootfs {
                    do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
                }
                return Ok(());
            }
            match mount_fs(src, &target_s, fstype, &mount_opts) {
                Ok(()) => {
                    // C: RDONLY, or proc with mount data → remount.
                    let need_remount = want_ro || (fstype == "proc" && !options.data.is_empty());
                    if need_remount {
                        defer_or_do_rdonly_remount(
                            &target_s,
                            options.flags,
                            opts.remounts,
                            fstype == "proc",
                        )?;
                    }
                    apply_recursive_mount_attrs(&target_s, None, &options)?;
                }
                Err(e) if fstype == "sysfs" => {
                    // C `sysfs_userns_fallback`: only when RDONLY + in a userns;
                    // bind-mount host `/sys` (optionally via old-root fd).
                    let rdonly = options.flags & ms::RDONLY != 0;
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::fd::AsFd;
                        if !(rdonly && in_user_namespace()) {
                            return Err(e.into());
                        }
                        let orig = e.to_string();
                        let mut sysfd: Option<OwnedFd> = None;
                        // Prefer create-time cached host `/` (before OPEN_TREE
                        // setns); else lazy open (classic path still has host `/`).
                        let lazy_old_root = if opts.old_root_fd.is_none() {
                            crate::mount::get_old_root_fd().ok()
                        } else {
                            None
                        };
                        let opened = with_old_root_fd(opts.old_root_fd, |cached| {
                            let old = cached.or(lazy_old_root.as_ref())?;
                            let fd = crate::mount::get_bind_mount(
                                Some(old.as_fd()),
                                "sys",
                                true,
                                true,
                                false,
                                ms::PRIVATE,
                            )
                            .ok()?;
                            move_bind_onto_dest(&fd, &target, false).ok()
                        });
                        if let Some(reopened) = opened {
                            sysfd = Some(reopened);
                        }
                        if sysfd.is_none()
                            && let Ok(fd) = crate::mount::get_bind_mount(
                                None,
                                "/sys",
                                true,
                                true,
                                false,
                                ms::PRIVATE,
                            )
                            && let Ok(reopened) = move_bind_onto_dest(&fd, &target, false)
                        {
                            sysfd = Some(reopened);
                        }
                        if sysfd.is_none() {
                            use std::os::fd::AsRawFd;
                            let bind = crate::mount_flags::ParsedMountOptions {
                                flags: ms::BIND | ms::REC | ms::RDONLY,
                                has_flag_options: true,
                                ..Default::default()
                            };
                            let via_old = with_old_root_fd(opts.old_root_fd, |cached| {
                                cached
                                    .or(lazy_old_root.as_ref())
                                    .map(|fd| format!("/proc/self/fd/{}/sys", fd.as_raw_fd()))
                            });
                            let src = via_old.as_deref().unwrap_or("/sys");
                            mount_bind(src, &target_s, &bind).map_err(|_| {
                                RootfsError::Message(format!("sysfs userns fallback: {orig}"))
                            })?;
                            // C `open_mount_target` after classic bind.
                            let reopen = libcrun_sys::rustix::fs::OFlags::PATH
                                | libcrun_sys::rustix::fs::OFlags::CLOEXEC;
                            sysfd = libcrun_sys::rustix::fs::open(
                                &target,
                                reopen | libcrun_sys::rustix::fs::OFlags::DIRECTORY,
                                libcrun_sys::rustix::fs::Mode::empty(),
                            )
                            .or_else(|_| {
                                libcrun_sys::rustix::fs::open(
                                    &target,
                                    reopen,
                                    libcrun_sys::rustix::fs::Mode::empty(),
                                )
                            })
                            .ok();
                        }
                        // C `do_remount` after reopen (flags without propagation).
                        if let Some(ref fd) = sysfd {
                            let remount_flags = (ms::REMOUNT | ms::BIND | options.flags)
                                & !(ms::SHARED
                                    | ms::SLAVE
                                    | ms::PRIVATE
                                    | ms::UNBINDABLE
                                    | ms::REC);
                            crate::remount::do_remount(Some(fd), &target_s, remount_flags)
                                .map_err(|err| {
                                    RootfsError::Message(format!(
                                        "sysfs userns remount `{}`: {err}",
                                        target.display()
                                    ))
                                })?;
                        }
                        // C: no `/sys/fs/cgroup` mount, or that mount is ro/rro.
                        if !opts.has_sys_fs_cgroup_mount || opts.sys_fs_cgroup_readonly {
                            let _ = crate::paths::readonly_path(rootfs, "/sys/fs/cgroup");
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = rdonly;
                        return Err(e.into());
                    }
                }
                Err(e) => return Err(e.into()),
            }
            if matches!(label_how, crate::lsm::MountLabelHow::Xattr) {
                crate::lsm::apply_selinux_xattr(&target_s, opts.mount_label);
            }
            finish_tmpcopyup(copy_from, rootfs, &target_s)?;
            if replace_rootfs {
                do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
            }
        }

        "" => {
            return Err(RootfsError::Message(format!(
                "mount `{dest_s}` has empty type"
            )));
        }
        other => {
            let src = if source.is_empty() { other } else { source };
            let target_s = target.to_string_lossy();
            let (fs_ctx_type, fs_ctx_label) =
                if matches!(label_how, crate::lsm::MountLabelHow::Mount) {
                    (opts.context_type, opts.mount_label)
                } else {
                    (None, None)
                };
            if opts.prefer_fsopen
                && try_fsopen_move_under(
                    Some(rootfs),
                    other,
                    src,
                    &target_s,
                    fs_ctx_type,
                    fs_ctx_label,
                    &options.data,
                )?
            {
                #[cfg(target_os = "linux")]
                apply_fsopen_mount_flags(&target_s, src, other, &options, opts.remounts)?;
                if replace_rootfs {
                    do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
                }
                return Ok(());
            }
            // Strip MS_RDONLY on first mount; remount RO after (C do_mount).
            let want_ro = options.flags & ms::RDONLY != 0;
            let mut mount_opts = options.clone();
            mount_opts.flags &= !ms::RDONLY;
            mount_fs(src, &target_s, other, &mount_opts)?;
            // C: RDONLY, or proc with mount data → remount.
            let need_remount = want_ro || (other == "proc" && !options.data.is_empty());
            if need_remount {
                defer_or_do_rdonly_remount(
                    &target_s,
                    options.flags,
                    opts.remounts,
                    other == "proc",
                )?;
            }
            apply_recursive_mount_attrs(&target_s, None, &options)?;
            if replace_rootfs {
                do_mount_replace_rootfs(rootfs, opts.proc_fd)?;
            }
        }
    }
    Ok(())
}

/// Apply all OCI mounts under `rootfs` (best-effort order as given).
pub fn apply_mounts(
    rootfs: &Path,
    mounts: &[Mount],
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
) -> Result<(), RootfsError> {
    apply_mounts_with_opts(
        rootfs,
        mounts,
        container_uid_maps,
        container_gid_maps,
        &ApplyMountsOpts::default(),
        &[],
    )
    .map(|_| ())
}

/// Apply mounts with annotation / delayed-pidns options.
///
/// Returns deferred `proc` / `cgroup` mounts when the matching `defer_*` opts
/// are set; the caller must apply them after entering the target namespaces.
///
/// `preopened` is indexed like the original `mounts` slice (C `mount_fds`).
pub fn apply_mounts_with_opts(
    rootfs: &Path,
    mounts: &[Mount],
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
    opts: &ApplyMountsOpts<'_>,
    preopened: &[Option<OwnedFd>],
) -> Result<DeferredMounts, RootfsError> {
    // When `preopened[i]` holds an fsopen/open_tree fd (C `mount_fds`), apply
    // in config order via move_mount even if `defer_proc` — that is how C keeps
    // `/proc` ahead of later mounts under delayed pidns / userns.
    let mut deferred = DeferredMounts::default();
    for (i, m) in mounts.iter().enumerate() {
        let src_fd = preopened.get(i).and_then(|o| o.as_ref());
        let defer_this = src_fd.is_none()
            && ((opts.defer_proc && is_proc_mount(m)) || (opts.defer_cgroup && is_cgroup_mount(m)));
        if defer_this {
            if opts.defer_proc && is_proc_mount(m) {
                deferred.proc.push(m.clone());
            }
            if opts.defer_cgroup && is_cgroup_mount(m) {
                deferred.cgroup.push(m.clone());
            }
            continue;
        }
        let mut mopts = opts.clone();
        mopts.mount_index = i;
        apply_mount_with_opts(
            rootfs,
            m,
            container_uid_maps,
            container_gid_maps,
            &mopts,
            src_fd,
        )?;
    }
    Ok(deferred)
}

/// Apply deferred proc mounts after the process is in the target pidns.
pub fn apply_deferred_proc_mounts(
    rootfs: &Path,
    mounts: &[Mount],
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    let mut proc_opts = opts.clone();
    proc_opts.defer_proc = false;
    // Preserve caller `prefer_fsopen` (userns often needs classic mount(2)).
    for m in mounts {
        if is_proc_mount(m) {
            apply_mount_with_opts(rootfs, m, None, None, &proc_opts, None)?;
        }
    }
    Ok(())
}

/// Apply deferred cgroup mounts after `enter_cgroup_ns` (C mount order).
pub fn apply_deferred_cgroup_mounts(
    rootfs: &Path,
    mounts: &[Mount],
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    let mut cg_opts = opts.clone();
    cg_opts.defer_cgroup = false;
    for m in mounts {
        if is_cgroup_mount(m) {
            apply_mount_with_opts(rootfs, m, None, None, &cg_opts, None)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_sysfs_rejects_nested_path() {
        let tmp = std::env::temp_dir().join(format!("crun-prep-sysfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let err = prepare_sysfs_or_proc_mount(&tmp, "/nested/proc").unwrap_err();
        assert!(
            err.to_string().contains("must be mounted at the root"),
            "unexpected: {err}"
        );
        prepare_sysfs_or_proc_mount(&tmp, "/proc").unwrap();
        assert!(tmp.join("proc").is_dir());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn check_nofollow_rejects_proc() {
        use libcrun_sys::rustix::fs::{Mode, OFlags, open};
        let fd = open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = check_valid_no_follow_file_system(&fd, "proc").unwrap_err();
        assert!(err.to_string().contains("not allowed"), "unexpected: {err}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroups_symlinks_idempotent() {
        let tmp = std::env::temp_dir().join(format!("crun-cg-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        // Targets must exist for relative symlinks on some FS; create dirs.
        fs::create_dir(tmp.join("cpu,cpuacct")).unwrap();
        fs::create_dir(tmp.join("net_cls,net_prio")).unwrap();
        cgroups_create_symlinks(&tmp).unwrap();
        cgroups_create_symlinks(&tmp).unwrap(); // EEXIST ignored
        assert!(tmp.join("cpu").is_symlink());
        assert!(tmp.join("cpuacct").is_symlink());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_destination_symlink_resolves_in_root() {
        let tmp = std::env::temp_dir().join(format!("crun-dest-in-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let host_dir = tmp.join("host-dir");
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&host_dir).unwrap();
        fs::create_dir_all(&rootfs).unwrap();
        // Absolute link naming a host directory that also exists on the host.
        std::os::unix::fs::symlink(&host_dir, rootfs.join("link")).unwrap();

        let resolved = ensure_dest_in_root(&rootfs, &rootfs.join("link"), false)
            .unwrap()
            .unwrap();
        let rel = host_dir.strip_prefix("/").unwrap();
        assert_eq!(resolved, rootfs.join(rel));
        assert!(rootfs.join(rel).is_dir());
        let _ = fs::remove_dir_all(&tmp);
    }
}
