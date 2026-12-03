//! Runtime mounts into a live container (`crun mounts add|remove`).

use crun_oci_spec::{Linux, Mount, Process};
use crun_status::StatusFile;

/// OCI bits needed by the non-bind mount helper (C `container` in
/// `send_mounts_from_container_namespaces` / `open_mount_of_type`).
#[derive(Debug, Clone, Default)]
pub struct RuntimeMountSpec<'a> {
    pub linux: Option<&'a Linux>,
    pub process: Option<&'a Process>,
    /// `run.oci.mount_context_type` (default `"context"`).
    pub context_type: Option<&'a str>,
}

#[derive(Debug)]
pub enum RuntimeMountError {
    Message(String),
}

impl std::fmt::Display for RuntimeMountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeMountError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RuntimeMountError {}

/// How the container's user namespace was configured (C `check_container_userns`).
#[derive(Debug, Clone, Default)]
pub struct RuntimeUsernsInfo {
    /// Container created a fresh user namespace (`user` with no `path`).
    pub new_userns: bool,
    /// Explicit userns path from the OCI config, if any.
    pub path: Option<String>,
}

/// Apply mounts inside the mount namespace of the container (absolute destinations).
#[cfg(target_os = "linux")]
pub fn make_runtime_mounts(
    status: &StatusFile,
    mounts: &[Mount],
    userns: &RuntimeUsernsInfo,
    spec: &RuntimeMountSpec<'_>,
) -> Result<(), RuntimeMountError> {
    use std::os::fd::{AsFd, OwnedFd};

    use crate::mount::get_bind_mount;
    use crate::mount_flags::{ms, parse_mount_options};
    use libcrun_sys::rustix::fs::{FileType, fstat};

    let pid = status.pid as i32;
    let (mntns_fd, owner_fd) = open_container_mntns(status, userns)?;

    let mut prepared: Vec<Option<OwnedFd>> = Vec::with_capacity(mounts.len());
    for m in mounts {
        let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let fstype = m.r#type.as_deref().unwrap_or("");
        let source = m.source.as_deref().unwrap_or("");
        let bind = options.flags & ms::BIND != 0 || fstype == "bind";
        let recursive = options.flags & ms::REC != 0;
        let (_, _, nofollow) = crate::mount_flags::is_bind_mount(m.options.as_deref());

        // C `maybe_get_idmapped_mount` for every mount before bind/non-bind fallback.
        let idmap = crate::idmap::find_idmap_option(m.options.as_deref());
        let has_mount_maps = m.uid_mappings.as_ref().is_some_and(|v| !v.is_empty())
            || m.gid_mappings.as_ref().is_some_and(|v| !v.is_empty());
        let want_idmap = idmap.is_some() || has_mount_maps;
        if want_idmap {
            let maps = crate::idmap::IdmapMountMaps {
                mount_uid: m.uid_mappings.as_deref(),
                mount_gid: m.gid_mappings.as_deref(),
                container_uid: spec.linux.and_then(|l| l.uid_mappings.as_deref()),
                container_gid: spec.linux.and_then(|l| l.gid_mappings.as_deref()),
                option_rest: idmap.as_ref().and_then(|id| id.rest.as_deref()),
            };
            let setattr_rec = idmap.as_ref().map(|id| id.recursive).unwrap_or(false);
            let fd = if bind {
                if source.is_empty() {
                    return Err(RuntimeMountError::Message(format!(
                        "bind mount `{}` missing source",
                        m.destination.as_deref().unwrap_or("/")
                    )));
                }
                crate::idmap::prepare_idmapped_mount_fd(
                    source,
                    recursive,
                    setattr_rec,
                    nofollow,
                    &maps,
                    Some(pid),
                )
            } else {
                if fstype.is_empty() {
                    return Err(RuntimeMountError::Message(format!(
                        "idmapped mount `{}` missing type",
                        m.destination.as_deref().unwrap_or("/")
                    )));
                }
                crate::idmap::prepare_idmapped_fs_mount_fd(fstype, setattr_rec, &maps, Some(pid))
            }
            .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
            prepared.push(Some(fd));
            continue;
        }

        if bind {
            if source.is_empty() {
                return Err(RuntimeMountError::Message(format!(
                    "bind mount `{}` missing source",
                    m.destination.as_deref().unwrap_or("/")
                )));
            }
            let mut prop = options.propagation & !(ms::REC);
            if prop == 0 {
                prop = ms::PRIVATE;
            }
            let fd = get_bind_mount(None, source, recursive, false, nofollow, prop)
                .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
            prepared.push(Some(fd));
        } else {
            prepared.push(None);
        }
    }

    open_nonbind_mounts(status, &owner_fd, mounts, &mut prepared, spec)?;

    // C `libcrun_make_runtime_mounts`: `do_mount_setattr` on prepared fds
    // (flags + recursive rec_clear/rec_set) before create-dest / move_mount.
    let host_uid = libcrun_sys::rustix::process::geteuid().as_raw();
    for (m, pre) in mounts.iter().zip(prepared.iter()) {
        let Some(fd) = pre.as_ref() else {
            continue;
        };
        let dest = m.destination.as_deref().unwrap_or("/");
        // C `get_runtime_mount_flags`: defaults only when `options == NULL`.
        let options = if m.options.is_none() {
            let (flags, _) = crate::mount_flags::get_default_flags(dest, host_uid);
            crate::mount_flags::ParsedMountOptions {
                flags,
                ..Default::default()
            }
        } else {
            parse_mount_options(m.options.as_deref().unwrap_or(&[]))
        };
        let set = options.flags | options.propagation;
        crate::remount::do_mount_setattr(false, dest, fd.as_fd(), 0, set)
            .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
        crate::remount::do_mount_setattr(
            true,
            dest,
            fd.as_fd(),
            options.rec_clear,
            options.rec_set,
        )
        .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
    }

    // Open container root before setns: userns create uses chroot (not pivot),
    // so the mntns root is still the host tree and destinations live under
    // `/proc/<pid>/root`.
    let root_path = format!("/proc/{pid}/root");
    let root_fd = libcrun_sys::rustix::fs::open(
        root_path.as_str(),
        libcrun_sys::rustix::fs::OFlags::PATH
            | libcrun_sys::rustix::fs::OFlags::DIRECTORY
            | libcrun_sys::rustix::fs::OFlags::CLOEXEC,
        libcrun_sys::rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{root_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Join owner userns before mntns so CAP_SYS_ADMIN is in the owning userns.
    run_in_owner_and_mntns(&owner_fd, &mntns_fd, true, || {
        chroot_to_rootfd(&root_fd)?;
        for (m, pre) in mounts.iter().zip(prepared.iter()) {
            let Some(fd) = pre.as_ref() else {
                continue;
            };
            let dest = m.destination.as_deref().unwrap_or("/");
            let as_dir = fstat(fd.as_fd())
                .map(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
                .unwrap_or(true);
            let _ = open_destination_nofollow(dest, as_dir)?;
        }
        Ok(())
    })?;

    run_in_owner_and_mntns(&owner_fd, &mntns_fd, false, || {
        chroot_to_rootfd(&root_fd)?;
        for (m, pre) in mounts.iter().zip(prepared) {
            let Some(fd) = pre else {
                continue;
            };
            let dest = m.destination.as_deref().unwrap_or("/");
            let as_dir = fstat(fd.as_fd())
                .map(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
                .unwrap_or(true);
            let dest_fd = open_destination_nofollow(dest, as_dir)?;
            move_mount_to_dest_fd(&fd, &dest_fd, dest)?;
        }
        Ok(())
    })
}

/// Unmount destinations inside the mount namespace of the container.
#[cfg(target_os = "linux")]
pub fn destroy_runtime_mounts(
    status: &StatusFile,
    mounts: &[Mount],
    userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    let pid = status.pid as i32;
    let (mntns_fd, owner_fd) = open_container_mntns(status, userns)?;
    let root_path = format!("/proc/{pid}/root");
    let root_fd = libcrun_sys::rustix::fs::open(
        root_path.as_str(),
        libcrun_sys::rustix::fs::OFlags::PATH
            | libcrun_sys::rustix::fs::OFlags::DIRECTORY
            | libcrun_sys::rustix::fs::OFlags::CLOEXEC,
        libcrun_sys::rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{root_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    run_in_owner_and_mntns(&owner_fd, &mntns_fd, false, || {
        chroot_to_rootfd(&root_fd)?;
        for m in mounts {
            let dest = m.destination.as_deref().unwrap_or("/");
            umount_nofollow(dest)?;
        }
        Ok(())
    })
}

/// Ensure each mount has at least the requested RO/NOSUID/NODEV/NOEXEC flags
/// (C `libcrun_restrict_mounts_in_container`).
#[cfg(target_os = "linux")]
pub fn restrict_mounts_in_container(pid: i32, mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    use crate::mount_flags::{mount_flags_from_statfs, ms, parse_mount_options};
    use crate::remount::do_mount_setattr;
    use libcrun_sys::rustix::fs::{Mode, OFlags, fstatfs, open};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::mount::{MountFlags, mount_remount};
    use std::os::fd::AsFd;

    let ns_path = format!("/proc/{pid}/ns/mnt");
    let mntns = open(
        ns_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{ns_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Open container root before setns(mnt) — `/proc/<pid>/root` is a host
    // path (C `libcrun_restrict_mounts_in_container`).
    let root_path = format!("/proc/{pid}/root");
    let root_fd = open(
        root_path.as_str(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{root_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Re-open owner of mntns so we join userns before mntns (same as add).
    let owner_fd = libcrun_sys::ns_get_userns(mntns.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!(
            "get the owner of the mount namespace: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    run_in_owner_and_mntns(&owner_fd, &mntns, false, || {
        use libcrun_sys::rustix::process::{chdir, fchdir};
        // C `do_restrict_mounts_in_a_container`: single text for fchdir/chroot.
        fchdir(&root_fd).map_err(|e| {
            RuntimeMountError::Message(format!(
                "chroot to the container root: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        std::os::unix::fs::chroot(".").map_err(|e| {
            RuntimeMountError::Message(format!(
                "chroot to the container root: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        chdir("/").map_err(|e| {
            RuntimeMountError::Message(format!(
                "chroot to the container root: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let root = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RuntimeMountError::Message(format!(
                "open `/`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        for m in mounts {
            let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
            let want = options.flags & (ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC);
            if want == 0 {
                continue;
            }
            let target = m
                .destination
                .as_deref()
                .unwrap_or("/")
                .trim_start_matches('/');
            let fd = match crun_utils::safe_openat(
                &root,
                Some("/"),
                target,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => continue,
                Err(e) => {
                    return Err(RuntimeMountError::Message(format!("open `/{target}`: {e}")));
                }
            };
            let sfs = fstatfs(&fd).map_err(|e| {
                RuntimeMountError::Message(format!(
                    "statfs `/{target}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            let current = mount_flags_from_statfs(sfs.f_flags as u64);
            if current & want == want {
                continue;
            }
            match do_mount_setattr(false, target, &fd, 0, want) {
                Ok(()) => continue,
                Err(e)
                    if e.raw_os_error() == Some(Errno::NOSYS.raw_os_error())
                        || e.raw_os_error() == Some(Errno::INVAL.raw_os_error()) => {}
                Err(e) => return Err(RuntimeMountError::Message(e.to_string())),
            }
            // Without mount_setattr(2) remount through the path; the remount
            // clears unspecified per-mount flags, so keep the current ones.
            let path = format!("/{target}");
            mount_remount(
                path.as_str(),
                MountFlags::from_bits_retain((ms::BIND | want | current) as _),
                "",
            )
            .map_err(|e| {
                RuntimeMountError::Message(format!(
                    "remount `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        }
        Ok(())
    })
}

#[cfg(not(target_os = "linux"))]
pub fn restrict_mounts_in_container(_pid: i32, _mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "restrict_mounts requires Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn make_runtime_mounts(
    _status: &StatusFile,
    _mounts: &[Mount],
    _userns: &RuntimeUsernsInfo,
    _spec: &RuntimeMountSpec<'_>,
) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn destroy_runtime_mounts(
    _status: &StatusFile,
    _mounts: &[Mount],
    _userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn open_container_mntns(
    status: &StatusFile,
    userns: &RuntimeUsernsInfo,
) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), RuntimeMountError> {
    use std::os::fd::AsFd;

    use crun_status::is_container_running;
    use libcrun_sys::ns_get_userns;
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    let pid = status.pid as i32;
    let ns_path = format!("/proc/{pid}/ns/mnt");
    let mntns = open(
        ns_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{ns_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // C: re-check running after opening the namespace (PID reuse window).
    match is_container_running(status) {
        Ok(true) => {}
        Ok(false) => {
            return Err(RuntimeMountError::Message("container not running".into()));
        }
        Err(e) => return Err(RuntimeMountError::Message(e.to_string())),
    }

    let owner = ns_get_userns(mntns.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!(
            "get the owner of the mount namespace: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    check_container_userns(userns, owner.as_fd())?;
    Ok((mntns, owner))
}

#[cfg(target_os = "linux")]
fn check_container_userns(
    userns: &RuntimeUsernsInfo,
    owner: std::os::fd::BorrowedFd<'_>,
) -> Result<(), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::ns_get_parent;
    use libcrun_sys::rustix::fs::{Mode, OFlags, fstat, open};

    let expected = if let Some(ref path) = userns.path {
        open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RuntimeMountError::Message(format!(
                "open `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    } else {
        open(
            "/proc/self/ns/user",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RuntimeMountError::Message(format!(
                "open `/proc/self/ns/user`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    };

    let st_owner = if userns.new_userns {
        let parent = ns_get_parent(owner).map_err(|e| {
            RuntimeMountError::Message(format!(
                "get the parent of the user namespace: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        fstat(parent.as_fd()).map_err(|e| {
            RuntimeMountError::Message(format!(
                "fstat user namespace: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    } else {
        fstat(owner).map_err(|e| {
            RuntimeMountError::Message(format!(
                "fstat user namespace: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?
    };
    let st_expected = fstat(expected.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!(
            "fstat user namespace: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if st_owner.st_dev != st_expected.st_dev || st_owner.st_ino != st_expected.st_ino {
        return Err(RuntimeMountError::Message(
            "the container process is not using the user namespace of the container".into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_nonbind_mounts(
    status: &StatusFile,
    owner_fd: &std::os::fd::OwnedFd,
    mounts: &[Mount],
    prepared: &mut [Option<std::os::fd::OwnedFd>],
    spec: &RuntimeMountSpec<'_>,
) -> Result<(), RuntimeMountError> {
    use std::os::fd::{AsFd, AsRawFd};

    use crun_status::is_container_running;
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    use libcrun_sys::{ForkResult, fork, recv_fd, send_fd};

    let pid = status.pid as i32;
    let need: Vec<usize> = prepared
        .iter()
        .enumerate()
        .filter_map(|(i, fd)| if fd.is_none() { Some(i) } else { None })
        .collect();
    if need.is_empty() {
        return Ok(());
    }

    // C `open_mounts_in_container_namespaces`: pin pidfd then re-check running.
    // Keep the pidfd for the child `setns(pidfd, flags)` join path.
    let pidfd = libcrun_sys::pidfd_open(pid, 0).map_err(|e| {
        RuntimeMountError::Message(format!(
            "pidfd_open: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    match is_container_running(status) {
        Ok(true) => {}
        Ok(false) => {
            return Err(RuntimeMountError::Message("container not running".into()));
        }
        Err(e) => return Err(RuntimeMountError::Message(e.to_string())),
    }

    let join_flags = namespaces_to_join_mask(pid)?;

    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "error creating socketpair: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    match fork().map_err(|e| {
        RuntimeMountError::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(child) => {
            drop(child_sock);
            drop(pidfd);
            for &i in &need {
                let fd = recv_fd(parent_sock.as_fd()).map_err(|e| {
                    // C `crun_error_wrap (err, "receive mount fd")`.
                    RuntimeMountError::Message(format!(
                        "receive mount fd: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                prepared[i] = Some(fd);
            }
            loop {
                match waitpid(Some(child), WaitOptions::empty()) {
                    Ok(Some(_)) => break,
                    Ok(None) => continue,
                    Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                    Err(e) => {
                        return Err(RuntimeMountError::Message(format!(
                            "waitpid: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            Ok(())
        }
        ForkResult::Child => {
            drop(parent_sock);
            let result = (|| -> Result<(), RuntimeMountError> {
                // C `send_mounts_from_container_namespaces`.
                libcrun_sys::set_dumpable(false).map_err(|e| {
                    RuntimeMountError::Message(format!(
                        "prctl (PR_SET_DUMPABLE): {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                if join_flags != 0 {
                    libcrun_sys::setns_flags(&pidfd, join_flags).map_err(|e| {
                        RuntimeMountError::Message(format!(
                            "setns to target pid: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                }

                // C: join owner userns then unshare NEWNS — no setresuid here;
                // identity is established in the grandchild via `set_id_init`.
                match move_into_link_name_space(owner_fd.as_fd(), Some(LinkNameSpaceType::User)) {
                    Ok(()) => {
                        crate::namespace::unshare_namespaces(crate::namespace::clone_flags::NEWNS)
                            .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
                    }
                    Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => {}
                    Err(e) => {
                        return Err(RuntimeMountError::Message(format!(
                            "setns to the user namespace of the container: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }

                match fork().map_err(|e| {
                    RuntimeMountError::Message(format!(
                        "fork: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })? {
                    ForkResult::Parent(grand) => {
                        // C: WUNTRACED so a stopped grandchild is not hung forever.
                        loop {
                            match waitpid(Some(grand), WaitOptions::UNTRACED) {
                                Ok(Some((_pid, wst))) => {
                                    if wst.stopped() {
                                        let _ = libcrun_sys::rustix::process::kill_process(
                                            grand,
                                            libcrun_sys::rustix::process::Signal::KILL,
                                        );
                                        let _ = waitpid(Some(grand), WaitOptions::empty());
                                        return Err(RuntimeMountError::Message(
                                            "the process creating the mounts was stopped".into(),
                                        ));
                                    }
                                    break;
                                }
                                Ok(None) => continue,
                                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                                Err(e) => {
                                    return Err(RuntimeMountError::Message(format!(
                                        "waitpid: {}",
                                        crun_utils::errno_message(e.raw_os_error())
                                    )));
                                }
                            }
                        }
                        Ok(())
                    }
                    ForkResult::Child => {
                        let inner = (|| -> Result<(), RuntimeMountError> {
                            // C: `set_id_init` then dumpable again (setresuid resets it).
                            crate::userns::set_id_init(spec.linux, spec.process)
                                .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
                            libcrun_sys::set_dumpable(false).map_err(|e| {
                                RuntimeMountError::Message(format!(
                                    "prctl (PR_SET_DUMPABLE): {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                            for &i in &need {
                                let fd = open_mount_of_type(&mounts[i], spec)?;
                                send_fd(child_sock.as_fd(), fd.as_raw_fd(), &[]).map_err(|e| {
                                    RuntimeMountError::Message(format!(
                                        "send mount fd: {}",
                                        crun_utils::errno_message(e.raw_os_error())
                                    ))
                                })?;
                                drop(fd);
                            }
                            Ok(())
                        })();
                        match inner {
                            Ok(()) => libcrun_sys::exit_immediately(0),
                            Err(e) => {
                                eprintln!("crun mounts helper: {e}");
                                libcrun_sys::exit_immediately(1);
                            }
                        }
                    }
                }
            })();
            match result {
                Ok(()) => libcrun_sys::exit_immediately(0),
                Err(e) => {
                    eprintln!("crun mounts helper: {e}");
                    libcrun_sys::exit_immediately(1);
                }
            }
        }
    }
}

/// C `get_namespaces_to_join`: CLONE_NEW* bits for namespaces that differ
/// between `/proc/self` and the target pid (joined via pidfd, not by path).
#[cfg(target_os = "linux")]
fn namespaces_to_join_mask(pid: i32) -> Result<u64, RuntimeMountError> {
    use std::os::fd::AsFd;

    use crate::namespace::clone_flags;
    use libcrun_sys::rustix::fs::{Mode, OFlags, fstat, open};

    let pairs: &[(&str, u64)] = &[
        ("pid", clone_flags::NEWPID),
        ("net", clone_flags::NEWNET),
        ("ipc", clone_flags::NEWIPC),
        ("cgroup", clone_flags::NEWCGROUP),
    ];
    let mut flags = 0u64;
    for (name, flag) in pairs {
        let self_p = format!("/proc/self/ns/{name}");
        let target_p = format!("/proc/{pid}/ns/{name}");
        let self_fd = open(
            self_p.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RuntimeMountError::Message(format!(
                "open `{self_p}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let target_fd = open(
            target_p.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            RuntimeMountError::Message(format!(
                "open `{target_p}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        // C `get_namespaces_to_join` → `fstat `ns/<name>``.
        let a = fstat(self_fd.as_fd()).map_err(|e| {
            RuntimeMountError::Message(format!(
                "fstat `ns/{name}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let b = fstat(target_fd.as_fd()).map_err(|e| {
            RuntimeMountError::Message(format!(
                "fstat `ns/{name}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        if a.st_dev != b.st_dev || a.st_ino != b.st_ino {
            flags |= flag;
        }
    }
    Ok(flags)
}

#[cfg(target_os = "linux")]
fn open_mount_of_type(
    m: &Mount,
    spec: &RuntimeMountSpec<'_>,
) -> Result<std::os::fd::OwnedFd, RuntimeMountError> {
    use crate::lsm::{MountLabelHow, get_mount_label_how, is_selinux_enabled};
    use libcrun_sys::fsopen_mount_with_data;

    let mut fstype = m.r#type.as_deref().unwrap_or("").to_string();
    if fstype.is_empty() {
        return Err(RuntimeMountError::Message(format!(
            "invalid mount type for `{}`",
            m.destination.as_deref().unwrap_or("/")
        )));
    }
    if fstype == "cgroup" && std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        fstype = "cgroup2".into();
    }
    let options = crate::mount_flags::parse_mount_options(m.options.as_deref().unwrap_or(&[]));
    let source = m.source.as_deref().unwrap_or("");
    let src = if source.is_empty() {
        None
    } else {
        Some(source)
    };

    // C `open_mount_of_type`: SELinux context via fsopen when LABEL_MOUNT.
    let mount_label = spec
        .linux
        .and_then(|l| l.mount_label.as_deref())
        .filter(|s| !s.is_empty());
    let (ctx_key, ctx_val) = if mount_label.is_some()
        && is_selinux_enabled()
        && get_mount_label_how(&fstype) == MountLabelHow::Mount
    {
        (Some(spec.context_type.unwrap_or("context")), mount_label)
    } else {
        (None, None)
    };

    match fsopen_mount_with_data(&fstype, src, ctx_key, ctx_val, &options.data) {
        Ok(fd) => Ok(fd),
        Err(e) if ctx_key.is_some() => {
            // C retries without label on failure.
            fsopen_mount_with_data(&fstype, src, None, None, &options.data).map_err(|e2| {
                RuntimeMountError::Message(format!(
                    "open mount of type `{fstype}` for `{}`: {} (also failed with label: {})",
                    m.destination.as_deref().unwrap_or("/"),
                    crun_utils::errno_message(e2.raw_os_error()),
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })
        }
        Err(e) => Err(RuntimeMountError::Message(format!(
            "open mount of type `{fstype}` for `{}`: {}",
            m.destination.as_deref().unwrap_or("/"),
            crun_utils::errno_message(e.raw_os_error())
        ))),
    }
}

#[cfg(target_os = "linux")]
fn chroot_to_rootfd(root_fd: &std::os::fd::OwnedFd) -> Result<(), RuntimeMountError> {
    use libcrun_sys::rustix::process::{chdir, fchdir};

    fchdir(root_fd).map_err(|e| {
        RuntimeMountError::Message(format!(
            "chroot to the container root: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    std::os::unix::fs::chroot(".").map_err(|e| {
        RuntimeMountError::Message(format!(
            "chroot to the container root: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    chdir("/").map_err(|e| {
        RuntimeMountError::Message(format!(
            "chroot to the container root: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn enter_owner_userns_as_root(owner_fd: &std::os::fd::OwnedFd) -> Result<(), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::thread::{
        Gid, LinkNameSpaceType, Uid, move_into_link_name_space, set_thread_res_gid,
        set_thread_res_uid,
    };

    match move_into_link_name_space(owner_fd.as_fd(), Some(LinkNameSpaceType::User)) {
        Ok(()) => {
            let z = Uid::from_raw(0);
            let g = Gid::from_raw(0);
            set_thread_res_gid(g, g, g).map_err(|e| {
                RuntimeMountError::Message(format!(
                    "setresgid to `0`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            set_thread_res_uid(z, z, z).map_err(|e| {
                RuntimeMountError::Message(format!(
                    "setresuid to `0`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            Ok(())
        }
        Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => Ok(()),
        Err(e) => Err(RuntimeMountError::Message(format!(
            "setns to the user namespace of the container: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))),
    }
}

/// Fork, join owner userns (optional setuid 0), then container mntns, then `f`.
#[cfg(target_os = "linux")]
fn run_in_owner_and_mntns<F>(
    owner_fd: &std::os::fd::OwnedFd,
    mntns_fd: &std::os::fd::OwnedFd,
    become_root: bool,
    f: F,
) -> Result<(), RuntimeMountError>
where
    F: FnOnce() -> Result<(), RuntimeMountError>,
{
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    use libcrun_sys::{ForkResult, fork};

    match fork().map_err(|e| {
        RuntimeMountError::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(child) => loop {
            match waitpid(Some(child), WaitOptions::empty()) {
                Ok(Some((_pid, status))) => {
                    if let Some(code) = status.exit_status() {
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(RuntimeMountError::Message(format!(
                            "mount helper exited with status {code}"
                        )));
                    }
                    if let Some(sig) = status.terminating_signal() {
                        return Err(RuntimeMountError::Message(format!(
                            "mount helper killed by signal {sig}"
                        )));
                    }
                    return Ok(());
                }
                Ok(None) => continue,
                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                Err(e) => {
                    return Err(RuntimeMountError::Message(format!(
                        "waitpid: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        },
        ForkResult::Child => {
            let result = (|| -> Result<(), RuntimeMountError> {
                if become_root {
                    enter_owner_userns_as_root(owner_fd)?;
                } else {
                    // Still join the owner userns for CAP_SYS_ADMIN on the mntns;
                    // skip setuid when only attaching mounts.
                    match move_into_link_name_space(owner_fd.as_fd(), Some(LinkNameSpaceType::User))
                    {
                        Ok(()) => {}
                        Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => {}
                        Err(e) => {
                            return Err(RuntimeMountError::Message(format!(
                                "setns to the user namespace of the container: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            )));
                        }
                    }
                }
                move_into_link_name_space(mntns_fd.as_fd(), Some(LinkNameSpaceType::Mount))
                    .map_err(|e| {
                        RuntimeMountError::Message(format!(
                            "setns mount namespace: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                f()
            })();
            match result {
                Ok(()) => libcrun_sys::exit_immediately(0),
                Err(e) => {
                    eprintln!("crun mounts helper: {e}");
                    libcrun_sys::exit_immediately(1);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn open_destination_nofollow(
    destination: &str,
    dir: bool,
) -> Result<std::os::fd::OwnedFd, RuntimeMountError> {
    use libcrun_sys::rustix::fs::OFlags;
    use libcrun_sys::{RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, openat2};

    let flags = u64::from((OFlags::PATH | OFlags::CLOEXEC).bits());
    let resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    match openat2(None, destination, flags, 0, resolve) {
        Ok(fd) => return Ok(fd),
        Err(e) if e == libcrun_sys::rustix::io::Errno::NOENT => {}
        Err(e) => {
            return Err(RuntimeMountError::Message(format!(
                "open `{destination}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }

    ensure_nofollow(destination, dir)?;
    openat2(None, destination, flags, 0, resolve).map_err(|e| {
        RuntimeMountError::Message(format!(
            "open `{destination}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(target_os = "linux")]
fn ensure_nofollow(destination: &str, dir: bool) -> Result<(), RuntimeMountError> {
    use std::path::Path;

    let dest = destination.trim_start_matches('/');
    if dest.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = dest.split('/').filter(|p| !p.is_empty()).collect();
    let mut cur = String::new();
    for (i, part) in parts.iter().enumerate() {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(part);
        let last = i + 1 == parts.len();
        let path = format!("/{cur}");
        if Path::new(&path).exists() {
            continue;
        }
        if last && !dir {
            // C `crun_safe_ensure_file_at` → `create file `%s``.
            std::fs::File::create(&path).map_err(|e| {
                RuntimeMountError::Message(format!(
                    "create file `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        } else {
            // C `crun_safe_ensure_directory_at` → `create directory `%s``.
            std::fs::create_dir(&path).map_err(|e| {
                RuntimeMountError::Message(format!(
                    "create directory `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn move_mount_to_dest_fd(
    from: &std::os::fd::OwnedFd,
    dest: &std::os::fd::OwnedFd,
    dest_path: &str,
) -> Result<(), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    move_mount(
        from.as_fd(),
        "",
        dest.as_fd(),
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "move mount to `{dest_path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(target_os = "linux")]
fn umount_nofollow(destination: &str) -> Result<(), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};
    use libcrun_sys::rustix::process::fchdir;
    use libcrun_sys::{RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, openat2};

    if destination.is_empty() {
        return Err(RuntimeMountError::Message(
            "empty destination for mount".into(),
        ));
    }
    let mut buf = destination.trim_end_matches('/').to_string();
    if buf.is_empty() {
        buf.push('/');
    }
    let (parent, name) = match buf.rfind('/') {
        Some(0) => ("/", if buf.len() > 1 { &buf[1..] } else { "." }),
        Some(i) => (&buf[..i], &buf[i + 1..]),
        None => (".", buf.as_str()),
    };

    let parentfd = openat2(
        None,
        parent,
        u64::from((OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC).bits()),
        0,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open parent directory of `{destination}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let cwdfd = open(
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        RuntimeMountError::Message(format!(
            "open current directory: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    fchdir(parentfd.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!(
            "fchdir to parent directory of `{destination}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let flags = UnmountFlags::DETACH | UnmountFlags::from_bits_retain(0x8);
    let umount_res = unmount(name, flags);
    let _ = fchdir(cwdfd.as_fd());
    umount_res.map_err(|e| {
        RuntimeMountError::Message(format!(
            "umount `{destination}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}
