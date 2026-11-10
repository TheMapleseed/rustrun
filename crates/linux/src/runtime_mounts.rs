//! Runtime mounts into a live container (`crun mounts add|remove`).

use crun_oci_spec::Mount;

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

/// Apply mounts inside the mount namespace of `pid` (absolute destinations).
#[cfg(target_os = "linux")]
pub fn make_runtime_mounts(
    pid: i32,
    mounts: &[Mount],
    userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    use std::os::fd::{AsFd, OwnedFd};

    use crate::mount::get_bind_mount;
    use crate::mount_flags::{ms, parse_mount_options};
    use libcrun_sys::rustix::fs::{FileType, fstat};

    let (mntns_fd, owner_fd) = open_container_mntns(pid, userns)?;

    let mut prepared: Vec<Option<OwnedFd>> = Vec::with_capacity(mounts.len());
    for m in mounts {
        let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let fstype = m.r#type.as_deref().unwrap_or("");
        let source = m.source.as_deref().unwrap_or("");
        let bind = options.flags & ms::BIND != 0 || fstype == "bind";
        if bind {
            if source.is_empty() {
                return Err(RuntimeMountError::Message(format!(
                    "bind mount `{}` missing source",
                    m.destination.as_deref().unwrap_or("/")
                )));
            }
            let recursive = options.flags & ms::REC != 0;
            let (_, _, nofollow) = crate::mount_flags::is_bind_mount(m.options.as_deref());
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

    open_nonbind_mounts(pid, &owner_fd, mounts, &mut prepared)?;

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
    .map_err(|e| RuntimeMountError::Message(format!("open `{root_path}`: {e}")))?;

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
        for (m, pre) in mounts.iter().zip(prepared.into_iter()) {
            let Some(fd) = pre else {
                continue;
            };
            let dest = m.destination.as_deref().unwrap_or("/");
            let as_dir = fstat(fd.as_fd())
                .map(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
                .unwrap_or(true);
            let dest_fd = open_destination_nofollow(dest, as_dir)?;
            move_mount_to_dest_fd(&fd, &dest_fd, dest)?;
            let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
            let need_remount =
                options.has_flag_options || options.flags & !(ms::BIND | ms::REC) != 0;
            if need_remount {
                let remount = crate::mount_flags::ParsedMountOptions {
                    flags: (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC,
                    has_flag_options: true,
                    ..options.clone()
                };
                crate::mount::mount_bind(dest, dest, &remount)
                    .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
            } else if options.propagation != 0 {
                crate::mount::mount_set_propagation(dest, options.propagation)
                    .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
            }
        }
        Ok(())
    })
}

/// Unmount destinations inside the mount namespace of `pid`.
#[cfg(target_os = "linux")]
pub fn destroy_runtime_mounts(
    pid: i32,
    mounts: &[Mount],
    userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    let (mntns_fd, owner_fd) = open_container_mntns(pid, userns)?;
    let root_path = format!("/proc/{pid}/root");
    let root_fd = libcrun_sys::rustix::fs::open(
        root_path.as_str(),
        libcrun_sys::rustix::fs::OFlags::PATH
            | libcrun_sys::rustix::fs::OFlags::DIRECTORY
            | libcrun_sys::rustix::fs::OFlags::CLOEXEC,
        libcrun_sys::rustix::fs::Mode::empty(),
    )
    .map_err(|e| RuntimeMountError::Message(format!("open `{root_path}`: {e}")))?;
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
    use crate::mount_flags::{ms, parse_mount_options};
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::{MOUNT_ATTR_RDONLY, MountAttr, mount_setattr};
    use std::os::fd::AsFd;
    use std::path::Path;

    let ns_path = format!("/proc/{pid}/ns/mnt");
    let mntns = open(
        ns_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RuntimeMountError::Message(format!("open `{ns_path}`: {e}")))?;

    // Open container root before setns(mnt) — `/proc/<pid>/root` is a host
    // path (C `libcrun_restrict_mounts_in_container`).
    let root_path = format!("/proc/{pid}/root");
    let root_fd = open(
        root_path.as_str(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RuntimeMountError::Message(format!("open `{root_path}`: {e}")))?;

    // Re-open owner of mntns so we join userns before mntns (same as add).
    let owner_fd = libcrun_sys::ns_get_userns(mntns.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!("get the owner of the mount namespace: {e}"))
    })?;

    run_in_owner_and_mntns(&owner_fd, &mntns, false, || {
        use libcrun_sys::rustix::process::{chdir, fchdir};
        fchdir(&root_fd)
            .map_err(|e| RuntimeMountError::Message(format!("fchdir container root: {e}")))?;
        std::os::unix::fs::chroot(".")
            .map_err(|e| RuntimeMountError::Message(format!("chroot container root: {e}")))?;
        chdir("/").map_err(|e| RuntimeMountError::Message(format!("chdir / after chroot: {e}")))?;
        for m in mounts {
            let dest = m.destination.as_deref().unwrap_or("/");
            let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
            let want = options.flags & (ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC);
            if want == 0 {
                continue;
            }
            if !Path::new(dest).exists() {
                continue;
            }
            if let Ok(fd) = open(dest, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) {
                let mut attr = MountAttr::default();
                if want & ms::RDONLY != 0 {
                    attr.attr_set |= MOUNT_ATTR_RDONLY;
                }
                if mount_setattr(fd.as_fd(), false, &attr).is_ok() && want == ms::RDONLY {
                    continue;
                }
            }
            let remount = crate::mount_flags::ParsedMountOptions {
                flags: ms::BIND | ms::REMOUNT | want,
                ..Default::default()
            };
            let _ = crate::mount::mount_bind(dest, dest, &remount);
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
    _pid: i32,
    _mounts: &[Mount],
    _userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn destroy_runtime_mounts(
    _pid: i32,
    _mounts: &[Mount],
    _userns: &RuntimeUsernsInfo,
) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn open_container_mntns(
    pid: i32,
    userns: &RuntimeUsernsInfo,
) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::ns_get_userns;
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    let ns_path = format!("/proc/{pid}/ns/mnt");
    let mntns = open(
        ns_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RuntimeMountError::Message(format!("open `{ns_path}`: {e}")))?;

    let owner = ns_get_userns(mntns.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!("get the owner of the mount namespace: {e}"))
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
        .map_err(|e| RuntimeMountError::Message(format!("open `{path}`: {e}")))?
    } else {
        open(
            "/proc/self/ns/user",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| RuntimeMountError::Message(format!("open `/proc/self/ns/user`: {e}")))?
    };

    let st_owner = if userns.new_userns {
        let parent = ns_get_parent(owner).map_err(|e| {
            RuntimeMountError::Message(format!("get the parent of the user namespace: {e}"))
        })?;
        fstat(parent.as_fd())
            .map_err(|e| RuntimeMountError::Message(format!("fstat user namespace: {e}")))?
    } else {
        fstat(owner)
            .map_err(|e| RuntimeMountError::Message(format!("fstat user namespace: {e}")))?
    };
    let st_expected = fstat(expected.as_fd())
        .map_err(|e| RuntimeMountError::Message(format!("fstat user namespace: {e}")))?;
    if st_owner.st_dev != st_expected.st_dev || st_owner.st_ino != st_expected.st_ino {
        return Err(RuntimeMountError::Message(
            "the container process is not using the user namespace of the container".into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_nonbind_mounts(
    pid: i32,
    owner_fd: &std::os::fd::OwnedFd,
    mounts: &[Mount],
    prepared: &mut [Option<std::os::fd::OwnedFd>],
) -> Result<(), RuntimeMountError> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::rustix::thread::{
        Gid, LinkNameSpaceType, Uid, move_into_link_name_space, set_thread_res_gid,
        set_thread_res_uid,
    };
    use libcrun_sys::{ForkResult, fork, recv_fd, send_fd};

    let need: Vec<usize> = prepared
        .iter()
        .enumerate()
        .filter_map(|(i, fd)| if fd.is_none() { Some(i) } else { None })
        .collect();
    if need.is_empty() {
        return Ok(());
    }

    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| RuntimeMountError::Message(format!("socketpair: {e}")))?;

    match fork().map_err(|e| RuntimeMountError::Message(format!("fork: {e}")))? {
        ForkResult::Parent(child) => {
            drop(child_sock);
            for &i in &need {
                let fd = recv_fd(parent_sock.as_fd()).map_err(|e| {
                    RuntimeMountError::Message(format!(
                        "receive mount fd for `{}`: {e}",
                        mounts[i].destination.as_deref().unwrap_or("/")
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
                        return Err(RuntimeMountError::Message(format!("waitpid: {e}")));
                    }
                }
            }
            Ok(())
        }
        ForkResult::Child => {
            drop(parent_sock);
            let result = (|| -> Result<(), RuntimeMountError> {
                join_differing_namespaces(pid)?;

                match move_into_link_name_space(owner_fd.as_fd(), Some(LinkNameSpaceType::User)) {
                    Ok(()) => {
                        let z = Uid::from_raw(0);
                        let g = Gid::from_raw(0);
                        set_thread_res_gid(g, g, g).map_err(|e| {
                            RuntimeMountError::Message(format!("setresgid to `0`: {e}"))
                        })?;
                        set_thread_res_uid(z, z, z).map_err(|e| {
                            RuntimeMountError::Message(format!("setresuid to `0`: {e}"))
                        })?;
                        crate::namespace::unshare_namespaces(crate::namespace::clone_flags::NEWNS)
                            .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
                    }
                    Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => {}
                    Err(e) => {
                        return Err(RuntimeMountError::Message(format!(
                            "setns to the user namespace of the container: {e}"
                        )));
                    }
                }

                match fork().map_err(|e| RuntimeMountError::Message(format!("fork: {e}")))? {
                    ForkResult::Parent(grand) => {
                        loop {
                            match waitpid(Some(grand), WaitOptions::empty()) {
                                Ok(Some(_)) => break,
                                Ok(None) => continue,
                                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                                Err(e) => {
                                    return Err(RuntimeMountError::Message(format!(
                                        "waitpid: {e}"
                                    )));
                                }
                            }
                        }
                        Ok(())
                    }
                    ForkResult::Child => {
                        let inner = (|| -> Result<(), RuntimeMountError> {
                            for &i in &need {
                                let fd = open_mount_of_type(&mounts[i])?;
                                send_fd(child_sock.as_fd(), fd.as_raw_fd(), &[]).map_err(|e| {
                                    RuntimeMountError::Message(format!("send mount fd: {e}"))
                                })?;
                                drop(fd);
                            }
                            Ok(())
                        })();
                        match inner {
                            Ok(()) => std::process::exit(0),
                            Err(e) => {
                                eprintln!("crun-rs mounts helper: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                }
            })();
            match result {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("crun-rs mounts helper: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn join_differing_namespaces(pid: i32) -> Result<(), RuntimeMountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, fstat, open};
    use libcrun_sys::rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

    let pairs: &[(&str, LinkNameSpaceType)] = &[
        ("pid", LinkNameSpaceType::ProcessID),
        ("net", LinkNameSpaceType::Network),
        ("ipc", LinkNameSpaceType::InterProcessCommunication),
        ("cgroup", LinkNameSpaceType::ControlGroup),
    ];
    for (name, kind) in pairs {
        let self_p = format!("/proc/self/ns/{name}");
        let target_p = format!("/proc/{pid}/ns/{name}");
        let Ok(self_fd) = open(
            self_p.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(target_fd) = open(
            target_p.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(a) = fstat(self_fd.as_fd()) else {
            continue;
        };
        let Ok(b) = fstat(target_fd.as_fd()) else {
            continue;
        };
        if a.st_dev == b.st_dev && a.st_ino == b.st_ino {
            continue;
        }
        move_into_link_name_space(target_fd.as_fd(), Some(*kind))
            .map_err(|e| RuntimeMountError::Message(format!("setns `{name}`: {e}")))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_mount_of_type(m: &Mount) -> Result<std::os::fd::OwnedFd, RuntimeMountError> {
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
    fsopen_mount_with_data(&fstype, src, None, None, &options.data).map_err(|e| {
        RuntimeMountError::Message(format!(
            "open mount of type `{fstype}` for `{}`: {e}",
            m.destination.as_deref().unwrap_or("/")
        ))
    })
}

#[cfg(target_os = "linux")]
fn chroot_to_rootfd(root_fd: &std::os::fd::OwnedFd) -> Result<(), RuntimeMountError> {
    use libcrun_sys::rustix::process::{chdir, fchdir};

    fchdir(root_fd)
        .map_err(|e| RuntimeMountError::Message(format!("fchdir container root: {e}")))?;
    std::os::unix::fs::chroot(".")
        .map_err(|e| RuntimeMountError::Message(format!("chroot container root: {e}")))?;
    chdir("/").map_err(|e| RuntimeMountError::Message(format!("chdir / after chroot: {e}")))?;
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
            set_thread_res_gid(g, g, g)
                .map_err(|e| RuntimeMountError::Message(format!("setresgid to `0`: {e}")))?;
            set_thread_res_uid(z, z, z)
                .map_err(|e| RuntimeMountError::Message(format!("setresuid to `0`: {e}")))?;
            Ok(())
        }
        Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => Ok(()),
        Err(e) => Err(RuntimeMountError::Message(format!(
            "setns to the user namespace of the container: {e}"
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

    match fork().map_err(|e| RuntimeMountError::Message(format!("fork: {e}")))? {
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
                    return Err(RuntimeMountError::Message(format!("waitpid: {e}")));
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
                                "setns to the user namespace of the container: {e}"
                            )));
                        }
                    }
                }
                move_into_link_name_space(mntns_fd.as_fd(), Some(LinkNameSpaceType::Mount))
                    .map_err(|e| {
                        RuntimeMountError::Message(format!("setns mount namespace: {e}"))
                    })?;
                f()
            })();
            match result {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("crun-rs mounts helper: {e}");
                    std::process::exit(1);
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
                "open `{destination}`: {e}"
            )));
        }
    }

    ensure_nofollow(destination, dir)?;
    openat2(None, destination, flags, 0, resolve)
        .map_err(|e| RuntimeMountError::Message(format!("open `{destination}`: {e}")))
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
            std::fs::File::create(&path)
                .map_err(|e| RuntimeMountError::Message(format!("create `{path}`: {e}")))?;
        } else {
            std::fs::create_dir(&path)
                .map_err(|e| RuntimeMountError::Message(format!("mkdir `{path}`: {e}")))?;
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
    .map_err(|e| RuntimeMountError::Message(format!("move mount to `{dest_path}`: {e}")))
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
        RuntimeMountError::Message(format!("open parent directory of `{destination}`: {e}"))
    })?;

    let cwdfd = open(
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RuntimeMountError::Message(format!("open current directory: {e}")))?;

    fchdir(parentfd.as_fd()).map_err(|e| {
        RuntimeMountError::Message(format!(
            "fchdir to parent directory of `{destination}`: {e}"
        ))
    })?;

    let flags = UnmountFlags::DETACH | UnmountFlags::from_bits_retain(0x8);
    let umount_res = unmount(name, flags);
    let _ = fchdir(cwdfd.as_fd());
    umount_res.map_err(|e| RuntimeMountError::Message(format!("umount `{destination}`: {e}")))
}
