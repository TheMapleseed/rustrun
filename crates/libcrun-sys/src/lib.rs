//! Safe OS facade for the crun Rust conversion (`rustix` + thin Linux wrappers).
//!
//! Business crates must not write `unsafe`. Syscall edges that rustix only
//! exposes as `unsafe` (fork / unshare) are wrapped here as safe APIs with
//! documented caller obligations.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![deny(unsafe_code)]

pub use rustix;

mod signal_num;
pub use signal_num::signal_from_number;

#[cfg(target_os = "linux")]
mod linux_affinity;
#[cfg(target_os = "linux")]
mod linux_bpf;
#[cfg(target_os = "linux")]
mod linux_fdpass;
#[cfg(target_os = "linux")]
mod linux_fsopen;
#[cfg(target_os = "linux")]
mod linux_ioprio;
#[cfg(target_os = "linux")]
mod linux_mempolicy;
#[cfg(target_os = "linux")]
mod linux_misc;
#[cfg(target_os = "linux")]
mod linux_mount;
#[cfg(target_os = "linux")]
mod linux_netlink;
#[cfg(target_os = "linux")]
mod linux_ns;
#[cfg(target_os = "linux")]
mod linux_openat2;
#[cfg(target_os = "linux")]
mod linux_pidfd;
#[cfg(target_os = "linux")]
mod linux_process;
#[cfg(target_os = "linux")]
mod linux_resctrl;
#[cfg(target_os = "linux")]
mod linux_sched;
#[cfg(target_os = "linux")]
mod linux_seccomp;
#[cfg(target_os = "linux")]
mod linux_seccomp_notify;
#[cfg(target_os = "linux")]
mod linux_term;

#[cfg(target_os = "linux")]
pub use linux_affinity::{reset_cpu_affinity_mask, set_cpu_affinity_bytes};
#[cfg(target_os = "linux")]
pub use linux_bpf::{
    BpfInsn, bpf_obj_get, bpf_obj_pin, bpf_prog_attach_cgroup_device, bpf_prog_load_cgroup_device,
    bpf_prog_query_cgroup_device, bpf_prog_xlated_bytes, has_bpf_fs,
};
#[cfg(target_os = "linux")]
pub use linux_fdpass::{
    bind_unix_socket, connect_unix_socket, connect_unix_stream, recv_fd, recv_fd_as,
    recv_fd_payload, send_fd, send_fd_as, send_fd_raw,
};
#[cfg(target_os = "linux")]
pub use linux_fsopen::{
    FSCONFIG_CMD_CREATE, FSCONFIG_SET_FLAG, FSCONFIG_SET_STRING, FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC,
    fsconfig, fsmount, fsopen, fsopen_mount, fsopen_mount_with_data,
};
#[cfg(target_os = "linux")]
pub use linux_ioprio::{
    IOPRIO_CLASS_BE, IOPRIO_CLASS_IDLE, IOPRIO_CLASS_NONE, IOPRIO_CLASS_RT, IOPRIO_WHO_PROCESS,
    ioprio_prio_value, ioprio_set,
};
#[cfg(target_os = "linux")]
pub use linux_mempolicy::set_mempolicy;
#[cfg(target_os = "linux")]
pub use linux_misc::{
    CLOSE_RANGE_CLOEXEC, PER_LINUX, PER_LINUX32, SigchldBlockGuard, SignalForwarder,
    block_all_signals, block_sigchld, check_proc_super_magic, clearenv, close_range,
    command_mark_fds_cloexec_at_exec, create_signalfd, erase_initial_environment, exit_immediately,
    install_signal_forwarder, keyctl_join_session_keyring, kill_raw, mark_or_close_fds_ge,
    open_proc, open_proc_file, personality, read_signalfd_signo, restore_default_sigchld,
    restore_default_sigpipe, rewrite_argv, run_hook_process, set_child_subreaper, set_dumpable,
    set_loopback_up, set_process_name, setenv, signal_number, unblock_all_signals,
};
#[cfg(target_os = "linux")]
pub use linux_mount::{
    AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, LSMT_ROOT, MOUNT_ATTR_ATIME,
    MOUNT_ATTR_IDMAP, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME,
    MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY,
    MOUNT_ATTR_RELATIME, MOUNT_ATTR_STRICTATIME, MntIdReq, MountAttr, OPEN_TREE_CLOEXEC,
    OPEN_TREE_CLONE, OPEN_TREE_NAMESPACE, STATMOUNT_FS_TYPE, STATMOUNT_MNT_POINT,
    STATMOUNT_MNT_ROOT, StatmountHdr, listmount, mount_setattr, open_tree, statmount,
    statmount_root_point,
};
#[cfg(target_os = "linux")]
pub use linux_netlink::{
    SavedIfAddr, configure_saved_addrs, get_permanent_global_addrs, if_nametoindex,
    move_link_to_netns, open_netlink_route, set_named_interface_up,
};
#[cfg(target_os = "linux")]
pub use linux_ns::{ns_get_parent, ns_get_userns, setns_flags};
#[cfg(target_os = "linux")]
pub use linux_openat2::{
    RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
    openat2,
};
#[cfg(target_os = "linux")]
pub use linux_pidfd::{pidfd_open, pidfd_send_signal, pidfd_wait_exit};
#[cfg(target_os = "linux")]
pub use linux_process::{
    CLONE_INTO_CGROUP, Clone3Args, ForkResult, clone3, clone3_or_fork, fork,
    get_process_exit_status, reap_subprocesses, unshare, waitpid_ignore_stopped,
};
#[cfg(target_os = "linux")]
pub use linux_resctrl::is_resctrl_mounted;
#[cfg(target_os = "linux")]
pub use linux_sched::{
    SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_FLAG_DL_OVERRUN, SCHED_FLAG_KEEP_PARAMS,
    SCHED_FLAG_KEEP_POLICY, SCHED_FLAG_RECLAIM, SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX, SCHED_FLAG_UTIL_CLAMP_MIN, SCHED_IDLE, SCHED_OTHER, SCHED_RR,
    SchedAttr, sched_setattr,
};
#[cfg(target_os = "linux")]
pub use linux_seccomp::{
    ListenerHandoffError, SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_NEW_LISTENER,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
    SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, SECCOMP_SET_MODE_FILTER, SeccompNotifBuffers,
    SeccompNotifResponse, SeccompNotifSizes, seccomp_get_notif_sizes,
    seccomp_load_and_send_listener, seccomp_notif_reply_enotsup, seccomp_set_mode_filter,
};
#[cfg(target_os = "linux")]
pub use linux_seccomp_notify::{
    NOTIFY_HANDLE_DELAYED_RESPONSE, NOTIFY_HANDLE_NOT_HANDLED, NOTIFY_HANDLE_SEND_RESPONSE,
    NOTIFY_HANDLE_SEND_RESPONSE_AND_CONTINUE, NotifyDisposition, SeccompNotifyContext,
    SeccompNotifyLoadConf, SeccompNotifyPlugin, SeccompNotifyPluginFactory,
    register_seccomp_notify_plugin,
};
#[cfg(target_os = "linux")]
pub use linux_term::{dup_to_stdio, ioctl_tiocgptpeer, ioctl_tiocsctty, ioctl_tiocswinsz};
