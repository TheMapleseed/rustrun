//! Linux isolation primitives (namespaces, mounts, signals, pivot, exec).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod caps;
mod channel_fd_pair;
mod chdir;
mod descriptors;
mod devices;
mod exec;
mod groups;
mod idmap;
mod intelrdt;
mod io_priority;
mod keyring;
mod lsm;
mod mempolicy;
mod mount;
mod mount_flags;
mod namespace;
mod network;
mod notify;
mod paths;
mod personality;
mod pidfd;
mod pivot;
mod remount;
mod rlimits;
mod rootfs;
mod runtime_mounts;
mod scheduler;
mod signal;
mod sysctl;
mod terminal;
mod terminal_proxy;
mod timens;
mod userns;

pub use caps::{
    CapsError, apply_capabilities, apply_process_security, host_has_cap_sys_ptrace,
    set_init_non_dumpable,
};
pub use channel_fd_pair::{ChannelError, ChannelFdPair};
pub use chdir::{ChdirError, safe_chdir};
pub use descriptors::{
    DescriptorsError, maybe_chown_std_streams, parse_external_descriptors,
    restore_external_descriptors, save_external_descriptors,
};
pub use devices::{
    DeviceError, NEEDED_DEVS_LEN, create_default_devices, create_oci_devices,
    fill_needed_dev_holes, path_is_slash_dev, precreate_oci_devices_to_dir, preopen_needed_devs,
    prepare_needed_dev_fds, prepare_oci_dev_fds, setup_devices,
};
pub use exec::{
    ExecError, ExecProcessOptions, close_preserved_fds, exec_process,
    exec_process_with_annotations, exec_process_with_options, setup_environment,
};
pub use groups::{GroupsError, set_container_groups};
#[cfg(target_os = "linux")]
pub use idmap::move_mount_fd_to_path;
pub use idmap::{
    IdmapError, IdmapMountMaps, IdmapOption, apply_idmapped_bind, find_idmap_option,
    format_id_mappings, parse_idmapped_mount_option,
};
#[cfg(target_os = "linux")]
pub use idmap::{prepare_idmapped_fs_mount_fd, prepare_idmapped_mount_fd};
pub use intelrdt::{
    IntelRdtActions, IntelRdtError, apply_intelrdt, clean_l3_cache_schema,
    compare_rdt_configurations, destroy_intelrdt, update_intel_rdt,
};
pub use io_priority::{IoPriorityError, set_io_priority};
pub use keyring::{KeyringError, create_keyring};
pub use lsm::{
    LsmError, MountLabelHow, add_selinux_mount_label, apply_process_lsm, apply_selinux_xattr,
    get_mount_label_how, initialize_security, is_apparmor_enabled, is_selinux_enabled,
    set_apparmor_profile, set_selinux_label,
};
pub use mempolicy::{MempolicyError, set_mempolicy};
pub use mount::{
    MountError, apply_propagation_flags, cache_copy_symlink_targets, can_use_open_tree_namespace,
    do_bind_mount, get_bind_mount, get_old_root_fd, get_path_in_rootfs, has_early_open_tree_hooks,
    make_parent_mount_private, maybe_open_tree_namespace, mount_bind, mount_bind_with_remounts,
    mount_fs, mount_id_of, mount_remount, mount_set_propagation, mounts_hit_pinned_mount_namespace,
    path_relative_to_rootfs, path_under_rootfs, prepare_userns_bind_mount_fds,
    remount_path_readonly, unmount_host_mntns_rootfs,
};
pub use mount_flags::{
    ExtraMountFlags, ParsedMountOptions, cleared_mount_flags, get_bind_mount_locked_flags,
    get_default_flags, is_bind_mount, mount_flags_from_statfs, ms, parse_mount_options,
};
pub use namespace::{
    NamespaceError, NamespaceSpec, clone_flags, enter_cgroup_ns, enter_namespace_fds,
    enter_namespace_paths, find_namespace, join_process_namespaces, needs_pidns_fork,
    plan_namespaces, should_delay_pidns, unshare_namespaces,
};
pub use network::{NetworkError, configure_network, move_network_devices};
pub use notify::{
    NotifyError, NotifySocket, create_notify_socket, recv_ready, send_sd_notify, wait_ready,
};
pub use paths::{
    MaskDirState, PathsError, apply_masked_and_readonly_paths,
    apply_masked_and_readonly_paths_with_state, mask_path, mask_path_with_state, readonly_path,
};
pub use personality::{PersonalityError, set_personality};
pub use pidfd::{PidfdError, handle_pidfd_receiver};
pub use pivot::{PivotError, PivotMode, do_pivot_root, do_pivot_root_with_mode, reopen_dev_null};
pub use remount::{DeferredRemount, RemountQueue, do_mount_setattr, do_remount};
pub use rlimits::{RlimitError, set_rlimits};
pub use rootfs::{
    ApplyMountsOpts, DeferredMounts, OpenProcMountsInPidns, RootfsError,
    apply_deferred_cgroup_mounts, apply_deferred_proc_mounts, apply_mount, apply_mount_with_opts,
    apply_mounts, apply_mounts_with_opts, close_old_root_fd, is_cgroup_mount, is_proc_mount,
    mount_inherits_mountpoint_mode, open_proc_mounts_in_pidns, partition_deferred_mounts,
    partition_proc_mounts, premount_bind_fds, premount_fill_fds, premount_fs_fds,
    premount_join_ns_fds, premount_proc_fds, premount_setup_mount_fds,
};
pub use runtime_mounts::{
    RuntimeMountError, RuntimeMountSpec, RuntimeUsernsInfo, destroy_runtime_mounts,
    make_runtime_mounts, restrict_mounts_in_container,
};
pub use scheduler::{
    SchedulerError, apply_exec_cpu_affinity_final, apply_exec_cpu_affinity_initial,
    cpuset_string_to_bitmask, reset_cpu_affinity, set_cpu_affinity_from_string, set_scheduler,
};
pub use signal::{
    SignalError, kill_cgroup_procs, kill_linux, kill_pid, parse_signal, parse_signal_number,
};
pub use sysctl::{SysctlError, set_oom_score_adj, set_sysctl, sysctl_key_to_proc_path};
pub use terminal::{
    TerminalError, clear_onlcr, flush_fd_to_err, new_terminal, open_terminal,
    send_master_on_console_fd, send_master_to_console_socket, set_raw_stdin, set_terminal,
    setup_size,
};
pub use terminal_proxy::{
    ProxyError, wait_with_terminal_proxy, wait_with_terminal_proxy_full,
    wait_with_terminal_proxy_notify,
};
pub use timens::{TimensError, apply_time_offsets, open_timens_offsets, write_time_offsets};
pub use userns::{
    UsernsError, check_running_in_user_namespace, format_default_id_mapping,
    get_id_in_user_namespace, get_root_in_the_userns, set_id_init, write_id_mappings,
    write_id_mappings_with_host, write_id_mappings_with_ids,
};

use crun_utils as _;
use libcrun_sys as _;
