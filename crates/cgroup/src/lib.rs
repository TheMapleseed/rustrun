//! Cgroup management (Milestone 2+).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod chown;
mod delegate;
mod destroy;
#[cfg(target_os = "linux")]
mod devices_ebpf;
mod enter;
mod freezer;
mod kill;
mod mode;
mod move_pid;
mod oom;
mod pids;
mod process;
mod resources;
mod setup;
mod systemd;

pub use chown::{chown_cgroups, copy_owner, get_file_owner};
pub use delegate::{apply_delegate_cgroup, path_has_dot_dot_component};
pub use destroy::destroy_cgroup_path;
pub use enter::{
    enable_controllers, enter_cgroup, enter_cgroup_ex, enter_cgroup_optional,
    enter_cgroup_optional_ex, is_nested_cgroup, make_cgroup_path, maybe_make_cgroup_threaded,
    precreate_cgroup,
};
pub use freezer::{ensure_not_frozen, is_frozen, pause, pause_unpause, unpause};
pub use kill::cgroup_killall_path;
pub use mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode, detect_cgroup_mode};
pub use move_pid::{join_process_to_cgroup, move_process_to_cgroup};
pub use oom::{MEMORY_LIMIT_TOO_LOW, cgroup_has_oom, is_memory_limit_too_low, oom_cleanup_message};
pub use pids::{read_pids_from_path, read_pids_from_path_ex};
pub use process::get_cgroup_process;
pub use resources::{
    check_memory_before_update, complete_cpu_max, convert_shares_to_weight, parse_cpu_max,
    update_cgroup_resources,
};
pub use setup::{
    initialize_cpuset_subsystem, initialize_cpuset_subsystem_resources, initialize_memory_subsystem,
};
pub use systemd::{
    SystemdCgroupStatus, destroy_systemd_scope, enter_systemd, get_cgroup_scope_path,
    parse_sd_array, scope_and_slice, update_systemd_resources,
};

use crun_utils as _;
use libcrun_sys as _;
