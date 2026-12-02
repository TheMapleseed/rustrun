//! Shared utilities for the crun Rust conversion.
//!
//! Path and fd helpers that touch the rootfs (threat-model: rootfs is hostile).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod base64;
mod chroot_realpath;
mod copy_recursive;
mod errno_str;
mod executable;
mod fileio;
mod fsutil;
mod log;
mod overflow;
mod passwd;
mod path;
mod paths;
mod process;
mod ring_buffer;
mod same_path;
mod strings;
mod time;

pub use base64::{base64_decode, decode_b64};
pub use chroot_realpath::chroot_realpath;
pub use copy_recursive::copy_recursive_fd_to_fd;
pub use errno_str::{errno_message, errno_message_matches};
pub use executable::{ExecutableError, find_executable, find_executable_in_dirs};
pub use fileio::{
    FileIoError, copy_from_fd_to_fd, read_all_fd_with_max_size, read_all_file, read_all_file_at,
    safe_write, set_blocking_fd, write_file, write_file_at_with_flags,
};
pub use fsutil::{
    create_file_if_missing_at, dir_p, dir_p_at, ensure_directory, ensure_directory_at,
    get_file_type, get_file_type_at, get_file_type_fd, get_realpath_to_file, path_exists,
    read_dir_entries,
};
pub use log::{LogFormat, init_logging, log_error, log_warning, set_warnings_enabled};
pub use overflow::{get_overflow_gid, get_overflow_uid};
pub use passwd::{get_user_name, home_for_uid};
pub use path::{
    PathError, consume_slashes, consume_trailing_slashes, join_under, open_cwd, openat_beneath,
    safe_create_and_open_ref_at, safe_create_and_open_ref_under, safe_create_symlink,
    safe_create_symlink_under, safe_ensure_directory_at, safe_ensure_directory_under,
    safe_ensure_file_at, safe_ensure_file_under, safe_openat, validate_relative_components,
};
pub use paths::{APPEND_PATHS_MAX_PARTS, append_paths};
pub use process::detach_process;
pub use ring_buffer::RingBuffer;
pub use same_path::{is_duplicate_path, same_path};
pub use strings::{has_prefix, has_suffix, is_empty_string, str_join_array};
pub use time::{format_timestamp_parts, get_current_timestamp};

use libcrun_sys as _;
