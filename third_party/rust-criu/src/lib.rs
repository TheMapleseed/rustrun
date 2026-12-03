pub mod rust_criu_protobuf;

use protobuf::{Message, MessageField};
use rust_criu_protobuf::rpc;
use rust_criu_protobuf::rpc::Criu_notify;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, Stdio};

/// CRIU notification callback type (libcriu style).
///
/// The fd CRIU attached to the notification, if any, is only borrowed for
/// the duration of the call; the library owns and closes it.
pub type NotifyCallback = fn(script: &str, notify: &Criu_notify, fd: Option<BorrowedFd<'_>>) -> i32;

#[derive(Clone)]
pub enum CgMode {
    IGNORE = 0,
    NONE = 1,
    PROPS = 2,
    SOFT = 3,
    FULL = 4,
    STRICT = 5,
    DEFAULT = 6,
}

impl CgMode {
    pub fn from(value: i32) -> CgMode {
        match value {
            0 => Self::IGNORE,
            1 => Self::NONE,
            2 => Self::PROPS,
            3 => Self::SOFT,
            4 => Self::FULL,
            5 => Self::STRICT,
            6 => Self::DEFAULT,
            _ => Self::DEFAULT,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CriuError {
    #[error("socketpair failed: {0}")]
    SocketPair(std::io::Error),

    #[error("failed to spawn criu binary at {path:?}: {source}")]
    Spawn {
        path: String,
        source: std::io::Error,
    },

    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Protobuf(#[from] protobuf::Error),

    #[error("criu failed: type {resp_type:?} errno {cr_errno}")]
    RpcFailed { resp_type: String, cr_errno: i32 },

    #[error("unexpected CRIU RPC response ({0:?})")]
    UnexpectedResponse(String),

    #[error("notify callback failed with {0}")]
    NotifyFailed(i32),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("failed to parse CRIU version")]
    VersionParse,
}

pub struct Criu {
    criu_path: String,
    pid: Option<i32>,
    images_dir_fd: Option<RawFd>,
    log_level: Option<i32>,
    log_file: Option<String>,
    external_mounts: Vec<(String, String)>,
    /// Generic --external strings, e.g. "net[<inode>]:<path>" for external network namespace.
    externals: Vec<String>,
    /// Inherit FDs for restore: (fd, key). Only effective with swrk (binary) mode. The fd must be opened
    /// without CLOEXEC (e.g. crun's `O_RDONLY`) so the child (criu swrk) inherits it; we use that fd number in the RPC.
    inherit_fds: Vec<(RawFd, String)>,
    orphan_pts_master: Option<bool>,
    /// PTY master fd received via SCM_RIGHTS on "orphan-pts-master" notify.
    /// Retrieve with take_orphan_pts_master_fd() after restore().
    orphan_pts_master_fd: Option<OwnedFd>,
    root: Option<String>,
    leave_running: Option<bool>,
    ext_unix_sk: Option<bool>,
    shell_job: Option<bool>,
    rst_sibling: Option<bool>,
    tcp_established: Option<bool>,
    tcp_close: Option<bool>,
    file_locks: Option<bool>,
    manage_cgroups: Option<bool>,
    work_dir_fd: Option<RawFd>,
    freeze_cgroup: Option<String>,
    cgroups_mode: Option<CgMode>,
    cgroup_props: Option<String>,
    notify_scripts: Option<bool>,
    notify_cb: Option<NotifyCallback>,
    tcp_skip_in_flight: Option<bool>,
    link_remap: Option<bool>,
    auto_dedup: Option<bool>,
    parent_img: Option<String>,
    status_fd: Option<i32>,
    lazy_pages: Option<bool>,
    page_server: Option<(String, i32)>,
    empty_net_ns: Option<bool>,
    /// CRIU network lock method (`iptables` / `nftables` / `skip`).
    network_lock: Option<rpc::Criu_network_lock_method>,
    track_mem: Option<bool>,
    config_file: Option<String>,
    lsm_profile: Option<String>,
    lsm_mount_context: Option<String>,
    /// Shared namespace joins for restore: `(ns, ns_file, extra_opt)`.
    join_ns: Vec<(String, String, Option<String>)>,
}

impl Criu {
    pub fn new() -> Result<Self, CriuError> {
        Criu::new_with_criu_path(String::from("criu"))
    }

    pub fn new_with_criu_path(path_to_criu: String) -> Result<Self, CriuError> {
        Ok(Self {
            criu_path: path_to_criu,
            pid: None,
            images_dir_fd: None,
            log_level: None,
            log_file: None,
            external_mounts: Vec::new(),
            externals: Vec::new(),
            inherit_fds: Vec::new(),
            orphan_pts_master: None,
            orphan_pts_master_fd: None,
            root: None,
            leave_running: None,
            ext_unix_sk: None,
            shell_job: None,
            rst_sibling: None,
            tcp_established: None,
            tcp_close: None,
            file_locks: None,
            manage_cgroups: None,
            work_dir_fd: None,
            freeze_cgroup: None,
            cgroups_mode: None,
            cgroup_props: None,
            notify_scripts: None,
            notify_cb: None,
            tcp_skip_in_flight: None,
            link_remap: None,
            auto_dedup: None,
            parent_img: None,
            status_fd: None,
            lazy_pages: None,
            page_server: None,
            empty_net_ns: None,
            network_lock: None,
            track_mem: None,
            config_file: None,
            lsm_profile: None,
            lsm_mount_context: None,
            join_ns: Vec::new(),
        })
    }

    pub fn get_criu_version(&mut self) -> Result<u32, CriuError> {
        let response = self.do_swrk(rpc::Criu_req_type::VERSION, None, None)?;
        version_number(&response.version)
    }

    /// Run one request against a fresh `criu swrk` and return its final
    /// response. The child is closed and reaped on every path (see [`Swrk`]).
    fn do_swrk(
        &mut self,
        request_type: rpc::Criu_req_type,
        criu_opts: Option<rpc::Criu_opts>,
        features: Option<rpc::Criu_features>,
    ) -> Result<rpc::Criu_resp, CriuError> {
        let mut req = rpc::Criu_req::new();
        req.set_type(request_type);
        if let Some(co) = criu_opts {
            req.opts = MessageField::some(co);
        }
        if let Some(feat) = features {
            req.features = MessageField::some(feat);
        }
        let req_bytes = req.write_to_bytes()?;

        let swrk = Swrk::spawn(&self.criu_path)?;
        let sock = swrk.sock()?;
        send_message(sock, &req_bytes)?;

        // Handle responses in a loop (like runc's criuSwrk)
        // Reference: https://github.com/opencontainers/runc/blob/main/libcontainer/criu_linux.go
        self.handle_criu_response_loop(sock, request_type)
    }

    /// Handle CRIU responses in a loop, processing NOTIFY messages.
    ///
    /// On any error the caller drops the [`Swrk`], which closes the socket
    /// and waits for CRIU, as libcriu does; CRIU is never killed while it may
    /// still be unwinding a half-done dump or restore.
    fn handle_criu_response_loop(
        &mut self,
        sock: &File,
        request_type: rpc::Criu_req_type,
    ) -> Result<rpc::Criu_resp, CriuError> {
        loop {
            let (data, scm_fd) = recv_criu_response(sock.as_fd())?;

            let response: rpc::Criu_resp = Message::parse_from_bytes(&data)?;

            let resp_type = response.type_();

            if !response.success() {
                return Err(CriuError::RpcFailed {
                    resp_type: format!("{:?}", resp_type),
                    cr_errno: response.cr_errno(),
                });
            }

            match resp_type {
                rpc::Criu_req_type::NOTIFY => {
                    // Handle notification like libcriu's send_req_and_recv_resp_sk
                    let notify_msg = &response.notify;
                    let script = notify_msg.script();

                    let notify_ret = if let Some(cb) = self.notify_cb {
                        cb(script, notify_msg, scm_fd.as_ref().map(AsFd::as_fd))
                    } else {
                        0
                    };

                    // "orphan-pts-master" is the only notify CRIU uses to
                    // deliver an fd (the pty master); any other fd is closed
                    // here when `scm_fd` goes out of scope.
                    if script == "orphan-pts-master" {
                        self.orphan_pts_master_fd = scm_fd;
                    }

                    // Send notify ack (mirrors libcriu's send_notify_ack).
                    // Always send the ack so CRIU knows whether to proceed or abort.
                    let mut notify_req = rpc::Criu_req::new();
                    notify_req.set_type(rpc::Criu_req_type::NOTIFY);
                    notify_req.set_notify_success(notify_ret == 0);

                    send_message(sock, &notify_req.write_to_bytes()?)?;

                    // Like libcriu's send_notify_ack: if the callback failed, return
                    // the error immediately without waiting for CRIU's next response.
                    if notify_ret != 0 {
                        return Err(CriuError::NotifyFailed(notify_ret));
                    }
                    continue; // goto again
                }
                rpc::Criu_req_type::DUMP
                | rpc::Criu_req_type::RESTORE
                | rpc::Criu_req_type::PRE_DUMP
                | rpc::Criu_req_type::FEATURE_CHECK
                | rpc::Criu_req_type::VERSION => {
                    // Expected response types - break the loop
                    if resp_type != request_type {
                        return Err(CriuError::UnexpectedResponse(format!("{:?}", resp_type)));
                    }
                    return Ok(response);
                }
                _ => {
                    return Err(CriuError::UnexpectedResponse(format!("{:?}", resp_type)));
                }
            }
        }
    }

    pub fn set_pid(&mut self, pid: i32) {
        self.pid = Some(pid);
    }

    pub fn set_images_dir_fd(&mut self, fd: RawFd) {
        self.images_dir_fd = Some(fd);
    }

    pub fn set_log_level(&mut self, log_level: i32) {
        self.log_level = Some(log_level);
    }

    pub fn set_log_file(&mut self, log_file: String) {
        self.log_file = Some(log_file);
    }

    pub fn set_external_mount(&mut self, key: String, value: String) {
        self.external_mounts.push((key, value));
    }

    /// Add a generic external resource (--external). Format is type-dependent, e.g. `tty[rdev:dev]` for TTY.
    pub fn add_external(&mut self, external: String) {
        self.externals.push(external);
    }

    /// Add an inherited file descriptor for CRIU restore. Inheriting is only supported with swrk (binary) mode.
    /// The fd must be opened **without CLOEXEC** (e.g. `O_RDONLY` like crun; or clear with `fcntl(fd, F_SETFD, 0)`)
    /// so the child (criu swrk) inherits it; we use that fd number in the RPC.
    pub fn add_inherit_fd(&mut self, fd: RawFd, key: String) -> Result<(), CriuError> {
        if fd < 0 {
            return Err(CriuError::InvalidArgument(format!(
                "invalid fd {}: must be >= 0",
                fd
            )));
        }
        self.inherit_fds.push((fd, key));
        Ok(())
    }

    /// If set to true, CRIU sends the "orphan-pts-master" notify during restore when the process
    /// has a controlling TTY; the PTY master fd is stored internally and retrievable via
    /// `take_orphan_pts_master_fd()` after `restore()` returns.
    pub fn set_orphan_pts_master(&mut self, orphan_pts_master: bool) {
        self.orphan_pts_master = Some(orphan_pts_master);
    }

    /// Returns the PTY master fd received during the last restore, consuming it.
    /// Returns None if not received. The fd is closed when the returned OwnedFd is dropped.
    pub fn take_orphan_pts_master_fd(&mut self) -> Option<OwnedFd> {
        self.orphan_pts_master_fd.take()
    }

    pub fn set_root(&mut self, root: String) {
        self.root = Some(root);
    }

    pub fn set_leave_running(&mut self, leave_running: bool) {
        self.leave_running = Some(leave_running);
    }

    pub fn set_ext_unix_sk(&mut self, ext_unix_sk: bool) {
        self.ext_unix_sk = Some(ext_unix_sk);
    }

    pub fn set_shell_job(&mut self, shell_job: bool) {
        self.shell_job = Some(shell_job);
    }

    pub fn set_rst_sibling(&mut self, rst_sibling: bool) {
        self.rst_sibling = Some(rst_sibling);
    }

    pub fn set_tcp_established(&mut self, tcp_established: bool) {
        self.tcp_established = Some(tcp_established);
    }

    pub fn set_tcp_close(&mut self, tcp_close: bool) {
        self.tcp_close = Some(tcp_close);
    }

    pub fn set_file_locks(&mut self, file_locks: bool) {
        self.file_locks = Some(file_locks);
    }

    /// Set CRIU `--network-lock` (`IPTABLES` / `NFTABLES` / `SKIP`).
    pub fn set_network_lock(&mut self, method: rpc::Criu_network_lock_method) {
        self.network_lock = Some(method);
    }

    pub fn set_track_mem(&mut self, track_mem: bool) {
        self.track_mem = Some(track_mem);
    }

    pub fn set_config_file(&mut self, path: String) {
        self.config_file = Some(path);
    }

    pub fn set_lsm_profile(&mut self, profile: String) {
        self.lsm_profile = Some(profile);
    }

    pub fn set_lsm_mount_context(&mut self, context: String) {
        self.lsm_mount_context = Some(context);
    }

    /// Join an existing namespace on restore (`criu_join_ns_add`).
    pub fn join_ns_add(&mut self, ns: String, ns_file: String, extra_opt: Option<String>) {
        self.join_ns.push((ns, ns_file, extra_opt));
    }

    /// Query whether CRIU/kernel supports memory tracking (C `criu_check_mem_track`).
    pub fn check_mem_track(&mut self) -> Result<bool, CriuError> {
        let mut features = rpc::Criu_features::new();
        features.set_mem_track(true);
        let response = self.do_swrk(rpc::Criu_req_type::FEATURE_CHECK, None, Some(features))?;
        Ok(response.features.mem_track())
    }

    /// Query whether CRIU/kernel supports lazy pages.
    pub fn check_lazy_pages(&mut self) -> Result<bool, CriuError> {
        let mut features = rpc::Criu_features::new();
        features.set_lazy_pages(true);
        let response = self.do_swrk(rpc::Criu_req_type::FEATURE_CHECK, None, Some(features))?;
        Ok(response.features.lazy_pages())
    }

    pub fn set_manage_cgroups(&mut self, manage_cgroups: bool) {
        self.manage_cgroups = Some(manage_cgroups);
    }

    pub fn set_work_dir_fd(&mut self, fd: RawFd) {
        self.work_dir_fd = Some(fd);
    }

    pub fn set_freeze_cgroup(&mut self, freeze_cgroup: String) {
        self.freeze_cgroup = Some(freeze_cgroup);
    }

    pub fn cgroups_mode(&mut self, mode: CgMode) {
        self.cgroups_mode = Some(mode);
    }

    pub fn set_cgroup_props(&mut self, props: String) {
        self.cgroup_props = Some(props);
    }

    pub fn set_notify_scripts(&mut self, notify_scripts: bool) {
        self.notify_scripts = Some(notify_scripts);
    }

    /// Set the notification callback. Based on libcriu's criu_set_notify_cb.
    pub fn set_notify_cb(&mut self, cb: NotifyCallback) {
        self.notify_cb = Some(cb);
    }

    pub fn set_tcp_skip_in_flight(&mut self, tcp_skip_in_flight: bool) {
        self.tcp_skip_in_flight = Some(tcp_skip_in_flight);
    }

    pub fn set_link_remap(&mut self, link_remap: bool) {
        self.link_remap = Some(link_remap);
    }

    pub fn set_auto_dedup(&mut self, auto_dedup: bool) {
        self.auto_dedup = Some(auto_dedup);
    }

    pub fn set_parent_img(&mut self, parent_img: String) {
        self.parent_img = Some(parent_img);
    }

    pub fn set_status_fd(&mut self, status_fd: i32) {
        self.status_fd = Some(status_fd);
    }

    pub fn set_lazy_pages(&mut self, lazy_pages: bool) {
        self.lazy_pages = Some(lazy_pages);
    }

    pub fn set_page_server(&mut self, address: String, port: i32) {
        self.page_server = Some((address, port));
    }

    /// Restore the network namespace as empty and let an action script repopulate it.
    /// CRIU currently only accepts the network namespace for `empty_ns`
    /// (see criu/cr-service.c: empty_ns rejects bits other than CLONE_NEWNET).
    pub fn set_empty_net_ns(&mut self, empty_net_ns: bool) {
        self.empty_net_ns = Some(empty_net_ns);
    }

    fn fill_criu_opts(&mut self, criu_opts: &mut rpc::Criu_opts) {
        if let Some(pid) = self.pid {
            criu_opts.set_pid(pid);
        }

        if let Some(images_dir_fd) = self.images_dir_fd {
            criu_opts.set_images_dir_fd(images_dir_fd);
        }

        if let Some(log_level) = self.log_level {
            criu_opts.set_log_level(log_level);
        }

        if let Some(ref log_file) = self.log_file {
            criu_opts.set_log_file(log_file.clone());
        }

        if !self.external_mounts.is_empty() {
            criu_opts.ext_mnt = std::mem::take(&mut self.external_mounts)
                .into_iter()
                .map(|(key, val)| {
                    let mut m = rpc::Ext_mount_map::new();
                    m.set_key(key);
                    m.set_val(val);
                    m
                })
                .collect();
        }

        if !self.externals.is_empty() {
            criu_opts.external = std::mem::take(&mut self.externals);
        }

        // inherit_fd: only supported with swrk. Use the caller's fd numbers (caller must open without CLOEXEC so child inherits).
        if !self.inherit_fds.is_empty() {
            criu_opts.inherit_fd = std::mem::take(&mut self.inherit_fds)
                .into_iter()
                .map(|(fd, key)| {
                    let mut m = rpc::Inherit_fd::new();
                    m.set_key(key);
                    m.set_fd(fd);
                    m
                })
                .collect();
        }

        if let Some(orphan_pts_master) = self.orphan_pts_master {
            criu_opts.set_orphan_pts_master(orphan_pts_master);
        }

        if let Some(ref root) = self.root {
            criu_opts.set_root(root.clone());
        }

        if let Some(leave_running) = self.leave_running {
            criu_opts.set_leave_running(leave_running);
        }

        if let Some(ext_unix_sk) = self.ext_unix_sk {
            criu_opts.set_ext_unix_sk(ext_unix_sk);
        }

        if let Some(shell_job) = self.shell_job {
            criu_opts.set_shell_job(shell_job);
        }

        if let Some(rst_sibling) = self.rst_sibling {
            criu_opts.set_rst_sibling(rst_sibling);
        }

        if let Some(tcp_established) = self.tcp_established {
            criu_opts.set_tcp_established(tcp_established);
        }

        if let Some(tcp_close) = self.tcp_close {
            criu_opts.set_tcp_close(tcp_close);
        }

        if let Some(file_locks) = self.file_locks {
            criu_opts.set_file_locks(file_locks);
        }

        if let Some(network_lock) = self.network_lock {
            criu_opts.set_network_lock(network_lock);
        }

        if let Some(track_mem) = self.track_mem {
            criu_opts.set_track_mem(track_mem);
        }

        if let Some(ref config_file) = self.config_file {
            criu_opts.set_config_file(config_file.clone());
        }

        if let Some(ref lsm_profile) = self.lsm_profile {
            criu_opts.set_lsm_profile(lsm_profile.clone());
        }

        if let Some(ref lsm_mount_context) = self.lsm_mount_context {
            criu_opts.set_lsm_mount_context(lsm_mount_context.clone());
        }

        for (ns, ns_file, extra_opt) in &self.join_ns {
            let mut jn = rpc::Join_namespace::new();
            jn.set_ns(ns.clone());
            jn.set_ns_file(ns_file.clone());
            if let Some(extra) = extra_opt {
                jn.set_extra_opt(extra.clone());
            }
            criu_opts.join_ns.push(jn);
        }

        if let Some(manage_cgroups) = self.manage_cgroups {
            criu_opts.set_manage_cgroups(manage_cgroups);
        }

        if let Some(work_dir_fd) = self.work_dir_fd {
            criu_opts.set_work_dir_fd(work_dir_fd);
        }

        if let Some(ref freeze_cgroup) = self.freeze_cgroup {
            criu_opts.set_freeze_cgroup(freeze_cgroup.clone());
        }

        if let Some(ref cgroups_mode) = self.cgroups_mode {
            let mode = match cgroups_mode {
                CgMode::IGNORE => rpc::Criu_cg_mode::IGNORE,
                CgMode::NONE => rpc::Criu_cg_mode::CG_NONE,
                CgMode::PROPS => rpc::Criu_cg_mode::PROPS,
                CgMode::SOFT => rpc::Criu_cg_mode::SOFT,
                CgMode::FULL => rpc::Criu_cg_mode::FULL,
                CgMode::STRICT => rpc::Criu_cg_mode::STRICT,
                CgMode::DEFAULT => rpc::Criu_cg_mode::DEFAULT,
            };
            criu_opts.set_manage_cgroups_mode(mode);
        }

        if let Some(ref cgroup_props) = self.cgroup_props {
            criu_opts.set_cgroup_props(cgroup_props.clone());
        }

        if let Some(notify_scripts) = self.notify_scripts {
            criu_opts.set_notify_scripts(notify_scripts);
        }

        if let Some(tcp_skip_in_flight) = self.tcp_skip_in_flight {
            criu_opts.set_tcp_skip_in_flight(tcp_skip_in_flight);
        }

        if let Some(link_remap) = self.link_remap {
            criu_opts.set_link_remap(link_remap);
        }

        if let Some(auto_dedup) = self.auto_dedup {
            criu_opts.set_auto_dedup(auto_dedup);
        }

        if let Some(ref parent_img) = self.parent_img {
            criu_opts.set_parent_img(parent_img.clone());
        }

        if let Some(status_fd) = self.status_fd {
            criu_opts.set_status_fd(status_fd);
        }

        if let Some(lazy_pages) = self.lazy_pages {
            criu_opts.set_lazy_pages(lazy_pages);
        }

        if let Some((ref address, port)) = self.page_server {
            let mut ps = rpc::Criu_page_server_info::new();
            ps.set_address(address.clone());
            ps.set_port(port);
            criu_opts.ps = MessageField::some(ps);
        }

        if let Some(true) = self.empty_net_ns {
            criu_opts.set_empty_ns(libc::CLONE_NEWNET as u32);
        }
    }

    fn clear(&mut self) {
        self.pid = None;
        self.images_dir_fd = None;
        self.log_level = None;
        self.log_file = None;
        self.external_mounts = Vec::new();
        self.externals = Vec::new();
        self.inherit_fds = Vec::new();
        self.orphan_pts_master = None;
        self.root = None;
        self.leave_running = None;
        self.ext_unix_sk = None;
        self.shell_job = None;
        self.rst_sibling = None;
        self.tcp_established = None;
        self.tcp_close = None;
        self.file_locks = None;
        self.manage_cgroups = None;
        self.work_dir_fd = None;
        self.freeze_cgroup = None;
        self.cgroups_mode = None;
        self.cgroup_props = None;
        self.notify_scripts = None;
        self.notify_cb = None;
        self.tcp_skip_in_flight = None;
        self.link_remap = None;
        self.auto_dedup = None;
        self.parent_img = None;
        self.status_fd = None;
        self.lazy_pages = None;
        self.page_server = None;
        self.empty_net_ns = None;
        self.network_lock = None;
        self.track_mem = None;
        self.config_file = None;
        self.lsm_profile = None;
        self.lsm_mount_context = None;
        self.join_ns = Vec::new();
    }

    /// Send one request built from the configured options. The options are
    /// one-shot: they are cleared whether or not the request succeeds, so a
    /// failed request cannot leak settings into the next one.
    fn run_with_opts(
        &mut self,
        request_type: rpc::Criu_req_type,
    ) -> Result<rpc::Criu_resp, CriuError> {
        let mut criu_opts = rpc::Criu_opts::default();
        self.fill_criu_opts(&mut criu_opts);
        let result = self.do_swrk(request_type, Some(criu_opts), None);
        self.clear();
        result
    }

    /// Dump (checkpoint) a process.
    /// Uses the callback set by set_notify_cb if any.
    pub fn dump(&mut self) -> Result<(), CriuError> {
        self.run_with_opts(rpc::Criu_req_type::DUMP).map(drop)
    }

    /// Pre-dump (memory tracking dump without stopping the process).
    pub fn pre_dump(&mut self) -> Result<(), CriuError> {
        self.run_with_opts(rpc::Criu_req_type::PRE_DUMP).map(drop)
    }

    /// Restore a process.
    /// Uses the callback set by set_notify_cb if any.
    ///
    /// Returns the pid of the restored root task as reported in CRIU's
    /// RESTORE response (libcriu `criu_restore_child`), or `None` when the
    /// response carries no pid.
    pub fn restore(&mut self) -> Result<Option<i32>, CriuError> {
        let response = self.run_with_opts(rpc::Criu_req_type::RESTORE)?;
        Ok(response
            .restore
            .as_ref()
            .and_then(|r| r.pid)
            .filter(|&pid| pid > 0))
    }
}

/// C `criu_get_version` encoding: `major * 10000 + minor * 100 + sublevel`,
/// with a git build counted as the next minor release (runc does the same).
fn version_number(version: &rpc::Criu_version) -> Result<u32, CriuError> {
    let part = |v: i32| u32::try_from(v).map_err(|_| CriuError::VersionParse);
    let major = part(version.major_number())?;
    let minor = part(version.minor_number())?;
    let sublevel = part(version.sublevel())?;
    let mut number = major
        .checked_mul(10000)
        .and_then(|n| n.checked_add(minor.checked_mul(100)?))
        .and_then(|n| n.checked_add(sublevel))
        .ok_or(CriuError::VersionParse)?;
    if version.has_gitid() {
        number = (number - number % 100)
            .checked_add(100)
            .ok_or(CriuError::VersionParse)?;
    }
    Ok(number)
}

/// A running `criu swrk` and the parent's end of its socket.
///
/// Dropping it closes the socket first, so CRIU sees EOF and exits (`criu
/// swrk` keeps serving after a PRE_DUMP), then reaps the child: libcriu's
/// `close(sk); waitpid(pid)`, on success and error paths alike.
struct Swrk {
    sock: Option<File>,
    child: Option<Child>,
}

impl Swrk {
    fn spawn(criu_path: &str) -> Result<Self, CriuError> {
        let (parent, child_end) = swrk_socketpair()?;

        let mut cmd = Command::new(criu_path);
        cmd.arg("swrk").arg(child_end.as_raw_fd().to_string());
        // Inherit stdio like libcriu and runc do. CRIU resolves inherit_fd
        // numbers in its own fd table, so a pipe registered as fd 0 (e.g. a
        // container's stdin) must still be fd 0 in criu swrk.
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        // Both ends are closed by `OwnedFd` if the spawn fails.
        let child = cmd.spawn().map_err(|e| CriuError::Spawn {
            path: criu_path.to_string(),
            source: e,
        })?;
        drop(child_end);

        Ok(Self {
            sock: Some(File::from(parent)),
            child: Some(child),
        })
    }

    fn sock(&self) -> std::io::Result<&File> {
        self.sock
            .as_ref()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
    }
}

impl Drop for Swrk {
    fn drop(&mut self) {
        drop(self.sock.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

/// `SOCK_SEQPACKET` pair for `criu swrk`: the parent's end is close-on-exec,
/// the child's end is not (it must cross `exec` as the `swrk` argument).
/// Only the child's end may stay open in `criu swrk`; a copy of the parent's
/// end there would keep CRIU from ever seeing EOF.
fn swrk_socketpair() -> Result<(OwnedFd, OwnedFd), CriuError> {
    let mut sv = [-1 as RawFd; 2];
    // SAFETY: `sv` is a valid two-element buffer for socketpair(2).
    let ret = unsafe {
        libc::socketpair(
            libc::AF_LOCAL,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if ret != 0 {
        return Err(CriuError::SocketPair(std::io::Error::last_os_error()));
    }
    // SAFETY: socketpair succeeded, so both fds are open and owned by us.
    let (parent, child_end) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    // SAFETY: F_SETFD with 0 clears FD_CLOEXEC on an fd we own.
    if unsafe { libc::fcntl(child_end.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return Err(CriuError::SocketPair(std::io::Error::last_os_error()));
    }
    Ok((parent, child_end))
}

/// Send one RPC message. `SOCK_SEQPACKET` preserves message boundaries, so
/// the message must go out in a single `write`; a short write is an error,
/// never continued (that would deliver a second, truncated message).
fn send_message(sock: &File, data: &[u8]) -> std::io::Result<()> {
    loop {
        match (&*sock).write(data) {
            Ok(n) if n == data.len() => return Ok(()),
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "incomplete write to CRIU socket",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Receive one CRIU response: the message bytes and the fd CRIU attached
/// with SCM_RIGHTS, if any.
///
/// Mirrors libcriu's recv_resp (MSG_PEEK to size the buffer, EINVAL for a
/// control message other than SCM_RIGHTS, ENFILE on MSG_CTRUNC). Received fds
/// are close-on-exec and owned from the moment they are read, so every error
/// path closes them; more than one fd is rejected.
fn recv_criu_response(fd: BorrowedFd<'_>) -> Result<(Vec<u8>, Option<OwnedFd>), CriuError> {
    let raw = fd.as_raw_fd();

    // Probe the message length without consuming it. MSG_TRUNC makes the
    // kernel report the real length even with a zero-sized buffer.
    let len = loop {
        // SAFETY: a zero-length receive with a null buffer writes nothing.
        let ret = unsafe {
            libc::recv(
                raw,
                std::ptr::null_mut(),
                0,
                libc::MSG_TRUNC | libc::MSG_PEEK,
            )
        };
        if ret >= 0 {
            break ret as usize;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(CriuError::Io(err));
        }
    };

    let mut data_buf = vec![0u8; len];
    // The control buffer must be aligned for `cmsghdr`; a `u64` buffer is.
    // SAFETY: CMSG_SPACE is a pure size computation.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as libc::c_uint) } as usize;
    let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(std::mem::size_of::<u64>())];

    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: len,
    };
    // SAFETY: an all-zero msghdr is a valid empty header.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space as _;

    let n = loop {
        // SAFETY: `msg` points at live buffers of the sizes it declares.
        let ret = unsafe { libc::recvmsg(raw, &mut msg, libc::MSG_TRUNC | libc::MSG_CMSG_CLOEXEC) };
        if ret >= 0 {
            break ret as usize;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(CriuError::Io(err));
        }
    };

    // Take ownership of every received fd before any check can return.
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut foreign_cmsg = false;
    // SAFETY: CMSG_FIRSTHDR/CMSG_NXTHDR walk the control buffer filled by
    // recvmsg within `msg_controllen`; each header is aligned (u64 buffer).
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is non-null and points into the control buffer.
        let hdr = unsafe { &*cmsg };
        if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_RIGHTS {
            // SAFETY: CMSG_LEN(0) is a pure size computation.
            let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
            let count =
                (hdr.cmsg_len as usize).saturating_sub(header_len) / std::mem::size_of::<RawFd>();
            // SAFETY: CMSG_DATA points at `count` fds the kernel installed in
            // our table; read_unaligned avoids assuming the data alignment.
            let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<RawFd>();
            for i in 0..count {
                // SAFETY: see above; each fd is newly installed and owned by us.
                let received = unsafe { std::ptr::read_unaligned(data.add(i)) };
                if received >= 0 {
                    // SAFETY: SCM_RIGHTS fds are new descriptors owned by us.
                    fds.push(unsafe { OwnedFd::from_raw_fd(received) });
                }
            }
        } else {
            foreign_cmsg = true;
        }
        // SAFETY: as for CMSG_FIRSTHDR above.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    if n == 0 {
        return Err(CriuError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unexpected EOF from CRIU",
        )));
    }
    if n > len || msg.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(CriuError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated message from CRIU",
        )));
    }
    if foreign_cmsg || fds.len() > 1 {
        return Err(CriuError::Io(std::io::Error::from_raw_os_error(
            libc::EINVAL,
        )));
    }
    // MSG_CTRUNC: the control buffer was too small for all ancillary data.
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(CriuError::Io(std::io::Error::from_raw_os_error(
            libc::ENFILE,
        )));
    }

    data_buf.truncate(n);
    Ok((data_buf, fds.pop()))
}

/// Build the CRIU external key for a namespace type.
/// Follows runc's criuNsToKey: "extRoot" + capitalize(nsName) + "NS".
/// Ref: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/criu_linux.go
pub fn criu_ns_to_key(name: &str) -> String {
    let mut chars = name.chars();
    let capitalized = match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect::<String>(),
        None => String::new(),
    };
    format!("extRoot{}NS", capitalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1i32; 2];
        let ret = unsafe {
            libc::socketpair(
                libc::AF_LOCAL,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(ret, 0, "socketpair failed");
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    /// Send `data` with the given fds attached as one SCM_RIGHTS message.
    fn send_with_fds(sock: &OwnedFd, data: &[u8], fds: &[RawFd]) {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: data.len(),
        };
        let payload = std::mem::size_of_val(fds);
        let cmsg_space = unsafe { libc::CMSG_SPACE(payload as _) as usize };
        let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(8)];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;
        let sent = unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload as _) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                fds.len(),
            );
            libc::sendmsg(sock.as_raw_fd(), &msg, 0)
        };
        assert_eq!(sent, data.len() as isize, "sendmsg failed");
    }

    fn open_dev_null() -> OwnedFd {
        File::open("/dev/null").expect("open /dev/null").into()
    }

    #[test]
    fn test_recv_criu_response() {
        let (tx, rx) = seqpacket_pair();

        // Data only (no SCM_RIGHTS).
        send_message(&File::from(tx.try_clone().unwrap()), &[1u8; 10]).expect("send");
        let (data_out, scm_fd) = recv_criu_response(rx.as_fd()).expect("recv failed");
        assert_eq!(data_out.len(), 10);
        assert!(scm_fd.is_none());

        // Data + one fd (SCM_RIGHTS).
        let null = open_dev_null();
        send_with_fds(&tx, &[2u8; 8], &[null.as_raw_fd()]);
        let (data_out, scm_fd) = recv_criu_response(rx.as_fd()).expect("recv failed");
        assert_eq!(data_out.len(), 8);
        assert!(scm_fd.is_some(), "expected SCM_RIGHTS fd");
    }

    #[test]
    fn received_fd_is_close_on_exec() {
        let (tx, rx) = seqpacket_pair();
        let null = open_dev_null();
        send_with_fds(&tx, &[3u8; 4], &[null.as_raw_fd()]);
        let (_, scm_fd) = recv_criu_response(rx.as_fd()).expect("recv failed");
        let fd = scm_fd.expect("expected SCM_RIGHTS fd");
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "received fd must be CLOEXEC"
        );
    }

    #[test]
    fn more_than_one_received_fd_is_rejected() {
        let (tx, rx) = seqpacket_pair();
        let a = open_dev_null();
        let b = open_dev_null();
        send_with_fds(&tx, &[4u8; 4], &[a.as_raw_fd(), b.as_raw_fd()]);
        assert!(recv_criu_response(rx.as_fd()).is_err());
    }

    #[test]
    fn eof_is_an_error() {
        let (tx, rx) = seqpacket_pair();
        drop(tx);
        assert!(recv_criu_response(rx.as_fd()).is_err());
    }

    fn version(major: i32, minor: i32, sublevel: Option<i32>, gitid: bool) -> rpc::Criu_version {
        let mut v = rpc::Criu_version::new();
        v.set_major_number(major);
        v.set_minor_number(minor);
        if let Some(s) = sublevel {
            v.set_sublevel(s);
        }
        if gitid {
            v.set_gitid("deadbeef".into());
        }
        v
    }

    #[test]
    fn version_number_encoding() {
        assert_eq!(
            version_number(&version(4, 3, Some(1), false)).unwrap(),
            40301
        );
        assert_eq!(version_number(&version(4, 0, None, false)).unwrap(), 40000);
        // A git build counts as the next minor release.
        assert_eq!(
            version_number(&version(4, 3, Some(1), true)).unwrap(),
            40400
        );
    }

    #[test]
    fn version_number_rejects_negative_and_overflow() {
        assert!(version_number(&version(-1, 0, None, false)).is_err());
        assert!(version_number(&version(4, -3, None, false)).is_err());
        assert!(version_number(&version(i32::MAX, 0, None, false)).is_err());
    }

    #[test]
    fn options_are_cleared_after_a_failed_request() {
        let mut criu = Criu::new_with_criu_path("/nonexistent/criu".into()).unwrap();
        criu.set_pid(42);
        criu.set_config_file("/etc/criu/runc.conf".into());
        assert!(criu.dump().is_err());

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_pid());
        assert!(!opts.has_config_file());
    }

    #[test]
    fn set_tcp_skip_in_flight_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_tcp_skip_in_flight(true);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.tcp_skip_in_flight());
    }

    #[test]
    fn tcp_skip_in_flight_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_tcp_skip_in_flight());
    }

    #[test]
    fn set_link_remap_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_link_remap(true);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.link_remap());
    }

    #[test]
    fn link_remap_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_link_remap());
    }

    #[test]
    fn set_auto_dedup_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_auto_dedup(true);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.auto_dedup());
    }

    #[test]
    fn auto_dedup_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_auto_dedup());
    }

    #[test]
    fn set_parent_img_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_parent_img(String::from("/path/to/parent"));

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert_eq!(opts.parent_img(), "/path/to/parent");
    }

    #[test]
    fn parent_img_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_parent_img());
    }

    #[test]
    fn set_status_fd_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_status_fd(3);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert_eq!(opts.status_fd(), 3);
    }

    #[test]
    fn status_fd_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_status_fd());
    }

    #[test]
    fn set_lazy_pages_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_lazy_pages(true);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.lazy_pages());
    }

    #[test]
    fn lazy_pages_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_lazy_pages());
    }

    #[test]
    fn set_page_server_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_page_server(String::from("127.0.0.1"), 1234);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.ps.is_some());
        assert_eq!(opts.ps.address(), "127.0.0.1");
        assert_eq!(opts.ps.port(), 1234);
    }

    #[test]
    fn page_server_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(opts.ps.is_none());
    }

    #[test]
    fn set_empty_net_ns_true_fills_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_empty_net_ns(true);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert_eq!(opts.empty_ns(), libc::CLONE_NEWNET as u32);
    }

    #[test]
    fn set_empty_net_ns_false_does_not_fill_criu_opts() {
        let mut criu = Criu::new().unwrap();
        criu.set_empty_net_ns(false);

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_empty_ns());
    }

    #[test]
    fn empty_net_ns_default_not_set() {
        let mut criu = Criu::new().unwrap();

        let mut opts = rpc::Criu_opts::default();
        criu.fill_criu_opts(&mut opts);
        assert!(!opts.has_empty_ns());
    }
}
