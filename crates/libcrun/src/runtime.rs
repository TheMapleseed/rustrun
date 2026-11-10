//! Runtime context and high-level state/list helpers.

use serde_json::Value;

use crate::error::Result;
use crate::status::{
    ContainerState, StatusFile, StatusStore, list_json, resolve_state, state_json,
};

/// Runtime context (subset of C `libcrun_context_t` fields the CLI/tests use).
#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub state_root: Option<String>,
    pub id: Option<String>,
    pub bundle: Option<String>,
    /// Prefer `chroot` instead of `pivot_root` (C `--no-pivot`).
    pub no_pivot: bool,
    /// Skip creating a new session keyring (C `--no-new-keyring`).
    pub no_new_keyring: bool,
    /// Use systemd for cgroup management (C `--systemd-cgroup` / `--cgroup-manager=systemd`).
    pub systemd_cgroup: bool,
    /// Skip cgroup setup entirely (`--cgroup-manager=disabled`).
    pub force_no_cgroup: bool,
    /// Host path prefix for `NOTIFY_SOCKET` (C `--notify-socket`).
    pub notify_socket: Option<String>,
    /// Detach from the container after create/start/run/exec (C `--detach`).
    pub detach: bool,
    /// Write the container (or exec) pid here (C `--pid-file`).
    pub pid_file: Option<String>,
    /// Extra fds above stderr to keep open across exec (C `--preserve-fds`).
    pub preserve_fds: u32,
    /// Socket that receives the pty master (C `--console-socket`).
    pub console_socket: Option<String>,
    /// Config file name inside the bundle (default `config.json`; C `--config`).
    pub config: String,
    /// On `run`, do not delete the container after it exits (C `--keep`).
    pub keep: bool,
    /// Prefork steward process before create/run (C `LIBCRUN_*_OPTIONS_PREFORK`).
    ///
    /// When set on `run` without `--detach`, an intermediate child becomes a
    /// session leader and reports the exit status over a pipe.
    pub prefork: bool,
    /// Explicit global handler name (C `context->handler` / argv0 `crun-wasm`).
    pub handler: Option<String>,
}

impl Default for RuntimeContext {
    fn default() -> Self {
        Self {
            state_root: None,
            id: None,
            bundle: None,
            no_pivot: false,
            no_new_keyring: false,
            systemd_cgroup: false,
            force_no_cgroup: false,
            notify_socket: None,
            detach: false,
            pid_file: None,
            preserve_fds: 0,
            console_socket: None,
            config: "config.json".into(),
            keep: false,
            prefork: false,
            handler: None,
        }
    }
}

/// One container row for table / tooling output.
#[derive(Debug, Clone)]
pub struct ListRow {
    pub id: String,
    pub pid: i64,
    pub status: &'static str,
    pub bundle: String,
    pub created: String,
    pub owner: String,
}

impl RuntimeContext {
    pub fn store(&self) -> StatusStore {
        StatusStore::new(self.state_root.as_deref())
    }

    /// Resolve a custom handler for `container` (C `libcrun_configure_handler`).
    pub fn configure_handler(
        &self,
        annotations: Option<&std::collections::HashMap<String, Option<String>>>,
        process_args: Option<&[String]>,
    ) -> crate::Result<Option<crun_handlers::HandlerInstance>> {
        let manager = crun_handlers::HandlerManager::new();
        let view = crun_handlers::HandlerContainerView {
            annotations,
            process_args,
        };
        manager
            .configure(self.handler.as_deref(), &view)
            .map_err(|e| crate::Error::Message(e.to_string()))
    }

    pub fn read_status(&self, id: &str) -> Result<StatusFile> {
        Ok(self.store().read_status(id)?)
    }

    pub fn state_document(&self, id: &str) -> Result<Value> {
        let store = self.store();
        let status = store.read_status(id)?;
        let state = resolve_state(&store, id, &status);
        Ok(state_json(id, &status, state))
    }

    pub fn state_json_string(&self, id: &str) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.state_document(id)?)?)
    }

    pub fn list_document(&self) -> Result<Value> {
        Ok(list_json(&self.store())?)
    }

    pub fn list_json_string(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.list_document()?)?)
    }

    pub fn list_rows(&self) -> Result<Vec<ListRow>> {
        let store = self.store();
        let mut rows = Vec::new();
        for id in store.list_ids()? {
            let status = store.read_status(&id)?;
            let state = resolve_state(&store, &id, &status);
            let running = !matches!(state, ContainerState::Stopped);
            rows.push(ListRow {
                id,
                pid: if running { status.pid } else { 0 },
                status: state.as_str(),
                bundle: status.bundle,
                created: status.created,
                owner: status.owner.unwrap_or_default(),
            });
        }
        Ok(rows)
    }
}
