//! Runtime context and high-level state/list helpers.

use std::fs;

use serde_json::{Map, Value};

use crate::error::Result;
use crate::oci_spec::Spec;
use crate::status::{
    ContainerState, StatusFile, StatusStore, list_json, resolve_state, resolve_state_result,
    state_json,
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
    /// Extra fds above stderr to keep open across exec (C `--preserve-fds` plus
    /// socket-activation `LISTEN_FDS` when `LISTEN_PID` matches).
    pub preserve_fds: u32,
    /// Socket-activation fd count only (C `context->listen_fds`); drives
    /// `LISTEN_PID` / `LISTEN_FDS` injection, not `--preserve-fds` alone.
    pub listen_fds: u32,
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
    /// Extra directory of handler `.so` plugins (C `CRUN_LIBDIR/handlers`).
    ///
    /// Loaded lazily on first [`Self::configure_handler`]. Empty / missing is OK;
    /// presence of C ABI `.so` plugins errors (Rust uses Cargo features instead).
    pub handlers_dir: Option<String>,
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
            listen_fds: 0,
            console_socket: None,
            config: "config.json".into(),
            keep: false,
            prefork: false,
            handler: None,
            handlers_dir: None,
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
    ///
    /// Do not carry the returned instance across `fork`/`clone` — Arc refcounts
    /// are not fork-safe. Re-configure in the child instead.
    pub fn configure_handler(
        &self,
        annotations: Option<&std::collections::HashMap<String, Option<String>>>,
        process_args: Option<&[String]>,
    ) -> crate::Result<Option<crun_handlers::HandlerInstance>> {
        let mut manager = crun_handlers::HandlerManager::new();
        // C: load `CRUN_LIBDIR/handlers` when present. Rust Cargo features cover
        // first-party handlers; `.so` plugins are skipped (see load_directory).
        let dir = self
            .handlers_dir
            .as_deref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(crun_handlers::HandlerManager::default_handlers_dir);
        if dir.exists() {
            manager
                .load_directory(&dir)
                .map_err(|e| crate::Error::Message(e.to_string()))?;
        }
        let view = crun_handlers::HandlerContainerView {
            annotations,
            process_args,
        };
        manager
            .configure(self.handler.as_deref(), &view)
            .map_err(|e| crate::Error::Message(e.to_string()))
    }

    /// Parent-side handler setup before clone (modify OCI + open_tree flag).
    pub fn apply_handler_before_create(
        &self,
        container: &mut crate::container_api::Container,
    ) -> crate::Result<bool> {
        let args = container
            .spec
            .process
            .as_ref()
            .and_then(|p| p.args.as_deref());
        let Some(inst) = self.configure_handler(container.spec.annotations.as_ref(), args)? else {
            return Ok(false);
        };
        let no_open_tree = !inst.supports_open_tree_namespace();
        inst.modify_oci(&mut container.spec)
            .map_err(|e| crate::Error::Message(e.to_string()))?;
        // Refresh cached JSON after modify.
        if let Ok(json) = serde_json::to_string_pretty(&container.spec) {
            container.config_json = json;
        }
        Ok(no_open_tree)
    }

    pub fn read_status(&self, id: &str) -> Result<StatusFile> {
        Ok(self.store().read_status(id)?)
    }

    pub fn state_document(&self, id: &str) -> Result<Value> {
        let store = self.store();
        let status = store.read_status(id)?;
        let state = resolve_state_result(&store, id, &status)?;
        let annotations = annotations_from_state_config(&store, id);
        Ok(state_json(id, &status, state, annotations.as_ref()))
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

/// Load OCI annotations from `<state>/<id>/config.json` for `crun state`.
///
/// Matches C `libcrun_container_state` → `read_container_config_from_state` +
/// `gen_annotations`. Missing/unreadable config is treated as no annotations.
fn annotations_from_state_config(store: &StatusStore, id: &str) -> Option<Map<String, Value>> {
    let path = store.state_dir(id).ok()?.join("config.json");
    let json = fs::read_to_string(path).ok()?;
    let spec = Spec::from_json(&json).ok()?;
    let ann = spec.annotations?;
    let mut map = Map::new();
    for (k, v) in ann {
        if let Some(val) = v {
            map.insert(k, Value::String(val));
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}
