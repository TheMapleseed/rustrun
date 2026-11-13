//! High-level image pull and (on Linux) in-process / detached `run IMAGE`.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{SystemTime, UNIX_EPOCH};

use rustrun_image_store::ImageStore;
use rustrun_registry::{AuthConfig, RegistryClient};

use crate::error::EngineError;

/// Options for engine-mode `run`.
#[derive(Debug, Clone, Default)]
pub struct EngineRunOptions {
    pub rm: bool,
    pub name: Option<String>,
    /// Pull if missing locally.
    pub pull: bool,
    /// `bridge` (default) | `host` | `none`
    pub network: String,
    /// `-p` publish specs.
    pub publish: Vec<String>,
    /// `-v` volume specs.
    pub volumes: Vec<String>,
    /// Detach (`-d`).
    pub detach: bool,
    /// Extra env `KEY=VAL`.
    pub env: Vec<String>,
    /// Working directory override.
    pub workdir: Option<String>,
    /// User override.
    pub user: Option<String>,
    /// Entrypoint override.
    pub entrypoint: Option<Vec<String>>,
}

/// Pull `image` into `store`.
pub fn pull_image(
    store: &ImageStore,
    image: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<rustrun_registry::PullResult, EngineError> {
    let client = RegistryClient::new(AuthConfig::default(), false);
    Ok(client.pull(store, image, progress)?)
}

#[cfg(target_os = "linux")]
fn store_missing(store: &ImageStore, image: &str) -> bool {
    if let Ok(r) = rustrun_registry::Reference::parse(image) {
        return store.resolve_tag(&r.canonical_name()).is_err();
    }
    store.resolve_tag(image).is_err()
}

#[cfg(target_os = "linux")]
fn materialize_bundle_dir(store_root: &std::path::Path) -> PathBuf {
    let mut base = store_root.join("bundles");
    let _ = fs::create_dir_all(&base);
    base.push(format!("b-{}", short_id()));
    base
}

#[cfg(target_os = "linux")]
pub(crate) fn short_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct PreparedRun {
    pub id: String,
    pub name: String,
    pub bundle: PathBuf,
    pub log_path: PathBuf,
    pub rm: bool,
    pub store_root: PathBuf,
    pub net_teardown_id: String,
}

/// Prepare bundle + network + volumes + state.
#[cfg(target_os = "linux")]
pub fn prepare_run(
    store: &ImageStore,
    image: &str,
    cmd: &[String],
    opts: &EngineRunOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<PreparedRun, EngineError> {
    use crate::bundle::materialize_bundle;
    use crate::state::{ContainerRecord, ContainerStatus, ContainerStore, now_unix};
    use crate::volumes::{VolumeMount, VolumeStore, apply_volume_mounts};
    use rustrun_net::{NetworkEngine, NetworkMode, PortPublish, apply_network_to_config};

    let needs_pull = opts.pull || store_missing(store, image);
    if needs_pull {
        if !opts.pull {
            progress(&format!("Unable to find image locally; pulling {image}"));
        }
        let _ = pull_image(store, image, progress)?;
    }

    let bundle_dir = materialize_bundle_dir(store.root());
    let cmd_ref = if cmd.is_empty() { None } else { Some(cmd) };
    let bundle = materialize_bundle(store, image, &bundle_dir, cmd_ref)?;
    progress(&format!("Bundle {}", bundle.path.display()));

    let id = opts
        .name
        .clone()
        .unwrap_or_else(|| format!("rustrun-{}", short_id()));
    let name = opts.name.clone().unwrap_or_else(|| id.clone());

    let mode = NetworkMode::parse(if opts.network.is_empty() {
        "bridge"
    } else {
        &opts.network
    })?;
    let mut ports = Vec::new();
    for p in &opts.publish {
        ports.push(PortPublish::parse(p)?);
    }

    let vol_store = VolumeStore::open(store.root())?;
    let mut mounts = Vec::new();
    for v in &opts.volumes {
        mounts.push(VolumeMount::parse(v, &vol_store)?);
    }

    let net_engine = NetworkEngine::open(store.root())?;
    let rootfs = bundle.path.join("rootfs");
    let net = net_engine.setup(&id, mode, &rootfs, &ports, progress)?;

    let cfg_path = bundle.path.join("config.json");
    let cfg_bytes = fs::read(&cfg_path)?;
    let mut cfg: serde_json::Value = serde_json::from_slice(&cfg_bytes)?;
    apply_network_to_config(&mut cfg, &net)?;
    apply_volume_mounts(&mut cfg, &mounts)?;
    apply_process_overrides(&mut cfg, opts)?;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg)?)?;

    let log_path = ContainerStore::log_path_for(store.root(), &id);
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::File::create(&log_path);

    let rec = ContainerRecord {
        id: id.clone(),
        name: name.clone(),
        image: image.to_string(),
        status: ContainerStatus::Created,
        pid: None,
        bundle: bundle.path.clone(),
        log_path: log_path.clone(),
        network: if opts.network.is_empty() {
            "bridge".into()
        } else {
            opts.network.clone()
        },
        publish: opts.publish.clone(),
        volumes: opts.volumes.clone(),
        created_unix: now_unix(),
        exit_code: None,
        rm: opts.rm,
    };
    ContainerStore::open(store.root())?.save(&rec)?;

    Ok(PreparedRun {
        id,
        name,
        bundle: bundle.path,
        log_path,
        rm: opts.rm,
        store_root: store.root().to_path_buf(),
        net_teardown_id: net.container_id,
    })
}

#[cfg(target_os = "linux")]
fn apply_process_overrides(
    cfg: &mut serde_json::Value,
    opts: &EngineRunOptions,
) -> Result<(), EngineError> {
    let process = cfg
        .get_mut("process")
        .ok_or_else(|| EngineError::Msg("config missing process".into()))?;
    if let Some(wd) = &opts.workdir {
        process["cwd"] = serde_json::json!(wd);
    }
    if let Some(user) = &opts.user {
        if let Ok(uid) = user.parse::<u32>() {
            process["user"] = serde_json::json!({ "uid": uid, "gid": uid });
        }
    }
    if !opts.env.is_empty() {
        let mut env = process
            .get("env")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default();
        for e in &opts.env {
            env.push(serde_json::json!(e));
        }
        process["env"] = serde_json::Value::Array(env);
    }
    if let Some(ep) = &opts.entrypoint {
        process["args"] = serde_json::json!(ep);
    }
    Ok(())
}

/// Foreground or detached engine run.
#[cfg(target_os = "linux")]
pub fn run_image(
    ctx: &crun_rs::RuntimeContext,
    store: &ImageStore,
    image: &str,
    cmd: &[String],
    opts: &EngineRunOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<i32, EngineError> {
    use crate::lifecycle::{finalize_exit, spawn_shim};
    use crate::state::{ContainerStatus, ContainerStore};
    use rustrun_net::netns_name;

    let prepared = prepare_run(store, image, cmd, opts, progress)?;

    if opts.detach {
        let mut shim_args = vec![
            "_shim".into(),
            "--id".into(),
            prepared.id.clone(),
            "--bundle".into(),
            prepared.bundle.to_string_lossy().into_owned(),
            "--log".into(),
            prepared.log_path.to_string_lossy().into_owned(),
            "--store".into(),
            prepared.store_root.to_string_lossy().into_owned(),
        ];
        if prepared.rm {
            shim_args.push("--rm".into());
        }
        let pid = spawn_shim(&shim_args)?;
        let cstore = ContainerStore::open(&prepared.store_root)?;
        let mut rec = cstore.load(&prepared.id)?;
        rec.status = ContainerStatus::Running;
        rec.pid = Some(pid);
        cstore.save(&rec)?;
        println!("{}", prepared.id);
        return Ok(0);
    }

    {
        let cstore = ContainerStore::open(store.root())?;
        let mut rec = cstore.load(&prepared.id)?;
        rec.status = ContainerStatus::Running;
        rec.pid = Some(std::process::id() as i32);
        cstore.save(&rec)?;
    }

    let run_result = ctx
        .run(&prepared.id, &prepared.bundle.to_string_lossy())
        .map_err(|e| EngineError::Runtime(e.to_string()));

    let code = match &run_result {
        Ok(c) => *c,
        Err(_) => 1,
    };

    if let Ok(cstore) = ContainerStore::open(store.root()) {
        if let Ok(mut rec) = cstore.load(&prepared.id) {
            let _ = finalize_exit(store.root(), &mut rec, code);
        }
    }
    let _ = std::process::Command::new("ip")
        .args(["netns", "delete", &netns_name(&prepared.net_teardown_id)])
        .output();

    if opts.rm {
        let _ = ctx.delete(&prepared.id, true);
        let _ = fs::remove_dir_all(&prepared.bundle);
        let _ = ContainerStore::open(store.root())?.remove(&prepared.id);
    }

    run_result?;
    Ok(code)
}

/// Detached shim: redirect stdio to log, run, finalize.
#[cfg(target_os = "linux")]
pub fn run_shim(
    ctx: &crun_rs::RuntimeContext,
    id: &str,
    bundle: &str,
    log_path: &str,
    store_root: &str,
    rm: bool,
) -> Result<i32, EngineError> {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    use crate::lifecycle::finalize_exit;
    use crate::state::{ContainerStatus, ContainerStore};
    use rustrun_net::netns_name;

    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| EngineError::Msg(format!("open log: {e}")))?;
    libcrun_sys::dup_to_stdio(log.as_raw_fd())
        .map_err(|e| EngineError::Msg(format!("dup log to stdio: {e}")))?;

    let mut logf = fs::OpenOptions::new().append(true).open(log_path)?;
    let _ = writeln!(logf, "shim start id={id}");

    if let Ok(cstore) = ContainerStore::open(store_root) {
        if let Ok(mut rec) = cstore.load(id) {
            rec.status = ContainerStatus::Running;
            rec.pid = Some(std::process::id() as i32);
            let _ = cstore.save(&rec);
        }
    }

    let code = ctx
        .run(id, bundle)
        .map_err(|e| EngineError::Runtime(e.to_string()))?;

    let _ = writeln!(logf, "shim exit={code}");
    if let Ok(cstore) = ContainerStore::open(store_root) {
        if let Ok(mut rec) = cstore.load(id) {
            rec.rm = rm;
            let _ = finalize_exit(std::path::Path::new(store_root), &mut rec, code);
        }
    }
    let _ = std::process::Command::new("ip")
        .args(["netns", "delete", &netns_name(id)])
        .output();
    Ok(code)
}
