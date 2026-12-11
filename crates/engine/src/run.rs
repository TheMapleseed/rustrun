//! High-level image pull and (on Linux) in-process / detached `run IMAGE`.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{SystemTime, UNIX_EPOCH};

use rustrun_image_store::ImageStore;
use rustrun_registry::{AuthConfig, RegistriesConfig, RegistryClient};

use crate::error::EngineError;
use crate::state::RestartPolicy;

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
    /// `-P` publish all EXPOSEd ports.
    pub publish_all: bool,
    /// `-v` volume specs.
    pub volumes: Vec<String>,
    /// `--mount` specs.
    pub mounts: Vec<String>,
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
    /// Restart policy.
    pub restart: RestartPolicy,
}

/// Pull `image` into `store`.
pub fn pull_image(
    store: &ImageStore,
    image: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<rustrun_registry::PullResult, EngineError> {
    let client =
        RegistryClient::from_config(AuthConfig::default(), RegistriesConfig::load_default());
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
    use crate::bundle::{image_exposed_ports, materialize_bundle};
    use crate::state::{
        ContainerRecord, ContainerStatus, ContainerStore, now_unix, validate_container_name,
    };
    use crate::volumes::{VolumeMount, VolumeStore, apply_volume_mounts};
    use rustrun_net::{
        NetworkEngine, NetworkMode, PortPublish, allocate_host_port, apply_network_to_config,
        parse_expose_key, release_ports_for_container,
    };

    if let Some(name) = &opts.name {
        validate_container_name(name)?;
    }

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

    let cstore = ContainerStore::open(store.root())?;
    if cstore.name_exists(&name, None)? {
        return Err(EngineError::Msg(format!(
            "container name `{name}` already in use"
        )));
    }

    let mut network = if opts.network.is_empty() {
        "bridge".to_string()
    } else {
        opts.network.clone()
    };
    // Rootless: bridge needs CAP_NET_ADMIN; fall back to pasta or host.
    if network == "bridge" && !running_as_root() {
        if pasta_available() {
            progress("rootless: using pasta instead of bridge");
            network = "pasta".into();
        } else {
            progress("rootless: pasta not found; using --network=host");
            network = "host".into();
        }
    }

    let mode = NetworkMode::parse(&network)?;

    // Parse volumes/mounts before `-P` allocation so a bad `-v`/`--mount`
    // cannot leave host-port reservations behind with no teardown path.
    let vol_store = VolumeStore::open(store.root())?;
    let mut mounts = Vec::new();
    for v in &opts.volumes {
        mounts.push(VolumeMount::parse(v, &vol_store)?);
    }
    for m in &opts.mounts {
        mounts.push(VolumeMount::parse_mount(m, &vol_store)?);
    }

    let mut ports = Vec::new();
    let mut publish_specs = opts.publish.clone();
    for p in &opts.publish {
        ports.push(PortPublish::parse(p)?);
    }
    if opts.publish_all {
        for key in image_exposed_ports(store, image)? {
            let (cport, proto) = parse_expose_key(&key)?;
            let mapped = match allocate_host_port(store.root(), &id, cport, proto) {
                Ok(mapped) => mapped,
                Err(e) => {
                    return Err(match release_ports_for_container(store.root(), &id) {
                        Ok(()) => e.into(),
                        Err(re) => EngineError::Msg(format!(
                            "{e}; also failed to release ports: {re}"
                        )),
                    });
                }
            };
            publish_specs.push(format!(
                "{}:{}/{}",
                mapped.host_port,
                mapped.container_port,
                mapped.protocol.as_str()
            ));
            progress(&format!(
                "publish-all {} -> {}:{}",
                key, mapped.host_port, mapped.container_port
            ));
            ports.push(mapped);
        }
    }

    let net_engine = NetworkEngine::open(store.root())?;
    let rootfs = bundle.path.join("rootfs");
    let net = match net_engine.setup(&id, mode, &rootfs, &ports, progress) {
        Ok(net) => net,
        Err(e) => {
            // setup() already teardowns on its own failure; also drop any
            // `-P` reservations that predate netns creation.
            return Err(match release_ports_for_container(store.root(), &id) {
                Ok(()) => e.into(),
                Err(re) => EngineError::Msg(format!(
                    "{e}; also failed to release ports: {re}"
                )),
            });
        }
    };

    let finish = || -> Result<PathBuf, EngineError> {
        let cfg_path = bundle.path.join("config.json");
        let mut cfg: serde_json::Value = serde_json::from_slice(&fs::read(&cfg_path)?)?;
        apply_network_to_config(&mut cfg, &net)?;
        apply_volume_mounts(&mut cfg, &mounts)?;
        apply_process_overrides(&mut cfg, opts)?;
        fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg)?)?;

        let log_path = ContainerStore::log_path_for(store.root(), &id);
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::File::create(&log_path)?;
        Ok(log_path)
    };
    let log_path = match finish() {
        Ok(log_path) => log_path,
        Err(e) => {
            let _ = fs::remove_dir_all(&bundle.path);
            return Err(match net_engine.teardown(&id) {
                Ok(()) => e,
                Err(re) => EngineError::Msg(format!("{e}; also failed to teardown network: {re}")),
            });
        }
    };

    let rec = ContainerRecord {
        id: id.clone(),
        name: name.clone(),
        image: image.to_string(),
        command: cmd.to_vec(),
        status: ContainerStatus::Created,
        pid: None,
        bundle: bundle.path.clone(),
        log_path: log_path.clone(),
        network,
        publish: publish_specs,
        volumes: opts.volumes.clone(),
        mounts: opts.mounts.clone(),
        created_unix: now_unix(),
        exit_code: None,
        rm: opts.rm,
        restart_policy: opts.restart.clone(),
        stopped_by_user: false,
        publish_all: opts.publish_all,
        env: opts.env.clone(),
        workdir: opts.workdir.clone(),
        user: opts.user.clone(),
        entrypoint: opts.entrypoint.clone(),
        restart_count: 0,
    };
    if let Err(e) = cstore.save(&rec) {
        let _ = fs::remove_dir_all(&bundle.path);
        return Err(match net_engine.teardown(&id) {
            Ok(()) => e,
            Err(re) => EngineError::Msg(format!("{e}; also failed to teardown network: {re}")),
        });
    }

    Ok(PreparedRun {
        id,
        name,
        bundle: bundle.path,
        log_path,
        rm: opts.rm,
        store_root: store.root().to_path_buf(),
    })
}

#[cfg(target_os = "linux")]
fn running_as_root() -> bool {
    // Prefer /proc to avoid a libc dependency in the forbid(unsafe_code) crate.
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                if parts.next() == Some("0") {
                    return true;
                }
                break;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn pasta_available() -> bool {
    PathBuf::from("/usr/bin/pasta").is_file()
        || PathBuf::from("/usr/local/bin/pasta").is_file()
        || which("pasta")
}

#[cfg(target_os = "linux")]
fn which(bin: &str) -> bool {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if PathBuf::from(dir).join(bin).is_file() {
                return true;
            }
        }
    }
    false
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
    if let Some(user) = &opts.user
        && let Ok(uid) = user.parse::<u32>()
    {
        process["user"] = serde_json::json!({ "uid": uid, "gid": uid });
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
        println!("{}", prepared.name);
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

    let finalized = ContainerStore::open(store.root())
        .and_then(|cstore| cstore.load(&prepared.id))
        .and_then(|mut rec| finalize_exit(store.root(), &mut rec, code));
    if let Err(e) = finalized {
        progress(&format!("warning: cleaning up after the container: {e}"));
    }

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

    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| EngineError::Msg(format!("open log: {e}")))?;
    libcrun_sys::dup_to_stdio(log.as_raw_fd())
        .map_err(|e| EngineError::Msg(format!("dup log to stdio: {e}")))?;

    let mut logf = fs::OpenOptions::new().append(true).open(log_path)?;
    let _ = writeln!(logf, "shim start id={id}");

    if let Ok(cstore) = ContainerStore::open(store_root)
        && let Ok(mut rec) = cstore.load(id)
    {
        rec.status = ContainerStatus::Running;
        rec.pid = Some(std::process::id() as i32);
        let _ = cstore.save(&rec);
    }

    let code = ctx
        .run(id, bundle)
        .map_err(|e| EngineError::Runtime(e.to_string()))?;

    let _ = writeln!(logf, "shim exit={code}");
    let store_root = std::path::Path::new(store_root);
    let finalized = ContainerStore::open(store_root)
        .and_then(|cstore| cstore.load(id))
        .and_then(|mut rec| {
            rec.rm = rm;
            finalize_exit(store_root, &mut rec, code)
        });
    if let Err(e) = finalized {
        let _ = writeln!(logf, "shim cleanup failed: {e}");
    }
    Ok(code)
}
