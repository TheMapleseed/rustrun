//! Engine lifecycle helpers: stop / rm / logs / ps.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;

use crate::error::EngineError;
use crate::state::{ContainerRecord, ContainerStatus, ContainerStore};

#[cfg(target_os = "linux")]
use crun_rs::RuntimeContext;

#[cfg(target_os = "linux")]
pub fn stop_container(
    ctx: &RuntimeContext,
    store_root: &Path,
    id_or_name: &str,
    timeout_secs: u64,
) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let mut rec = cstore.load(id_or_name)?;
    if matches!(
        rec.status,
        ContainerStatus::Exited | ContainerStatus::Stopped
    ) {
        return Ok(());
    }
    rec.stopped_by_user = true;
    let _ = cstore.save(&rec);
    let _ = ctx.kill(&rec.id, "TERM");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    while std::time::Instant::now() < deadline {
        if rec
            .pid
            .is_some_and(|p| !Path::new(&format!("/proc/{p}")).exists())
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(updated) = cstore.load(&rec.id) {
            rec = updated;
            if !matches!(rec.status, ContainerStatus::Running) {
                break;
            }
        }
    }
    let _ = ctx.kill(&rec.id, "KILL");
    rec.status = ContainerStatus::Stopped;
    rec.pid = None;
    rec.stopped_by_user = true;
    cstore.save(&rec)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn kill_container(
    ctx: &RuntimeContext,
    store_root: &Path,
    id_or_name: &str,
    signal: &str,
    all: bool,
) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let mut rec = cstore.load(id_or_name)?;
    let oci = if all {
        ctx.killall(&rec.id, signal)
    } else {
        ctx.kill(&rec.id, signal)
    };
    if let Err(e) = oci {
        // Detached containers may not have OCI state yet, or may only expose the
        // shim pid — fall back to signaling the recorded process.
        if let Some(pid) = rec.pid.filter(|p| *p > 1) {
            let sig = normalize_signal(signal);
            let status = Command::new("kill")
                .args(["-s", sig, &pid.to_string()])
                .status()
                .map_err(|e| EngineError::Msg(format!("kill pid {pid}: {e}")))?;
            if !status.success() {
                return Err(EngineError::Runtime(e.to_string()));
            }
        } else {
            return Err(EngineError::Runtime(e.to_string()));
        }
    }
    if signal.eq_ignore_ascii_case("KILL")
        || signal == "9"
        || signal.eq_ignore_ascii_case("SIGKILL")
        || signal.eq_ignore_ascii_case("TERM")
        || signal == "15"
        || signal.eq_ignore_ascii_case("SIGTERM")
    {
        rec.stopped_by_user = true;
        if signal.eq_ignore_ascii_case("KILL")
            || signal == "9"
            || signal.eq_ignore_ascii_case("SIGKILL")
        {
            rec.status = ContainerStatus::Stopped;
            rec.pid = None;
        }
        cstore.save(&rec)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn normalize_signal(signal: &str) -> &str {
    let s = signal.strip_prefix("SIG").unwrap_or(signal);
    if s.chars().all(|c| c.is_ascii_digit()) {
        return signal;
    }
    s
}

/// Host-check stub: lifecycle kill needs the OCI runtime (Linux).
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn kill_container(
    _ctx: &(),
    _store_root: &Path,
    _id_or_name: &str,
    _signal: &str,
    _all: bool,
) -> Result<(), EngineError> {
    Err(EngineError::Msg("kill is Linux-only".into()))
}

pub fn rename_container(
    store_root: &Path,
    id_or_name: &str,
    new_name: &str,
) -> Result<String, EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.rename(id_or_name, new_name)?;
    Ok(rec.name)
}

#[cfg(target_os = "linux")]
pub fn exec_container(
    ctx: &RuntimeContext,
    store_root: &Path,
    id_or_name: &str,
    opts: &crun_rs::ExecOptions,
) -> Result<i32, EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.load(id_or_name)?;
    if !matches!(
        rec.status,
        ContainerStatus::Running | ContainerStatus::Created
    ) {
        return Err(EngineError::Msg(format!(
            "container {} is not running",
            rec.name
        )));
    }
    ctx.exec(&rec.id, opts)
        .map_err(|e| EngineError::Runtime(e.to_string()))
}

/// Host-check stub: lifecycle exec needs the OCI runtime (Linux).
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn exec_container(
    _ctx: &(),
    _store_root: &Path,
    _id_or_name: &str,
    _opts: &(),
) -> Result<i32, EngineError> {
    Err(EngineError::Msg("exec is Linux-only".into()))
}

/// Host-check stub: lifecycle stop needs the OCI runtime (Linux).
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn stop_container(
    _ctx: &(),
    _store_root: &Path,
    _id_or_name: &str,
    _timeout_secs: u64,
) -> Result<(), EngineError> {
    Err(EngineError::Msg("stop is Linux-only".into()))
}

#[cfg(target_os = "linux")]
pub fn remove_container(
    ctx: &RuntimeContext,
    store_root: &Path,
    id_or_name: &str,
    force: bool,
) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.load(id_or_name)?;
    if matches!(rec.status, ContainerStatus::Running) {
        if !force {
            return Err(EngineError::Msg(format!(
                "container {} is running; use -f to force",
                rec.name
            )));
        }
        let _ = stop_container(ctx, store_root, &rec.id, 2);
    }
    let _ = ctx.delete(&rec.id, true);
    let network = teardown_network(store_root, &rec.id);
    if rec.bundle.exists() {
        let _ = fs::remove_dir_all(&rec.bundle);
    }
    cstore.remove(&rec.id)?;
    network
}

/// Host-check stub: force-delete path is Linux-only; still drops store state.
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn remove_container(
    _ctx: &(),
    store_root: &Path,
    id_or_name: &str,
    _force: bool,
) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.load(id_or_name)?;
    cstore.remove(&rec.id)
}

pub fn read_logs(store_root: &Path, id_or_name: &str, follow: bool) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.load(id_or_name)?;
    let mut file = fs::File::open(&rec.log_path)
        .map_err(|e| EngineError::Msg(format!("open log {}: {e}", rec.log_path.display())))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let mut out = std::io::stdout();
    out.write_all(&buf)?;
    out.flush()?;
    if follow {
        loop {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let mut more = Vec::new();
            if file.read_to_end(&mut more).is_ok() && !more.is_empty() {
                out.write_all(&more)?;
                out.flush()?;
            }
            if !matches!(
                cstore
                    .load(&rec.id)
                    .map(|r| r.status)
                    .unwrap_or(ContainerStatus::Exited),
                ContainerStatus::Running
            ) {
                break;
            }
        }
    }
    Ok(())
}

pub fn print_ps(store_root: &Path, all: bool) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let list = cstore.list()?;
    println!(
        "{:<14} {:<20} {:<24} {:<10} NAMES",
        "CONTAINER ID", "IMAGE", "COMMAND", "STATUS"
    );
    for rec in list {
        if !all && !matches!(rec.status, ContainerStatus::Running) {
            continue;
        }
        let short = if rec.id.len() > 12 {
            &rec.id[..12]
        } else {
            &rec.id
        };
        let status = match rec.status {
            ContainerStatus::Running => "Up".to_string(),
            ContainerStatus::Exited => format!("Exited ({})", rec.exit_code.unwrap_or(0)),
            ContainerStatus::Stopped => "Stopped".into(),
            ContainerStatus::Created => "Created".into(),
        };
        println!(
            "{:<14} {:<20} {:<24} {:<10} {}",
            short,
            truncate(&rec.image, 20),
            "-",
            status,
            rec.name
        );
    }
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n.saturating_sub(1)])
    }
}

pub fn inspect_container_json(store_root: &Path, id_or_name: &str) -> Result<String, EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    let rec = cstore.load(id_or_name)?;
    Ok(serde_json::to_string_pretty(&rec)?)
}

/// Release what a container's network setup holds (port rules, address,
/// netns). Safe to repeat.
#[cfg(target_os = "linux")]
fn teardown_network(store_root: &Path, id: &str) -> Result<(), EngineError> {
    rustrun_net::NetworkEngine::open(store_root)?.teardown(id)?;
    Ok(())
}

/// Record that the container exited with `code`, release its network, and
/// restart or remove it as its options say. The network goes first: a
/// restarted container reuses the id and sets its network up again.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn finalize_exit(
    store_root: &Path,
    rec: &mut ContainerRecord,
    code: i32,
) -> Result<(), EngineError> {
    #[cfg(target_os = "linux")]
    let network = teardown_network(store_root, &rec.id);
    #[cfg(not(target_os = "linux"))]
    let network: Result<(), EngineError> = Ok(());

    let cstore = ContainerStore::open(store_root)?;
    rec.status = ContainerStatus::Exited;
    rec.exit_code = Some(code);
    rec.pid = None;
    cstore.save(rec)?;

    if rec.restart_policy.should_restart(code, rec.stopped_by_user)
        && !rec.rm
        && rec.restart_count < 100
    {
        #[cfg(target_os = "linux")]
        {
            schedule_restart(store_root, rec)?;
            return network;
        }
    }

    if rec.rm {
        #[cfg(target_os = "linux")]
        {
            let ctx = RuntimeContext::default();
            let _ = remove_container(&ctx, store_root, &rec.id, true);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cstore.remove(&rec.id);
        }
    }
    network
}

/// Re-spawn detached run with the same engine options (best-effort restart).
#[cfg(target_os = "linux")]
fn schedule_restart(store_root: &Path, rec: &mut ContainerRecord) -> Result<(), EngineError> {
    use crate::state::RestartPolicy;

    rec.restart_count = rec.restart_count.saturating_add(1);
    let cstore = ContainerStore::open(store_root)?;
    cstore.save(rec)?;

    if matches!(rec.restart_policy, RestartPolicy::No) {
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| EngineError::Msg(format!("current_exe: {e}")))?;
    let mut args = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        rec.name.clone(),
        "--restart".into(),
        rec.restart_policy.as_str().into(),
        "--network".into(),
        rec.network.clone(),
    ];
    // Replay concrete `-p` mappings only. `rec.publish` already includes any
    // host ports expanded from a prior `-P`; also passing `-P` would allocate
    // a second set and DNAT-publish duplicates.
    for p in &rec.publish {
        args.push("-p".into());
        args.push(p.clone());
    }
    for v in &rec.volumes {
        args.push("-v".into());
        args.push(v.clone());
    }
    for m in &rec.mounts {
        args.push("--mount".into());
        args.push(m.clone());
    }
    for e in &rec.env {
        args.push("-e".into());
        args.push(e.clone());
    }
    if let Some(w) = &rec.workdir {
        args.push("-w".into());
        args.push(w.clone());
    }
    if let Some(u) = &rec.user {
        args.push("-u".into());
        args.push(u.clone());
    }
    if let Some(ep) = &rec.entrypoint
        && let Some(first) = ep.first()
    {
        args.push("--entrypoint".into());
        args.push(first.clone());
    }
    // Remove old record first so --name can reuse.
    let _ = cstore.remove(&rec.id);
    ctx_delete_best_effort(&rec.id);
    args.push(rec.image.clone());
    args.extend(rec.command.iter().cloned());

    let child = Command::new(exe)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| EngineError::Msg(format!("restart spawn: {e}")))?;
    let _ = child;
    Ok(())
}

#[cfg(target_os = "linux")]
fn ctx_delete_best_effort(id: &str) {
    let ctx = RuntimeContext::default();
    let _ = ctx.delete(id, true);
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn spawn_shim(shim_args: &[String]) -> Result<i32, EngineError> {
    let exe = std::env::current_exe().map_err(|e| EngineError::Msg(format!("current_exe: {e}")))?;
    let child = Command::new(exe)
        .args(shim_args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| EngineError::Msg(format!("spawn shim: {e}")))?;
    Ok(child.id() as i32)
}
