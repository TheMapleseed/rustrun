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
    cstore.save(&rec)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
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
    let _ = Command::new("ip")
        .args(["netns", "delete", &rustrun_net::netns_name(&rec.id)])
        .output();
    if rec.bundle.exists() {
        let _ = fs::remove_dir_all(&rec.bundle);
    }
    cstore.remove(&rec.id)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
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
        "{:<14} {:<20} {:<24} {:<10} {}",
        "CONTAINER ID", "IMAGE", "COMMAND", "STATUS", "NAMES"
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn finalize_exit(
    store_root: &Path,
    rec: &mut ContainerRecord,
    code: i32,
) -> Result<(), EngineError> {
    let cstore = ContainerStore::open(store_root)?;
    rec.status = ContainerStatus::Exited;
    rec.exit_code = Some(code);
    rec.pid = None;
    cstore.save(rec)?;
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
    Ok(())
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
