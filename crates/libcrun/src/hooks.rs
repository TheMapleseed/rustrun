//! OCI lifecycle hooks (`prestart`, `createRuntime`, …).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde_json::json;

use crate::error::{Error, Result};
use crate::oci_spec::{Hook, Hooks, Spec};

/// Build the OCI state JSON document fed to hooks on stdin.
pub fn hook_state_json(spec: &Spec, id: &str, pid: i64, bundle: &str, status: &str) -> String {
    let root = spec
        .root
        .as_ref()
        .and_then(|r| r.path.as_deref())
        .unwrap_or("");
    let mut doc = json!({
        "ociVersion": "1.0",
        "id": id,
        "pid": pid,
        "root": root,
        "bundle": bundle,
        "status": status,
    });
    if let Some(ref ann) = spec.annotations {
        let mut map = serde_json::Map::new();
        for (k, v) in ann {
            if let Some(val) = v {
                map.insert(k.clone(), json!(val));
            }
        }
        if !map.is_empty() {
            doc["annotations"] = serde_json::Value::Object(map);
        }
    }
    doc.to_string()
}

/// Open hook stdout/stderr from `run.oci.hooks.stdout` / `run.oci.hooks.stderr`.
///
/// Call this before `pivot_root` / `chroot` so host annotation paths stay
/// reachable; keep the FDs for in-container hooks (`createContainer`,
/// `startContainer`).
pub fn open_hooks_output(
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(Option<File>, Option<File>)> {
    let Some(ann) = annotations else {
        return Ok((None, None));
    };
    let out = match ann.get("run.oci.hooks.stdout").and_then(|v| v.as_ref()) {
        Some(path) => Some(open_hook_log(path)?),
        None => None,
    };
    let err = match ann.get("run.oci.hooks.stderr").and_then(|v| v.as_ref()) {
        Some(path) => Some(open_hook_log(path)?),
        None => None,
    };
    Ok((out, err))
}

fn open_hook_log(path: &str) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    opts.mode(0o700);
    opts.open(path)
        .map_err(|e| Error::Message(format!("open `{path}`: {e}")))
}

fn run_one_hook(
    hook: &Hook,
    cwd: Option<&Path>,
    stdin_json: &str,
    name: &str,
    index: usize,
    stdout: Option<&File>,
    stderr: Option<&File>,
) -> Result<()> {
    let path = hook
        .path
        .as_deref()
        .ok_or_else(|| Error::Message(format!("{name} hook #{index}: missing path")))?;
    let mut cmd = Command::new(path);
    if let Some(ref args) = hook.args {
        if args.len() > 1 {
            cmd.args(&args[1..]);
        }
    }
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    if let Some(ref env) = hook.env {
        let mut map = HashMap::new();
        for e in env {
            if let Some((k, v)) = e.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        cmd.env_clear();
        for (k, v) in map {
            cmd.env(k, v);
        }
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(match stdout {
        Some(f) => Stdio::from(
            f.try_clone()
                .map_err(|e| Error::Message(format!("dup hooks stdout: {e}")))?,
        ),
        None => Stdio::inherit(),
    });
    cmd.stderr(match stderr {
        Some(f) => Stdio::from(
            f.try_clone()
                .map_err(|e| Error::Message(format!("dup hooks stderr: {e}")))?,
        ),
        None => Stdio::inherit(),
    });

    let mut child = cmd.spawn().map_err(|e| {
        Error::Message(format!("error running {name} hook #{index}: `{path}`: {e}"))
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_json.as_bytes());
    }

    let timeout = hook.timeout.unwrap_or(0);
    let status = if timeout > 0 {
        let deadline = Instant::now() + Duration::from_secs(timeout as u64);
        loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::Message(format!(
                        "error running {name} hook #{index}: `{path}` (timeout)"
                    )));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    return Err(Error::Message(format!(
                        "error running {name} hook #{index}: `{path}`: {e}"
                    )));
                }
            }
        }
    } else {
        child.wait().map_err(|e| {
            Error::Message(format!("error running {name} hook #{index}: `{path}`: {e}"))
        })?
    };

    if !status.success() {
        return Err(Error::Message(format!(
            "error running {name} hook #{index}: `{path}` (exit code: {})",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

/// Run a hook list. When `keep_going`, log failures but continue (poststop).
///
/// Returns `Ok(Some(exit_code))` when `keep_going` and at least one hook failed
/// with a process exit status (C `do_hooks` last non-zero ret). `Ok(None)` on
/// full success. Hard errors (spawn/timeout) still return `Err` unless
/// `keep_going`, in which case they are logged and skipped.
pub fn run_hooks(
    hooks: Option<&[Hook]>,
    name: &str,
    keep_going: bool,
    cwd: Option<&Path>,
    stdin_json: &str,
    stdout: Option<&File>,
    stderr: Option<&File>,
) -> Result<Option<i32>> {
    let Some(list) = hooks else {
        return Ok(None);
    };
    let mut last_fail: Option<i32> = None;
    for (i, hook) in list.iter().enumerate() {
        match run_one_hook(hook, cwd, stdin_json, name, i, stdout, stderr) {
            Ok(()) => {}
            Err(e) if keep_going => {
                // Match C `libcrun_warning` text for failing hooks.
                eprintln!("{e}");
                if let Some(code) = parse_hook_exit_code(&e.to_string()) {
                    last_fail = Some(code);
                } else {
                    last_fail = last_fail.or(Some(-1));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(last_fail)
}

fn parse_hook_exit_code(msg: &str) -> Option<i32> {
    let marker = "(exit code: ";
    let start = msg.rfind(marker)? + marker.len();
    let end = msg[start..].find(')')? + start;
    msg[start..end].parse().ok()
}

/// Convenience: pick a named stage from `Hooks`.
///
/// When `stdout`/`stderr` are `None`, opens from annotations (host paths —
/// only safe before pivot / from the runtime host).
pub fn run_named_hooks(
    hooks: Option<&Hooks>,
    stage: &str,
    keep_going: bool,
    cwd: Option<&Path>,
    stdin_json: &str,
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<Option<i32>> {
    let (out, err) = open_hooks_output(annotations)?;
    run_named_hooks_with_output(
        hooks,
        stage,
        keep_going,
        cwd,
        stdin_json,
        out.as_ref(),
        err.as_ref(),
    )
}

/// Like [`run_named_hooks`] but with caller-owned output FDs (for post-pivot).
pub fn run_named_hooks_with_output(
    hooks: Option<&Hooks>,
    stage: &str,
    keep_going: bool,
    cwd: Option<&Path>,
    stdin_json: &str,
    stdout: Option<&File>,
    stderr: Option<&File>,
) -> Result<Option<i32>> {
    let Some(h) = hooks else {
        return Ok(None);
    };
    let list = match stage {
        "prestart" => h.prestart.as_deref(),
        "createRuntime" => h.create_runtime.as_deref(),
        "createContainer" => h.create_container.as_deref(),
        "startContainer" => h.start_container.as_deref(),
        "poststart" => h.poststart.as_deref(),
        "poststop" => h.poststop.as_deref(),
        other => {
            return Err(Error::Message(format!("unknown hook stage `{other}`")));
        }
    };
    run_hooks(list, stage, keep_going, cwd, stdin_json, stdout, stderr)
}

/// Run poststop hooks and emit C's summary warning on process exit failures.
pub fn run_poststop_hooks(
    hooks: Option<&Hooks>,
    id: &str,
    pid: i64,
    bundle: &str,
    spec: &Spec,
) -> Result<()> {
    let stdin = hook_state_json(spec, id, pid, bundle, "stopped");
    let (out, err) = open_hooks_output(spec.annotations.as_ref())?;
    match run_named_hooks_with_output(
        hooks,
        "poststop",
        true,
        Some(Path::new(bundle)),
        &stdin,
        out.as_ref(),
        err.as_ref(),
    )? {
        Some(code) if code >= 0 => {
            // Match C `libcrun_error(0, "poststop hook failed with exit code: %d", ret)`.
            eprintln!("poststop hook failed with exit code: {code}");
        }
        Some(_) | None => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_spec::Spec;

    #[test]
    fn state_json_shape() {
        let spec = Spec::default();
        let s = hook_state_json(&spec, "id1", 42, "/bundle", "created");
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["id"], "id1");
        assert_eq!(v["pid"], 42);
        assert_eq!(v["status"], "created");
    }

    #[test]
    fn parse_exit_code() {
        assert_eq!(
            parse_hook_exit_code("error running poststop hook #0: `/bin/false` (exit code: 1)"),
            Some(1)
        );
    }
}
