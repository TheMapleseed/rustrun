//! OCI lifecycle hooks (`prestart`, `createRuntime`, …).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::fd::AsRawFd;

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
    opts.open(path).map_err(|e| {
        Error::Message(format!(
            "open `{path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })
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

    // C `execvpe(path, args, …)`: when `args` is set, argv0 is `args[0]`.
    let argv: Vec<&str> = if let Some(ref args) = hook.args
        && !args.is_empty()
    {
        args.iter().map(String::as_str).collect()
    } else {
        vec![path]
    };

    let cwd_s = cwd.map(|p| p.to_string_lossy().into_owned());
    let out_fd = stdout.map(|f| f.as_raw_fd());
    let err_fd = stderr.map(|f| f.as_raw_fd());
    let timeout = hook.timeout.unwrap_or(0).max(0) as u64;
    let env = hook.env.as_deref();

    #[cfg(target_os = "linux")]
    {
        let code = libcrun_sys::run_hook_process(
            path,
            &argv,
            cwd_s.as_deref(),
            env,
            stdin_json.as_bytes(),
            out_fd,
            err_fd,
            timeout,
        )
        .map_err(|e| {
            if e == libcrun_sys::rustix::io::Errno::TIMEDOUT {
                Error::Message(format!("timeout expired for `{path}`"))
            } else {
                Error::Message(format!(
                    "error running {name} hook #{index}: `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            }
        })?;
        if code != 0 {
            return Err(Error::Message(format!(
                "error running {name} hook #{index}: `{path}` (exit code: {code})"
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (argv, cwd_s, out_fd, err_fd, timeout, env);
        Err(Error::Message(format!(
            "error running {name} hook #{index}: `{path}`: hooks require Linux"
        )))
    }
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

fn hooks_for_stage<'a>(hooks: Option<&'a Hooks>, stage: &str) -> Option<&'a [Hook]> {
    hooks.and_then(|h| match stage {
        "prestart" => h.prestart.as_deref(),
        "createRuntime" => h.create_runtime.as_deref(),
        "createContainer" => h.create_container.as_deref(),
        "startContainer" => h.start_container.as_deref(),
        "poststart" => h.poststart.as_deref(),
        "poststop" => h.poststop.as_deref(),
        _ => None,
    })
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
    run_hooks(
        hooks_for_stage(hooks, stage),
        stage,
        keep_going,
        cwd,
        stdin_json,
        out.as_ref(),
        err.as_ref(),
    )
}

/// Like [`run_named_hooks`] with already-opened stdout/stderr FDs.
pub fn run_named_hooks_with_output(
    hooks: Option<&Hooks>,
    stage: &str,
    keep_going: bool,
    cwd: Option<&Path>,
    stdin_json: &str,
    stdout: Option<&File>,
    stderr: Option<&File>,
) -> Result<()> {
    let _ = run_hooks(
        hooks_for_stage(hooks, stage),
        stage,
        keep_going,
        cwd,
        stdin_json,
        stdout,
        stderr,
    )?;
    Ok(())
}

/// Run poststop hooks (keep-going).
///
/// Matches C `libcrun_container_delete` poststop path: per-hook
/// `libcrun_warning` via keep-going, then if any hook exited non-zero
/// `libcrun_error(0, "poststop hook failed with exit code: %d", ret)`.
pub fn run_poststop_hooks(
    hooks: Option<&Hooks>,
    id: &str,
    pid: i64,
    bundle: &str,
    spec: &Spec,
) -> Result<()> {
    let stdin = hook_state_json(spec, id, pid, bundle, "stopped");
    let last = run_named_hooks(
        hooks,
        "poststop",
        true,
        Some(Path::new(bundle)),
        &stdin,
        spec.annotations.as_ref(),
    )?;
    if let Some(code) = last
        && code > 0
    {
        // C `libcrun_error(0, …)` after keep-going do_hooks.
        eprintln!("poststop hook failed with exit code: {code}");
    }
    Ok(())
}
