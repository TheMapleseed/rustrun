//! Product-facing pure Rust **rustrun** CLI (OCI runtime).
//!
//! Also built as `crun` for drop-in OCI compatibility. Point the frozen suite at:
//! `OCI_RUNTIME=$(pwd)/target/debug/rustrun` (or `…/crun`; see harness scripts).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

// C `printf` / `fprintf` ignore write errors (`crun --version > /dev/full`
// exits 0); the std macros panic instead. Shadow them for the whole CLI.
macro_rules! println {
    () => {{ let _ = ::std::io::Write::write_all(&mut ::std::io::stdout(), b"\n"); }};
    ($($arg:tt)*) => {{ let _ = ::std::io::Write::write_fmt(&mut ::std::io::stdout(), format_args!("{}\n", format_args!($($arg)*))); }};
}
macro_rules! print {
    ($($arg:tt)*) => {{ let _ = ::std::io::Write::write_fmt(&mut ::std::io::stdout(), format_args!($($arg)*)); }};
}
macro_rules! eprintln {
    () => {{ let _ = ::std::io::Write::write_all(&mut ::std::io::stderr(), b"\n"); }};
    ($($arg:tt)*) => {{ let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!("{}\n", format_args!($($arg)*))); }};
}

use crun_rs::{
    CheckpointRestoreOptions, ExecOptions, RuntimeContext, oci_spec::Process,
    parse_manage_cgroups_mode, parse_network_lock_method, parse_page_server,
};

#[cfg(feature = "engine")]
mod engine_cli;

#[derive(Debug, Default)]
struct GlobalOpts {
    root: Option<String>,
    no_pivot: bool,
    no_new_keyring: bool,
    systemd_cgroup: bool,
    force_no_cgroup: bool,
    notify_socket: Option<String>,
    debug: bool,
    log: Option<String>,
    log_format: Option<String>,
    /// Global handler from argv0 (`krun` / `crun-wasm`) — C `fill_handler_from_argv0`.
    handler: Option<String>,
}

fn print_usage() {
    // Frozen suite expects Usage on stdout for `crun --help`.
    println!(
        "\
Usage: rustrun [GLOBAL OPTIONS] COMMAND

  (also installed as `crun` for OCI runtime drop-in)

Global options:
  --root DIR              State directory (default: $XDG_RUNTIME_DIR/crun or /run/crun; OCI-compatible)
  --cgroup-manager MGR    cgroupfs | systemd | disabled
  --systemd-cgroup        Use systemd to manage cgroups
  --no-pivot              Use chroot instead of pivot_root
  --no-new-keyring        Do not create a new session keyring
  --notify-socket PATH    Path for systemd-style NOTIFY_SOCKET
  --debug                 Verbose logging
  --log FILE              Log destination
  --log-format FMT        text | json
  --log-level LEVEL       error | warning | debug
  --rootless VALUE        Ignored (runc compatibility)
  --version               Print version and feature tags

Commands:
  features                Print OCI runtime features JSON
  spec [--root]           Print a default config.json
  state ID                Print OCI container state JSON
  list [--format=FMT]     List containers (table|json)
  delete [-f] ID          Delete container state
  kill [-a] ID [SIGNAL]   Signal container
  pause ID                Freeze container cgroup
  resume|unpause ID       Thaw container cgroup
  ps [--format=FMT] ID    List cgroup PIDs
  update [OPTS] ID        Update cgroup resources
  create [OPTS] ID        Create container
  start ID                Start a created container
  run [OPTS] ID           Create and start
  exec [OPTS] ID CMD...   Exec into a running container
  mounts add|remove ID FILE
                          Add or remove mounts in a live container
  checkpoint [OPTS] ID    Checkpoint a running container (CRIU)
  restore [OPTS] ID       Restore a checkpointed container (CRIU)
  version                 Print package version
  help                    Show this help"
    );
    #[cfg(feature = "engine")]
    engine_cli::print_engine_usage_lines();
}

fn feature_tag_line() -> String {
    let mut tags = Vec::new();
    if cfg!(feature = "systemd") {
        tags.push("+SYSTEMD".to_string());
    }
    tags.push("+SELINUX".into());
    tags.push("+APPARMOR".into());
    tags.push("+CAP".into());
    if cfg!(feature = "seccomp") {
        tags.push("+SECCOMP".into());
    }
    if cfg!(feature = "criu") {
        tags.push("+CRIU".into());
    }
    if cfg!(feature = "engine") {
        tags.push("+ENGINE".into());
    }
    tags.push("+JSON_C".into());
    for t in crun_rs::HandlerManager::new().feature_tags() {
        tags.push(format!("+{t}"));
    }
    tags.join(" ")
}

/// C `fill_handler_from_argv0`: `krun` → handler `krun`; `crun-NAME` → `NAME`.
/// `docker` / `podman` argv0 is a CLI alias only (not a handler plugin).
fn handler_from_argv0(argv0: &str) -> Option<String> {
    let base = std::path::Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0);
    if base == "krun" {
        return Some("krun".into());
    }
    if base == "docker" || base == "podman" {
        return None;
    }
    base.strip_prefix("crun-")
        .filter(|rest| !rest.is_empty() && *rest != "docker" && *rest != "podman")
        .map(str::to_string)
}

#[cfg(feature = "engine")]
fn argv0_is_docker_shim(argv0: &str) -> bool {
    let base = std::path::Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0);
    base == "docker" || base == "podman"
}

fn print_version(root: Option<&str>) {
    let store = crun_rs::status::StatusStore::new(root);
    // Product name is rustrun; keep a `crun version` line for the frozen suite
    // and OCI tooling that greps that string.
    println!("rustrun version {}", env!("CARGO_PKG_VERSION"));
    println!("crun version {}", env!("CARGO_PKG_VERSION"));
    println!(
        "commit: {}",
        option_env!("CRUN_GIT_VERSION").unwrap_or("unknown")
    );
    println!("rundir: {}", store.run_dir.display());
    println!("spec: 1.0.0");
    println!("{}", feature_tag_line());
}

fn parse_global(args: &[String]) -> Result<(GlobalOpts, Vec<String>), String> {
    let mut opts = GlobalOpts::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                opts.root = Some(need_value("--root", args, &mut i)?.to_string());
            }
            s if s.starts_with("--root=") => {
                opts.root = Some(s[7..].to_string());
                i += 1;
            }
            "--cgroup-manager" => {
                let v = need_value("--cgroup-manager", args, &mut i)?;
                apply_cgroup_manager(&mut opts, v)?;
            }
            s if s.starts_with("--cgroup-manager=") => {
                apply_cgroup_manager(&mut opts, &s["--cgroup-manager=".len()..])?;
                i += 1;
            }
            "--systemd-cgroup" => {
                opts.force_no_cgroup = false;
                opts.systemd_cgroup = true;
                i += 1;
            }
            "--no-pivot" => {
                opts.no_pivot = true;
                i += 1;
            }
            "--no-new-keyring" => {
                opts.no_new_keyring = true;
                i += 1;
            }
            "--notify-socket" => {
                opts.notify_socket = Some(need_value("--notify-socket", args, &mut i)?.to_string());
            }
            s if s.starts_with("--notify-socket=") => {
                opts.notify_socket = Some(s["--notify-socket=".len()..].to_string());
                i += 1;
            }
            "--debug" => {
                opts.debug = true;
                crun_utils::set_warnings_enabled(true);
                i += 1;
            }
            "--log" => {
                opts.log = Some(need_value("--log", args, &mut i)?.to_string());
            }
            s if s.starts_with("--log=") => {
                opts.log = Some(s[6..].to_string());
                i += 1;
            }
            "--log-format" => {
                opts.log_format = Some(need_value("--log-format", args, &mut i)?.to_string());
            }
            s if s.starts_with("--log-format=") => {
                opts.log_format = Some(s["--log-format=".len()..].to_string());
                i += 1;
            }
            "--log-level" => {
                let v = need_value("--log-level", args, &mut i)?;
                if v == "debug" {
                    opts.debug = true;
                }
                if v == "warning" || v == "debug" {
                    crun_utils::set_warnings_enabled(true);
                }
            }
            s if s.starts_with("--log-level=") => {
                let v = &s["--log-level=".len()..];
                if v == "debug" {
                    opts.debug = true;
                }
                if v == "warning" || v == "debug" {
                    crun_utils::set_warnings_enabled(true);
                }
                i += 1;
            }
            "--rootless" => {
                let _ = need_value("--rootless", args, &mut i)?;
            }
            s if s.starts_with("--rootless=") => {
                i += 1;
            }
            "--version" | "-V" => {
                print_version(opts.root.as_deref());
                std::process::exit(0);
            }
            _ => {
                rest.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    if let Some(ref fmt) = opts.log_format {
        match fmt.as_str() {
            "text" | "json" => {}
            other => {
                return Err(format!("unknown log format `{other}`"));
            }
        }
    }
    if let Some(ref log) = opts.log {
        // C accepts `syslog:…`, `journald:…`, or a filesystem path. Reject
        // unknown `scheme:…` forms (`--log=invalid:/path`).
        if let Some((scheme, _rest)) = log.split_once(':') {
            if scheme.contains('/') {
                // Absolute/relative path that happens to contain `:`.
            } else {
                match scheme {
                    "syslog" | "journald" => {}
                    other => {
                        return Err(format!("unknown log type `{other}`"));
                    }
                }
            }
        }
    }
    let _ = opts.debug;
    Ok((opts, rest))
}

fn need_value<'a>(opt: &str, args: &'a [String], i: &mut usize) -> Result<&'a str, String> {
    if *i + 1 >= args.len() {
        return Err(format!("{opt} needs a value"));
    }
    let v = args[*i + 1].as_str();
    *i += 2;
    Ok(v)
}

fn apply_cgroup_manager(opts: &mut GlobalOpts, value: &str) -> Result<(), String> {
    match value {
        "systemd" => {
            opts.force_no_cgroup = false;
            opts.systemd_cgroup = true;
        }
        "cgroupfs" => {
            opts.force_no_cgroup = false;
            opts.systemd_cgroup = false;
        }
        "disabled" => {
            opts.systemd_cgroup = false;
            opts.force_no_cgroup = true;
        }
        other => {
            return Err(format!(
                "invalid --cgroup-manager value `{other}` (must be `cgroupfs`, `systemd` or `disabled`)"
            ));
        }
    }
    Ok(())
}

/// Socket-activation fds for this process (C `get_listen_fds` / sd_listen_fds).
fn listen_fds_for_self() -> u32 {
    let Ok(fds) = env::var("LISTEN_FDS") else {
        return 0;
    };
    let Ok(pid_s) = env::var("LISTEN_PID") else {
        return 0;
    };
    let Ok(pid) = pid_s.parse::<i32>() else {
        return 0;
    };
    if pid != std::process::id() as i32 {
        return 0;
    }
    fds.parse::<u32>().unwrap_or(0)
}

fn context_from(opts: &GlobalOpts) -> RuntimeContext {
    // C `crun.c`: `libcrun_context_set_notify_socket(con, getenv("NOTIFY_SOCKET"))`
    // when `--notify-socket` is not set.
    let notify_socket = opts
        .notify_socket
        .clone()
        .or_else(|| env::var("NOTIFY_SOCKET").ok().filter(|s| !s.is_empty()));
    let listen_fds = listen_fds_for_self();
    RuntimeContext {
        state_root: opts.root.clone(),
        no_pivot: opts.no_pivot,
        no_new_keyring: opts.no_new_keyring,
        systemd_cgroup: opts.systemd_cgroup,
        force_no_cgroup: opts.force_no_cgroup,
        notify_socket,
        // C `run_create` / `exec.c`: preserve_fds starts as listen_fds, then
        // `--preserve-fds` adds on top (see `apply_create_run` / exec).
        preserve_fds: listen_fds,
        listen_fds,
        handler: opts.handler.clone(),
        ..RuntimeContext::default()
    }
}

fn cmd_features() -> ExitCode {
    let cfg = crun_rs::FeaturesConfig::default();
    match crun_rs::features_json(&cfg) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("crun features: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_spec(args: &[String]) -> ExitCode {
    // C `crun spec`: write `config.json` in cwd (unless -f). `--rootless`
    // produces a rootless spec; `--root` is the inverse alias we also accept.
    let rootless = args.iter().any(|a| a == "--rootless");
    let root = args.iter().any(|a| a == "--root") || !rootless;
    let unified = cfg!(target_os = "linux");
    let json = crun_rs::default_spec_json(root && !rootless, unified);
    let path = args
        .windows(2)
        .find(|w| w[0] == "-f" || w[0] == "--file")
        .map(|w| w[1].as_str())
        .unwrap_or("config.json");
    if path == "-" {
        print!("{json}");
        return ExitCode::SUCCESS;
    }
    if std::path::Path::new(path).exists() {
        eprintln!("crun spec: `{path}` already exists");
        return ExitCode::from(1);
    }
    match std::fs::write(path, json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun spec: cannot write `{path}`: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_state(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let Some(id) = args.first() else {
        eprintln!("crun state: missing container id");
        return ExitCode::from(1);
    };
    match ctx.state_json_string(id) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("crun state: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_list(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let mut format = "table";
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                if i + 1 < args.len() {
                    format = args[i + 1].as_str();
                    i += 2;
                } else {
                    eprintln!("crun list: --format needs a value");
                    return ExitCode::from(1);
                }
            }
            s if s.starts_with("--format=") => {
                format = &s[9..];
                i += 1;
            }
            "-q" | "--quiet" => {
                quiet = true;
                i += 1;
            }
            other => {
                eprintln!("crun list: unknown argument `{other}`");
                return ExitCode::from(1);
            }
        }
    }

    if quiet {
        return match ctx.list_rows() {
            Ok(rows) => {
                for row in rows {
                    println!("{}", row.id);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("crun list: {e}");
                ExitCode::from(1)
            }
        };
    }

    match format {
        "json" => match ctx.list_json_string() {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("crun list: {e}");
                ExitCode::from(1)
            }
        },
        "table" => match ctx.list_rows() {
            Ok(rows) => {
                println!(
                    "{:<36} {:<8} {:<10} {:<30} {:<20} OWNER",
                    "NAME", "PID", "STATUS", "BUNDLE", "CREATED"
                );
                for row in rows {
                    println!(
                        "{:<36} {:<8} {:<10} {:<30} {:<20} {}",
                        row.id, row.pid, row.status, row.bundle, row.created, row.owner
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("crun list: {e}");
                ExitCode::from(1)
            }
        },
        other => {
            eprintln!("crun list: invalid format `{other}` (use table or json)");
            ExitCode::from(1)
        }
    }
}

fn cmd_delete(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!("Usage: crun [OPTION...] delete CONTAINER");
        println!();
        println!("Delete a container and its state");
        return ExitCode::SUCCESS;
    }
    let mut force = false;
    let mut regex = false;
    let mut id = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--force" => force = true,
            "-r" | "--regex" => regex = true,
            s if !s.starts_with('-') && id.is_none() => id = Some(s.to_string()),
            other => {
                eprintln!("crun delete: unknown argument `{other}`");
                return ExitCode::from(1);
            }
        }
        i += 1;
    }
    let Some(id) = id else {
        eprintln!("crun delete: missing container id");
        return ExitCode::from(1);
    };
    if regex {
        let re = match regex::Regex::new(&id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("crun delete: invalid regular expression {id}: {e}");
                return ExitCode::from(1);
            }
        };
        let rows = match ctx.list_rows() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("crun delete: {e}");
                return ExitCode::from(1);
            }
        };
        for row in rows {
            if re.is_match(&row.id)
                && let Err(e) = ctx.delete(&row.id, force)
            {
                eprintln!("crun delete: {e}");
            }
        }
        return ExitCode::SUCCESS;
    }
    match ctx.delete(&id, force) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun delete: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_kill(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let mut all = false;
    let mut id = None;
    let mut signal = "SIGTERM";
    for a in args {
        match a.as_str() {
            "-a" | "--all" => all = true,
            s if !s.starts_with('-') && id.is_none() => id = Some(s),
            s if !s.starts_with('-') && id.is_some() => signal = s,
            other => {
                eprintln!("crun kill: unknown argument `{other}`");
                return ExitCode::from(1);
            }
        }
    }
    let Some(id) = id else {
        eprintln!("crun kill: missing container id");
        return ExitCode::from(1);
    };
    let result = if all {
        ctx.killall(id, signal)
    } else {
        ctx.kill(id, signal)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun kill: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_pause(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let Some(id) = args.first() else {
        eprintln!("crun pause: missing container id");
        return ExitCode::from(1);
    };
    match ctx.pause(id) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun pause: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_resume(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let Some(id) = args.first() else {
        eprintln!("crun resume: missing container id");
        return ExitCode::from(1);
    };
    match ctx.resume(id) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun resume: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_ps(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let mut format = "table";
    let mut id = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                if i + 1 < args.len() {
                    format = args[i + 1].as_str();
                    i += 2;
                } else {
                    eprintln!("crun ps: --format needs a value");
                    return ExitCode::from(1);
                }
            }
            s if s.starts_with("--format=") => {
                format = &s[9..];
                i += 1;
            }
            s if !s.starts_with('-') && id.is_none() => {
                id = Some(s);
                i += 1;
            }
            other => {
                eprintln!("crun ps: unknown argument `{other}`");
                return ExitCode::from(1);
            }
        }
    }
    let Some(id) = id else {
        eprintln!("crun ps: missing container id");
        return ExitCode::from(1);
    };
    let pids = match ctx.read_pids(id, true) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("crun ps: {e}");
            return ExitCode::from(1);
        }
    };
    match format {
        "json" => {
            println!("[");
            for (i, pid) in pids.iter().enumerate() {
                let comma = if i + 1 < pids.len() { "," } else { "" };
                println!("  {pid}{comma}");
            }
            println!("]");
            ExitCode::SUCCESS
        }
        "table" => {
            println!("PID");
            for pid in pids {
                println!("{pid}");
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("crun ps: invalid format `{other}` (use table or json)");
            ExitCode::from(1)
        }
    }
}

fn parse_memory_size(opt: &str, value: &str) -> Result<String, String> {
    if value == "-1" {
        return Ok(value.to_string());
    }
    let mut chars = value.chars().peekable();
    let mut num = String::new();
    if chars.peek() == Some(&'.') {
        num.push('0');
    }
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            chars.next();
        } else {
            break;
        }
    }
    if num.is_empty() || num == "." {
        return Err(format!("invalid value for --{opt}: `{value}`"));
    }
    let size: f64 = num
        .parse()
        .map_err(|_| format!("invalid value for --{opt}: `{value}`"))?;
    if size < 0.0 {
        return Err(format!("invalid value for --{opt}: `{value}`"));
    }
    let mut suffix: String = chars.collect();
    if suffix.starts_with(' ') {
        suffix = suffix.trim_start().to_string();
    }
    let mul: f64 = if suffix.is_empty() {
        1.0
    } else {
        let lower = suffix.to_ascii_lowercase();
        let (unit, rest) = lower.split_at(1);
        if !rest.is_empty() && rest != "b" && rest != "ib" {
            return Err(format!("invalid value for --{opt}: `{value}`"));
        }
        match unit {
            "b" => 1.0,
            "k" => 1024.0,
            "m" => 1024.0 * 1024.0,
            "g" => 1024.0 * 1024.0 * 1024.0,
            "t" => 1024.0_f64.powi(4),
            "p" => 1024.0_f64.powi(5),
            _ => return Err(format!("invalid value for --{opt}: `{value}`")),
        }
    };
    let bytes = size * mul;
    if bytes >= 9_223_372_036_854_775_808.0 {
        return Err(format!("invalid value for --{opt}: `{value}`"));
    }
    Ok(format!("{}", bytes as i64))
}

fn check_integer(opt: &str, value: &str) -> Result<String, String> {
    if value.parse::<i64>().is_err() {
        return Err(format!("invalid value for --{opt}: `{value}`"));
    }
    Ok(value.to_string())
}

fn cmd_update(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let mut values: Vec<(String, String, bool, String)> = Vec::new();
    let mut id = None;
    let mut resources_owned: Option<String> = None;
    let mut l3_cache_schema: Option<String> = None;
    let mut mem_bw_schema: Option<String> = None;
    let mut i = 0;

    while i < args.len() {
        let a = args[i].as_str();
        let need = |i: usize| -> Option<&str> { args.get(i + 1).map(String::as_str) };
        let push =
            |section: &str, name: &str, numeric: bool, value: String, values: &mut Vec<_>| {
                values.push((section.into(), name.into(), numeric, value));
            };
        match a {
            "-r" | "--resources" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --resources needs a value");
                    return ExitCode::from(1);
                };
                resources_owned = Some(v.to_string());
                i += 2;
            }
            s if s.starts_with("--resources=") => {
                resources_owned = Some(s["--resources=".len()..].to_string());
                i += 1;
            }
            "--blkio-weight" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --blkio-weight needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("blkio-weight", v) {
                    Ok(v) => push("blockIO", "weight", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-period" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-period needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-period", v) {
                    Ok(v) => push("cpu", "period", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-quota" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-quota needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-quota", v) {
                    Ok(v) => push("cpu", "quota", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-share" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-share needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-share", v) {
                    Ok(v) => push("cpu", "shares", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-burst" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-burst needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-burst", v) {
                    Ok(v) => push("cpu", "burst", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-rt-period" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-rt-period needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-rt-period", v) {
                    Ok(v) => push("cpu", "realtimePeriod", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-rt-runtime" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-rt-runtime needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-rt-runtime", v) {
                    Ok(v) => push("cpu", "realtimeRuntime", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpu-idle" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpu-idle needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("cpu-idle", v) {
                    Ok(v) => push("cpu", "idle", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--cpuset-cpus" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpuset-cpus needs a value");
                    return ExitCode::from(1);
                };
                push("cpu", "cpus", false, v.to_string(), &mut values);
                i += 2;
            }
            "--cpuset-mems" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --cpuset-mems needs a value");
                    return ExitCode::from(1);
                };
                push("cpu", "mems", false, v.to_string(), &mut values);
                i += 2;
            }
            "--kernel-memory" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --kernel-memory needs a value");
                    return ExitCode::from(1);
                };
                match parse_memory_size("kernel-memory", v) {
                    Ok(v) => push("memory", "kernel", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--kernel-memory-tcp" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --kernel-memory-tcp needs a value");
                    return ExitCode::from(1);
                };
                match parse_memory_size("kernel-memory-tcp", v) {
                    Ok(v) => push("memory", "kernelTCP", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--memory" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --memory needs a value");
                    return ExitCode::from(1);
                };
                match parse_memory_size("memory", v) {
                    Ok(v) => push("memory", "limit", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--memory-reservation" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --memory-reservation needs a value");
                    return ExitCode::from(1);
                };
                match parse_memory_size("memory-reservation", v) {
                    Ok(v) => push("memory", "reservation", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--memory-swap" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --memory-swap needs a value");
                    return ExitCode::from(1);
                };
                match parse_memory_size("memory-swap", v) {
                    Ok(v) => push("memory", "swap", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--pids-limit" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --pids-limit needs a value");
                    return ExitCode::from(1);
                };
                match check_integer("pids-limit", v) {
                    Ok(v) => push("pids", "limit", true, v, &mut values),
                    Err(e) => {
                        eprintln!("crun update: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--l3-cache-schema" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --l3-cache-schema needs a value");
                    return ExitCode::from(1);
                };
                l3_cache_schema = Some(v.to_string());
                i += 2;
            }
            "--mem-bw-schema" => {
                let Some(v) = need(i) else {
                    eprintln!("crun update: --mem-bw-schema needs a value");
                    return ExitCode::from(1);
                };
                mem_bw_schema = Some(v.to_string());
                i += 2;
            }
            s if !s.starts_with('-') && id.is_none() => {
                id = Some(s);
                i += 1;
            }
            other => {
                eprintln!("crun update: unknown argument `{other}`");
                return ExitCode::from(1);
            }
        }
    }

    let Some(id) = id else {
        eprintln!("crun update: missing container id");
        return ExitCode::from(1);
    };

    let has_swap = values
        .iter()
        .any(|(s, n, _, _)| s == "memory" && n == "swap");
    let unlimited_memory = values
        .iter()
        .any(|(s, n, _, v)| s == "memory" && n == "limit" && v == "-1");
    if unlimited_memory && !has_swap {
        values.push(("memory".into(), "swap".into(), true, "-1".into()));
    }

    let result = if let Some(ref file) = resources_owned {
        ctx.update_from_file(id, file)
    } else {
        ctx.update_from_values(id, &values)
    };
    if let Err(e) = result {
        eprintln!("crun update: {e}");
        return ExitCode::from(1);
    }
    if l3_cache_schema.is_some() || mem_bw_schema.is_some() {
        // C `crun update` only forwards `--l3-cache-schema` / `--mem-bw-schema`
        // (no CLI flag for `schemata`; API callers can pass it via libcrun).
        if let Err(e) = ctx.update_intel_rdt(
            id,
            l3_cache_schema.as_deref(),
            mem_bw_schema.as_deref(),
            None,
        ) {
            eprintln!("crun update: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[derive(Debug, Default)]
struct CreateRunOpts {
    bundle: Option<String>,
    config: Option<String>,
    detach: bool,
    keep: bool,
    pid_file: Option<String>,
    preserve_fds: Option<u32>,
    console_socket: Option<String>,
    no_pivot: bool,
    no_new_keyring: bool,
    id: Option<String>,
}

fn parse_create_run_args(
    args: &[String],
    allow_detach_keep: bool,
) -> Result<CreateRunOpts, String> {
    let mut opts = CreateRunOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-b" | "--bundle" => {
                opts.bundle = Some(need_value("--bundle", args, &mut i)?.to_string());
            }
            s if s.starts_with("--bundle=") => {
                opts.bundle = Some(s[9..].to_string());
                i += 1;
            }
            "-f" | "--config" => {
                opts.config = Some(need_value("--config", args, &mut i)?.to_string());
            }
            s if s.starts_with("--config=") => {
                opts.config = Some(s["--config=".len()..].to_string());
                i += 1;
            }
            "-d" | "--detach" if allow_detach_keep => {
                opts.detach = true;
                i += 1;
            }
            "--keep" if allow_detach_keep => {
                opts.keep = true;
                i += 1;
            }
            "--pid-file" => {
                opts.pid_file = Some(need_value("--pid-file", args, &mut i)?.to_string());
            }
            s if s.starts_with("--pid-file=") => {
                opts.pid_file = Some(s["--pid-file=".len()..].to_string());
                i += 1;
            }
            "--preserve-fds" => {
                let v = need_value("--preserve-fds", args, &mut i)?;
                opts.preserve_fds = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --preserve-fds value `{v}`"))?,
                );
            }
            s if s.starts_with("--preserve-fds=") => {
                let v = &s["--preserve-fds=".len()..];
                opts.preserve_fds = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --preserve-fds value `{v}`"))?,
                );
                i += 1;
            }
            "--console-socket" => {
                opts.console_socket =
                    Some(need_value("--console-socket", args, &mut i)?.to_string());
            }
            s if s.starts_with("--console-socket=") => {
                opts.console_socket = Some(s["--console-socket=".len()..].to_string());
                i += 1;
            }
            "--no-pivot" => {
                opts.no_pivot = true;
                i += 1;
            }
            "--no-new-keyring" => {
                opts.no_new_keyring = true;
                i += 1;
            }
            "--no-subreaper" => {
                // Ignored for runc compatibility.
                i += 1;
            }
            s if !s.starts_with('-') && opts.id.is_none() => {
                opts.id = Some(s.to_string());
                i += 1;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(opts)
}

fn apply_create_run(ctx: &mut RuntimeContext, opts: &CreateRunOpts) {
    if let Some(ref c) = opts.config {
        ctx.config = c.clone();
    }
    ctx.detach = opts.detach;
    ctx.keep = opts.keep;
    if let Some(ref p) = opts.pid_file {
        ctx.pid_file = Some(p.clone());
    }
    if let Some(n) = opts.preserve_fds {
        // C: CLI `--preserve-fds` plus socket-activation listen_fds.
        ctx.preserve_fds = n.saturating_add(ctx.listen_fds);
    }
    if let Some(ref s) = opts.console_socket {
        ctx.console_socket = Some(s.clone());
    }
    if opts.no_pivot {
        ctx.no_pivot = true;
    }
    if opts.no_new_keyring {
        ctx.no_new_keyring = true;
    }
}

fn cmd_create(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let opts = match parse_create_run_args(args, false) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("crun create: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(ref id) = opts.id else {
        eprintln!("crun create: missing container id");
        return ExitCode::from(1);
    };
    apply_create_run(ctx, &opts);
    let bundle_path = RuntimeContext::resolve_bundle(opts.bundle.as_deref());
    match ctx.create(id, &bundle_path.to_string_lossy()) {
        Ok(_created) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun create: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_start(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        // Match C argp help text expected by the frozen suite.
        println!("Usage: crun [OPTION...] start CONTAINER");
        println!();
        println!("Start a container in the `created` state");
        return ExitCode::SUCCESS;
    }
    let Some(id) = args.first() else {
        eprintln!("crun start: missing container id");
        return ExitCode::from(1);
    };
    match ctx.start(id) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun start: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_run(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let opts = match parse_create_run_args(args, true) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("crun run: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(ref id) = opts.id else {
        eprintln!("crun run: missing container id");
        return ExitCode::from(1);
    };
    apply_create_run(ctx, &opts);
    let bundle_path = RuntimeContext::resolve_bundle(opts.bundle.as_deref());
    match ctx.run(id, &bundle_path.to_string_lossy()) {
        Ok(code) if code < 0 => ExitCode::from(1),
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(e) => {
            eprintln!("crun run: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_exec(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!("Usage: crun [OPTION...] exec CONTAINER cmd");
        println!();
        println!("Exec a command in a running container");
        return ExitCode::SUCCESS;
    }
    let mut opts = ExecOptions::default();
    let mut id = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--process" => match need_value("--process", args, &mut i) {
                Ok(v) => opts.process_file = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            s if s.starts_with("--process=") => {
                opts.process_file = Some(s["--process=".len()..].to_string());
                i += 1;
            }
            "-d" | "--detach" => {
                ctx.detach = true;
                i += 1;
            }
            "-t" | "--tty" => {
                opts.tty = true;
                i += 1;
            }
            "--cwd" => match need_value("--cwd", args, &mut i) {
                Ok(v) => opts.cwd = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "-u" | "--user" => match need_value("--user", args, &mut i) {
                Ok(v) => {
                    let mut parts = v.splitn(2, ':');
                    let uid: u32 = match parts.next().unwrap_or("").parse() {
                        Ok(u) => u,
                        Err(_) => {
                            eprintln!("crun exec: invalid --user `{v}`");
                            return ExitCode::from(255);
                        }
                    };
                    let gid = match parts.next() {
                        Some(g) => match g.parse() {
                            Ok(g) => Some(g),
                            Err(_) => {
                                eprintln!("crun exec: invalid --user `{v}`");
                                return ExitCode::from(255);
                            }
                        },
                        None => None,
                    };
                    opts.user = Some((uid, gid));
                }
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "-e" | "--env" => match need_value("--env", args, &mut i) {
                Ok(v) => opts.env.push(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "-c" | "--cap" => match need_value("--cap", args, &mut i) {
                Ok(v) => opts.caps.push(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--pid-file" => match need_value("--pid-file", args, &mut i) {
                Ok(v) => ctx.pid_file = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--preserve-fds" => match need_value("--preserve-fds", args, &mut i) {
                Ok(v) => match v.parse::<u32>() {
                    // C `exec.c`: preserve_fds = CLI N + listen_fds.
                    Ok(n) => ctx.preserve_fds = n.saturating_add(ctx.listen_fds),
                    Err(_) => {
                        eprintln!("crun exec: invalid --preserve-fds `{v}`");
                        return ExitCode::from(255);
                    }
                },
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--console-socket" => match need_value("--console-socket", args, &mut i) {
                Ok(v) => ctx.console_socket = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--no-new-privs" => {
                opts.no_new_privs = true;
                i += 1;
            }
            "--cgroup" => match need_value("--cgroup", args, &mut i) {
                Ok(v) => opts.cgroup = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            s if s.starts_with("--cgroup=") => {
                opts.cgroup = Some(s["--cgroup=".len()..].to_string());
                i += 1;
            }
            "--process-label" => match need_value("--process-label", args, &mut i) {
                Ok(v) => opts.process_label = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--apparmor" => match need_value("--apparmor", args, &mut i) {
                Ok(v) => opts.apparmor = Some(v.to_string()),
                Err(e) => {
                    eprintln!("crun exec: {e}");
                    return ExitCode::from(255);
                }
            },
            "--" => {
                i += 1;
                cmd_args.extend_from_slice(&args[i..]);
                break;
            }
            s if !s.starts_with('-') && id.is_none() => {
                id = Some(s.to_string());
                i += 1;
            }
            s if !s.starts_with('-') && id.is_some() => {
                cmd_args.extend_from_slice(&args[i..]);
                break;
            }
            other => {
                eprintln!("crun exec: unknown argument `{other}`");
                return ExitCode::from(255);
            }
        }
    }
    let Some(id) = id else {
        eprintln!("crun exec: missing container id");
        return ExitCode::from(255);
    };
    if opts.process_file.is_none() {
        if cmd_args.is_empty() {
            eprintln!("crun exec: missing command");
            return ExitCode::from(255);
        }
        // C sets merge_env when building process JSON from CLI args.
        opts.merge_env = true;
        opts.process = Some(Process {
            args: Some(cmd_args),
            cwd: opts.cwd.clone().or_else(|| Some("/".into())),
            ..Process::default()
        });
    }
    match ctx.exec(&id, &opts) {
        Ok(code) if code < 0 => ExitCode::from(1),
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(e) => {
            // C COMMAND_EXEC: `libcrun_error` + `exit(EXIT_EXEC_FAILURE)`.
            // JSON `--log` lets podman remap chdir/find_executable to 126/127.
            crun_utils::log_error(&e.to_string());
            ExitCode::from(255)
        }
    }
}

fn cmd_mounts(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!("Usage: crun [OPTION...] mounts [add|remove] CONTAINER FILE");
        println!();
        println!();
        return ExitCode::SUCCESS;
    }
    // mounts [add|remove] CONTAINER FILE
    if args.len() != 3 {
        eprintln!("crun mounts: usage: mounts [add|remove] CONTAINER FILE");
        return ExitCode::from(255);
    }
    let action = args[0].as_str();
    let id = args[1].as_str();
    let file = args[2].as_str();
    let result = match action {
        "add" => ctx.mounts_add(id, file),
        "remove" => ctx.mounts_remove(id, file),
        other => {
            eprintln!("crun mounts: unknown command `{other}`");
            return ExitCode::from(255);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun mounts: {e}");
            ExitCode::from(255)
        }
    }
}

fn cmd_version(root: Option<&str>) -> ExitCode {
    print_version(root);
    ExitCode::SUCCESS
}

fn print_checkpoint_help() {
    println!(
        "\
Usage: crun [OPTION...] checkpoint CONTAINER

      --image-path=DIR           path for saving criu image files
      --work-path=DIR            path for saving work files and logs
      --leave-running            leave the process running after checkpointing
      --tcp-established          allow open tcp connections
      --ext-unix-sk              allow external unix sockets
      --shell-job                allow shell jobs
      --file-locks               allow file locks
      --network-lock=METHOD      set network lock method
      --parent-path=DIR          path for previous criu image files in pre-dump
      --pre-dump                 dump container's memory information only, leave the container running after this
      --manage-cgroups-mode=MODE cgroups mode: 'soft' (default), 'ignore', 'full' and 'strict'
      --lazy-pages               use userfaultfd to lazily restore memory pages
      --page-server=ADDRESS:PORT address and port of the page server
      --status-fd=FD             criu writes \\0 to this FD once lazy-pages is ready"
    );
}

fn print_restore_help() {
    println!(
        "\
Usage: crun [OPTION...] restore CONTAINER

  -b, --bundle=DIR               container bundle (default \".\")
      --image-path=DIR           path for saving criu image files
      --work-path=DIR            path for saving work files and logs
      --tcp-established          allow open tcp connections
      --tcp-close                allow closed tcp connections
      --ext-unix-sk              allow external unix sockets
      --shell-job                allow shell jobs
  -d, --detach                   detach from the container's process
      --pid-file=FILE            where to write the PID of the container
      --console-socket=SOCKET    path to a socket that will receive the ptmx end of the tty
      --file-locks               allow file locks
      --manage-cgroups-mode=MODE cgroups mode: 'soft' (default), 'ignore', 'full' and 'strict'
      --network-lock=METHOD      set network lock method
      --lsm-profile=VALUE        Specify an LSM profile to be used during restore in the form of TYPE:NAME
      --lsm-mount-context=VALUE  Specify an LSM mount context to be used during restore
      --no-new-keyring           keep the same session key
      --lazy-pages               use userfaultfd to lazily restore memory pages"
    );
}

fn parse_checkpoint_args(args: &[String]) -> Result<(CheckpointRestoreOptions, String), String> {
    let mut opts = CheckpointRestoreOptions::default();
    let mut id = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--help" | "-h" => return Err("__HELP__".into()),
            "--image-path" => {
                opts.image_path = Some(need_value("--image-path", args, &mut i)?.into());
            }
            s if s.starts_with("--image-path=") => {
                opts.image_path = Some(s["--image-path=".len()..].into());
                i += 1;
            }
            "--work-path" => {
                opts.work_path = Some(need_value("--work-path", args, &mut i)?.into());
            }
            s if s.starts_with("--work-path=") => {
                opts.work_path = Some(s["--work-path=".len()..].into());
                i += 1;
            }
            "--parent-path" => {
                opts.parent_path = Some(need_value("--parent-path", args, &mut i)?.into());
            }
            s if s.starts_with("--parent-path=") => {
                opts.parent_path = Some(s["--parent-path=".len()..].into());
                i += 1;
            }
            "--pre-dump" => {
                opts.pre_dump = true;
                i += 1;
            }
            "--leave-running" => {
                opts.leave_running = true;
                i += 1;
            }
            "--tcp-established" => {
                opts.tcp_established = true;
                i += 1;
            }
            "--ext-unix-sk" => {
                opts.ext_unix_sk = true;
                i += 1;
            }
            "--shell-job" => {
                opts.shell_job = true;
                i += 1;
            }
            "--file-locks" => {
                opts.file_locks = true;
                i += 1;
            }
            "--lazy-pages" => {
                opts.lazy_pages = true;
                i += 1;
            }
            "--manage-cgroups-mode" => {
                let v = need_value("--manage-cgroups-mode", args, &mut i)?;
                opts.manage_cgroups_mode =
                    Some(parse_manage_cgroups_mode(v).map_err(|e| e.to_string())?);
            }
            s if s.starts_with("--manage-cgroups-mode=") => {
                opts.manage_cgroups_mode = Some(
                    parse_manage_cgroups_mode(&s["--manage-cgroups-mode=".len()..])
                        .map_err(|e| e.to_string())?,
                );
                i += 1;
            }
            "--network-lock" => {
                let v = need_value("--network-lock", args, &mut i)?;
                opts.network_lock_method =
                    parse_network_lock_method(v).map_err(|e| e.to_string())?;
            }
            s if s.starts_with("--network-lock=") => {
                opts.network_lock_method = parse_network_lock_method(&s["--network-lock=".len()..])
                    .map_err(|e| e.to_string())?;
                i += 1;
            }
            "--page-server" => {
                let v = need_value("--page-server", args, &mut i)?;
                let (addr, port) = parse_page_server(v).map_err(|e| e.to_string())?;
                opts.page_server_address = Some(addr);
                opts.page_server_port = Some(port);
            }
            s if s.starts_with("--page-server=") => {
                let (addr, port) =
                    parse_page_server(&s["--page-server=".len()..]).map_err(|e| e.to_string())?;
                opts.page_server_address = Some(addr);
                opts.page_server_port = Some(port);
                i += 1;
            }
            "--status-fd" => {
                let v = need_value("--status-fd", args, &mut i)?;
                let fd: i32 = v
                    .parse()
                    .map_err(|_| "invalid status fd specified".to_string())?;
                if fd <= 0 {
                    return Err("invalid status fd specified".into());
                }
                opts.status_fd = Some(fd);
            }
            s if s.starts_with("--status-fd=") => {
                let fd: i32 = s["--status-fd=".len()..]
                    .parse()
                    .map_err(|_| "invalid status fd specified".to_string())?;
                if fd <= 0 {
                    return Err("invalid status fd specified".into());
                }
                opts.status_fd = Some(fd);
                i += 1;
            }
            s if !s.starts_with('-') && id.is_none() => {
                id = Some(s.to_string());
                i += 1;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let id = id.ok_or_else(|| "please specify a ID for the container".to_string())?;
    Ok((opts, id))
}

struct RestoreCli {
    opts: CheckpointRestoreOptions,
    id: String,
    bundle: Option<String>,
    pid_file: Option<String>,
    no_new_keyring: bool,
}

fn parse_restore_args(args: &[String]) -> Result<RestoreCli, String> {
    let mut opts = CheckpointRestoreOptions::default();
    let mut id = None;
    let mut bundle = None;
    let mut pid_file = None;
    let mut no_new_keyring = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--help" | "-h" => return Err("__HELP__".into()),
            "-b" | "--bundle" => {
                bundle = Some(need_value("--bundle", args, &mut i)?.to_string());
            }
            s if s.starts_with("--bundle=") => {
                bundle = Some(s["--bundle=".len()..].to_string());
                i += 1;
            }
            "--image-path" => {
                opts.image_path = Some(need_value("--image-path", args, &mut i)?.into());
            }
            s if s.starts_with("--image-path=") => {
                opts.image_path = Some(s["--image-path=".len()..].into());
                i += 1;
            }
            "--work-path" => {
                opts.work_path = Some(need_value("--work-path", args, &mut i)?.into());
            }
            s if s.starts_with("--work-path=") => {
                opts.work_path = Some(s["--work-path=".len()..].into());
                i += 1;
            }
            "--tcp-established" => {
                opts.tcp_established = true;
                i += 1;
            }
            "--tcp-close" => {
                opts.tcp_close = true;
                i += 1;
            }
            "--ext-unix-sk" => {
                opts.ext_unix_sk = true;
                i += 1;
            }
            "--shell-job" => {
                opts.shell_job = true;
                i += 1;
            }
            "--file-locks" => {
                opts.file_locks = true;
                i += 1;
            }
            "-d" | "--detach" => {
                opts.detach = true;
                i += 1;
            }
            "--lazy-pages" => {
                opts.lazy_pages = true;
                i += 1;
            }
            "--pid-file" => {
                pid_file = Some(need_value("--pid-file", args, &mut i)?.to_string());
            }
            s if s.starts_with("--pid-file=") => {
                pid_file = Some(s["--pid-file=".len()..].to_string());
                i += 1;
            }
            "--console-socket" => {
                opts.console_socket = Some(need_value("--console-socket", args, &mut i)?.into());
            }
            s if s.starts_with("--console-socket=") => {
                opts.console_socket = Some(s["--console-socket=".len()..].into());
                i += 1;
            }
            "--manage-cgroups-mode" => {
                let v = need_value("--manage-cgroups-mode", args, &mut i)?;
                opts.manage_cgroups_mode =
                    Some(parse_manage_cgroups_mode(v).map_err(|e| e.to_string())?);
            }
            s if s.starts_with("--manage-cgroups-mode=") => {
                opts.manage_cgroups_mode = Some(
                    parse_manage_cgroups_mode(&s["--manage-cgroups-mode=".len()..])
                        .map_err(|e| e.to_string())?,
                );
                i += 1;
            }
            "--network-lock" => {
                let v = need_value("--network-lock", args, &mut i)?;
                opts.network_lock_method =
                    parse_network_lock_method(v).map_err(|e| e.to_string())?;
            }
            s if s.starts_with("--network-lock=") => {
                opts.network_lock_method = parse_network_lock_method(&s["--network-lock=".len()..])
                    .map_err(|e| e.to_string())?;
                i += 1;
            }
            "--lsm-profile" => {
                opts.lsm_profile = Some(need_value("--lsm-profile", args, &mut i)?.to_string());
            }
            s if s.starts_with("--lsm-profile=") => {
                opts.lsm_profile = Some(s["--lsm-profile=".len()..].to_string());
                i += 1;
            }
            "--lsm-mount-context" => {
                opts.lsm_mount_context =
                    Some(need_value("--lsm-mount-context", args, &mut i)?.to_string());
            }
            s if s.starts_with("--lsm-mount-context=") => {
                opts.lsm_mount_context = Some(s["--lsm-mount-context=".len()..].to_string());
                i += 1;
            }
            "--no-new-keyring" => {
                no_new_keyring = true;
                i += 1;
            }
            s if !s.starts_with('-') && id.is_none() => {
                id = Some(s.to_string());
                i += 1;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let id = id.ok_or_else(|| "please specify a ID for the container".to_string())?;
    Ok(RestoreCli {
        opts,
        id,
        bundle,
        pid_file,
        no_new_keyring,
    })
}

fn cmd_checkpoint(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_checkpoint_help();
        return ExitCode::SUCCESS;
    }
    let (opts, id) = match parse_checkpoint_args(args) {
        Ok(v) => v,
        Err(e) if e == "__HELP__" => {
            print_checkpoint_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("crun checkpoint: {e}");
            return ExitCode::from(1);
        }
    };
    match ctx.checkpoint(&id, opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crun checkpoint: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_restore(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_restore_help();
        return ExitCode::SUCCESS;
    }
    let parsed = match parse_restore_args(args) {
        Ok(v) => v,
        Err(e) if e == "__HELP__" => {
            print_restore_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("crun restore: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(b) = parsed.bundle {
        ctx.bundle = Some(b);
    }
    if let Some(p) = parsed.pid_file {
        ctx.pid_file = Some(p);
    }
    if parsed.no_new_keyring {
        ctx.no_new_keyring = true;
    }
    match ctx.restore(&parsed.id, parsed.opts) {
        Ok(code) if code < 0 => ExitCode::from(1),
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(e) => {
            eprintln!("crun restore: {e}");
            ExitCode::from(1)
        }
    }
}

pub fn main() -> ExitCode {
    // Like a C program: die quietly on SIGPIPE instead of panicking in `println!`.
    if let Err(e) = libcrun_sys::restore_default_sigpipe() {
        eprintln!("crun: cannot restore SIGPIPE: {e}");
    }
    // A caller that ignores SIGCHLD would otherwise make every waited-for
    // process (container init, exec, CRIU) look like it was never our child.
    if let Err(e) = libcrun_sys::restore_default_sigchld() {
        eprintln!("crun: cannot restore SIGCHLD: {e}");
    }
    let argv0 = env::args().next().unwrap_or_else(|| "rustrun".into());
    let args: Vec<String> = env::args().skip(1).collect();
    let (mut globals, rest) = match parse_global(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crun: {e}");
            return ExitCode::from(1);
        }
    };
    // C `libcrun_init_logging`: conmon passes `--log-format=json --log oci-log`
    // so podman can `getOCIRuntimeError` on exec/create setup failures.
    crun_utils::init_logging(globals.log.clone(), globals.log_format.as_deref());
    if globals.handler.is_none() {
        globals.handler = handler_from_argv0(&argv0);
    }
    let mut ctx = context_from(&globals);

    // Accept `crun --help` even when mixed with other globals already parsed.
    if rest.iter().any(|a| a == "--help" || a == "-h")
        && rest.first().map(String::as_str) != Some("start")
    {
        // Subcommands that implement their own --help handle it below; bare
        // `--help` / `help` still prints the global usage.
        if rest.len() == 1 || rest.first().map(String::as_str) == Some("help") {
            print_usage();
            return ExitCode::SUCCESS;
        }
    }

    #[cfg(feature = "engine")]
    {
        // `ln -s rustrun docker` / `rustrun docker …` → engine surface.
        let mut engine_rest = rest.as_slice();
        if argv0_is_docker_shim(&argv0)
            || rest.first().map(String::as_str) == Some("docker")
            || rest.first().map(String::as_str) == Some("podman")
        {
            if !argv0_is_docker_shim(&argv0)
                && matches!(
                    rest.first().map(String::as_str),
                    Some("docker") | Some("podman")
                )
            {
                engine_rest = &rest[1..];
            }
            if engine_rest.is_empty()
                || matches!(
                    engine_rest.first().map(String::as_str),
                    Some("--help") | Some("-h") | Some("help")
                )
            {
                print_usage();
                return ExitCode::SUCCESS;
            }
        }
        if let Some(cmd) = engine_rest.first().map(String::as_str) {
            if let Some(code) = engine_cli::dispatch(&mut ctx, cmd, &engine_rest[1..]) {
                return code;
            }
            if argv0_is_docker_shim(&argv0)
                || rest.first().map(String::as_str) == Some("docker")
                || rest.first().map(String::as_str) == Some("podman")
            {
                eprintln!(
                    "rustrun: unsupported docker/podman command `{cmd}` (try pull|build|run|ps|logs|stop|rm|exec|kill|compose|volume|images)"
                );
                return ExitCode::from(1);
            }
        }
    }

    match rest.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some("features") => cmd_features(),
        Some("spec") => cmd_spec(&rest[1..]),
        Some("state") => cmd_state(&ctx, &rest[1..]),
        Some("list") => cmd_list(&ctx, &rest[1..]),
        Some("delete") => cmd_delete(&ctx, &rest[1..]),
        Some("kill") => cmd_kill(&ctx, &rest[1..]),
        Some("pause") => cmd_pause(&ctx, &rest[1..]),
        Some("resume") | Some("unpause") => cmd_resume(&ctx, &rest[1..]),
        Some("ps") => cmd_ps(&ctx, &rest[1..]),
        Some("update") => cmd_update(&ctx, &rest[1..]),
        Some("create") => cmd_create(&mut ctx, &rest[1..]),
        Some("start") => cmd_start(&ctx, &rest[1..]),
        Some("run") => cmd_run(&mut ctx, &rest[1..]),
        Some("exec") => cmd_exec(&mut ctx, &rest[1..]),
        Some("mounts") => cmd_mounts(&ctx, &rest[1..]),
        Some("checkpoint") => cmd_checkpoint(&ctx, &rest[1..]),
        Some("restore") => cmd_restore(&mut ctx, &rest[1..]),
        Some("version") => cmd_version(globals.root.as_deref()),
        Some(other) => {
            eprintln!("crun: unknown command `{other}`");
            print_usage();
            ExitCode::from(1)
        }
    }
}
