//! Engine-mode CLI — Podman-shaped daemonless surface in the same binary.
//! Compiled with `--features engine` (default).

use std::process::ExitCode;

use crun_rs::{ExecOptions, RuntimeContext, oci_spec::Process};
use rustrun_engine::{
    EngineRunOptions, ImageStore, RestartPolicy, VolumeStore, default_store_root,
    find_compose_file, load_compose, print_ps, pull_image, read_logs, rename_container,
    yaml_to_kdl,
};
#[cfg(target_os = "linux")]
use rustrun_engine::{
    exec_container, kill_container, remove_container, run_image, run_shim, stop_container,
};

pub fn print_engine_usage_lines() {
    println!(
        "\
  pull IMAGE              Pull image into local store
  images                  List tagged images
  rmi IMAGE…              Remove image tags
  tag SOURCE TARGET       Add a tag
  inspect NAME            Image or container JSON
  build -t NAME PATH      Build from Containerfile/Dockerfile
  run [OPTS] IMAGE [CMD]  Run image (--rm -d -p -P -v --mount --network -e -w --name --restart)
  ps [-a]                 List containers
  logs [-f] NAME          Container logs
  stop NAME               Stop container
  kill [-s SIG] NAME      Signal container
  rename OLD NEW          Rename container
  exec NAME CMD…          Exec into running container
  rm [-f] NAME…           Remove container
  volume create|ls|rm     Named volumes
  compose up|down|ps|convert   KDL compose-lite (YAML import via convert)
  _shim …                 Internal detach supervisor"
    );
}

pub fn dispatch(ctx: &mut RuntimeContext, cmd: &str, args: &[String]) -> Option<ExitCode> {
    match cmd {
        "pull" => Some(cmd_pull(args)),
        "images" => Some(cmd_images(args)),
        "rmi" => Some(cmd_rmi(args)),
        "tag" => Some(cmd_tag(args)),
        "inspect" => Some(cmd_inspect(args)),
        "build" => Some(cmd_build(args)),
        "ps" if is_engine_ps(args) => Some(cmd_ps(args)),
        "logs" => Some(cmd_logs(args)),
        "stop" => Some(cmd_stop(ctx, args)),
        "kill" if is_engine_name(ctx, args) => Some(cmd_kill(ctx, args)),
        "rename" => Some(cmd_rename(args)),
        "exec" if is_engine_name(ctx, args) => Some(cmd_exec(ctx, args)),
        "rm" => Some(cmd_rm(ctx, args)),
        "volume" => Some(cmd_volume(args)),
        "compose" => Some(cmd_compose(ctx, args)),
        "_shim" => Some(cmd_shim(ctx, args)),
        "run" if is_engine_run(args) => Some(cmd_engine_run(ctx, args)),
        _ => None,
    }
}

/// Options of OCI `kill` / `exec` (and the engine forms) that consume the
/// next argument, so their value is never mistaken for the container name.
const VALUE_OPTIONS: &[&str] = &[
    "-s",
    "--signal",
    "-c",
    "--cap",
    "-e",
    "--env",
    "-p",
    "--process",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--cwd",
    "--apparmor",
    "--process-label",
    "--pid-file",
    "--console-socket",
    "--preserve-fds",
    "--cgroup",
];

/// First positional argument of a `kill` / `exec` command line.
fn container_name_arg(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return args.get(i + 1).map(String::as_str);
        }
        if VALUE_OPTIONS.contains(&a) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some(a);
        }
    }
    None
}

/// Route `kill` / `exec` to the engine only for an engine container that is
/// not also an OCI container id: OCI callers (Podman, containerd, CRI-O)
/// always get crun semantics.
fn is_engine_name(ctx: &RuntimeContext, args: &[String]) -> bool {
    let Some(name) = container_name_arg(args) else {
        return false;
    };
    let oci_exists = ctx
        .store()
        .state_dir(name)
        .is_ok_and(|d| d.symlink_metadata().is_ok());
    if oci_exists {
        return false;
    }
    rustrun_engine::ContainerStore::open(default_store_root())
        .and_then(|s| s.load(name).map(|_| ()))
        .is_ok()
}

fn open_store() -> Result<ImageStore, String> {
    ImageStore::open(default_store_root()).map_err(|e| e.to_string())
}

fn store_root() -> std::path::PathBuf {
    default_store_root()
}

fn cmd_pull(args: &[String]) -> ExitCode {
    let Some(image) = args.first() else {
        eprintln!("rustrun pull: missing IMAGE");
        return ExitCode::from(1);
    };
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun pull: {e}");
            return ExitCode::from(1);
        }
    };
    let mut progress = |msg: &str| eprintln!("{msg}");
    match pull_image(&store, image, &mut progress) {
        Ok(r) => {
            eprintln!("Pulled {} ({})", r.reference, r.manifest_digest);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rustrun pull: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_images(_args: &[String]) -> ExitCode {
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun images: {e}");
            return ExitCode::from(1);
        }
    };
    match store.list_tags() {
        Ok(tags) => {
            println!("{:<60} DIGEST", "REPOSITORY:TAG");
            for t in tags {
                println!("{:<60} {}", t.name, t.digest);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rustrun images: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_rmi(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("rustrun rmi: missing IMAGE");
        return ExitCode::from(1);
    }
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun rmi: {e}");
            return ExitCode::from(1);
        }
    };
    let _lock = match store.lock() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("rustrun rmi: {e}");
            return ExitCode::from(1);
        }
    };
    let mut failed = false;
    for name in args {
        let key = resolve_tag_name(name);
        match store.untag(&key) {
            Ok(()) => eprintln!("Untagged: {key}"),
            Err(e) => {
                eprintln!("rustrun rmi: {e}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_tag(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!("rustrun tag: Usage: rustrun tag SOURCE TARGET");
        return ExitCode::from(1);
    }
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun tag: {e}");
            return ExitCode::from(1);
        }
    };
    let src = resolve_tag_name(&args[0]);
    let dst = resolve_tag_name(&args[1]);
    match store.resolve_tag(&src).and_then(|d| store.tag(&dst, &d)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustrun tag: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let Some(name) = args.first() else {
        eprintln!("rustrun inspect: missing NAME");
        return ExitCode::from(1);
    };
    // Prefer container, then image.
    if let Ok(json) = rustrun_engine::inspect_container_json(&store_root(), name) {
        println!("{json}");
        return ExitCode::SUCCESS;
    }
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun inspect: {e}");
            return ExitCode::from(1);
        }
    };
    let key = resolve_tag_name(name);
    let digest = match store.resolve_tag(&key) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rustrun inspect: {e}");
            return ExitCode::from(1);
        }
    };
    match store.read_blob(&digest) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => {
                println!("{s}");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("rustrun inspect: manifest is not UTF-8");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("rustrun inspect: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_build(args: &[String]) -> ExitCode {
    let mut tag = None;
    let mut file = None;
    let mut target = None;
    let mut i = 0;
    let mut positional = Vec::new();
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--tag" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun build: -t needs a value");
                    return ExitCode::from(1);
                }
                tag = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--tag=") => {
                tag = Some(s["--tag=".len()..].to_string());
                i += 1;
            }
            "-f" | "--file" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun build: -f needs a value");
                    return ExitCode::from(1);
                }
                file = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--file=") => {
                file = Some(s["--file=".len()..].to_string());
                i += 1;
            }
            "--target" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun build: --target needs a value");
                    return ExitCode::from(1);
                }
                target = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--target=") => {
                target = Some(s["--target=".len()..].to_string());
                i += 1;
            }
            s if s.starts_with('-') => {
                eprintln!("rustrun build: unknown option `{s}`");
                return ExitCode::from(1);
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    let context = positional
        .first()
        .cloned()
        .unwrap_or_else(|| ".".to_string());
    let context_path = std::path::PathBuf::from(&context);
    let dockerfile = file.map(std::path::PathBuf::from).unwrap_or_else(|| {
        let c1 = context_path.join("Containerfile");
        let c2 = context_path.join("Dockerfile");
        if c1.is_file() { c1 } else { c2 }
    });
    if !dockerfile.is_file() {
        eprintln!(
            "rustrun build: cannot find Dockerfile/Containerfile at {}",
            dockerfile.display()
        );
        return ExitCode::from(1);
    }
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun build: {e}");
            return ExitCode::from(1);
        }
    };
    let opts = rustrun_image_build::BuildOptions {
        tag,
        dockerfile,
        context: context_path,
        target,
    };
    let mut progress = |msg: &str| eprintln!("{msg}");
    match rustrun_image_build::build_image(&store, &opts, &mut progress) {
        Ok(r) => {
            eprintln!(
                "Built {} ({})",
                r.tag.as_deref().unwrap_or("<untagged>"),
                r.manifest_digest
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rustrun build: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_ps(args: &[String]) -> ExitCode {
    let all = args.iter().any(|a| a == "-a" || a == "--all");
    match print_ps(&store_root(), all) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustrun ps: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_logs(args: &[String]) -> ExitCode {
    let mut follow = false;
    let mut name = None;
    for a in args {
        match a.as_str() {
            "-f" | "--follow" => follow = true,
            s if !s.starts_with('-') => name = Some(s),
            other => {
                eprintln!("rustrun logs: unknown option `{other}`");
                return ExitCode::from(1);
            }
        }
    }
    let Some(name) = name else {
        eprintln!("rustrun logs: missing NAME");
        return ExitCode::from(1);
    };
    match read_logs(&store_root(), name, follow) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustrun logs: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_kill(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let mut signal = "KILL".to_string();
    let mut all = false;
    let mut name = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" | "--signal" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun kill: -s needs a signal");
                    return ExitCode::from(1);
                }
                signal = args[i + 1].clone();
                i += 2;
            }
            s if s.starts_with("--signal=") => {
                signal = s["--signal=".len()..].to_string();
                i += 1;
            }
            "-a" | "--all" => {
                all = true;
                i += 1;
            }
            s if !s.starts_with('-') => {
                name = Some(args[i].clone());
                i += 1;
            }
            other => {
                eprintln!("rustrun kill: unknown `{other}`");
                return ExitCode::from(1);
            }
        }
    }
    let Some(name) = name else {
        eprintln!("rustrun kill: missing NAME");
        return ExitCode::from(1);
    };
    #[cfg(target_os = "linux")]
    {
        match kill_container(ctx, &store_root(), &name, &signal, all) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rustrun kill: {e}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, name, signal, all);
        eprintln!("rustrun kill: Linux only");
        ExitCode::from(1)
    }
}

fn cmd_rename(args: &[String]) -> ExitCode {
    let positional: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if positional.len() != 2 {
        eprintln!("rustrun rename: usage: rename OLD NEW");
        return ExitCode::from(1);
    }
    match rename_container(&store_root(), positional[0], positional[1]) {
        Ok(n) => {
            println!("{n}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rustrun rename: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_exec(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let mut i = 0;
    let mut tty = false;
    let mut interactive = false;
    let mut name = None;
    let mut cmd = Vec::new();
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--tty" => {
                tty = true;
                i += 1;
            }
            "-i" | "--interactive" => {
                interactive = true;
                i += 1;
            }
            "-it" | "-ti" => {
                tty = true;
                interactive = true;
                i += 1;
            }
            s if !s.starts_with('-') && name.is_none() => {
                name = Some(args[i].clone());
                i += 1;
            }
            _ => {
                cmd.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    let _ = interactive;
    let Some(name) = name else {
        eprintln!("rustrun exec: missing NAME");
        return ExitCode::from(1);
    };
    if cmd.is_empty() {
        eprintln!("rustrun exec: missing COMMAND");
        return ExitCode::from(1);
    }
    let process = Process {
        args: Some(cmd),
        terminal: Some(tty),
        ..Process::default()
    };
    let opts = ExecOptions {
        process: Some(process),
        tty,
        ..ExecOptions::default()
    };
    #[cfg(target_os = "linux")]
    {
        match exec_container(ctx, &store_root(), &name, &opts) {
            Ok(code) if code < 0 => ExitCode::from(1),
            Ok(code) => ExitCode::from(code.min(255) as u8),
            Err(e) => {
                eprintln!("rustrun exec: {e}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, name, opts);
        eprintln!("rustrun exec: Linux only");
        ExitCode::from(1)
    }
}

fn cmd_stop(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let Some(name) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("rustrun stop: missing NAME");
        return ExitCode::from(1);
    };
    #[cfg(target_os = "linux")]
    {
        match stop_container(ctx, &store_root(), name, 10) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rustrun stop: {e}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, name);
        eprintln!("rustrun stop: Linux only");
        ExitCode::from(1)
    }
}

fn cmd_rm(ctx: &RuntimeContext, args: &[String]) -> ExitCode {
    let force = args.iter().any(|a| a == "-f" || a == "--force");
    let names: Vec<_> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    if names.is_empty() {
        eprintln!("rustrun rm: missing NAME");
        return ExitCode::from(1);
    }
    #[cfg(target_os = "linux")]
    {
        let mut failed = false;
        for n in names {
            if let Err(e) = remove_container(ctx, &store_root(), &n, force) {
                eprintln!("rustrun rm: {e}");
                failed = true;
            }
        }
        if failed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, force, names);
        eprintln!("rustrun rm: Linux only");
        ExitCode::from(1)
    }
}

fn cmd_volume(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("rustrun volume: create|ls|rm");
        return ExitCode::from(1);
    };
    let vols = match VolumeStore::open(store_root()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rustrun volume: {e}");
            return ExitCode::from(1);
        }
    };
    match sub {
        "create" => {
            let Some(name) = args.get(1) else {
                eprintln!("rustrun volume create: missing NAME");
                return ExitCode::from(1);
            };
            match vols.create(name) {
                Ok(p) => {
                    println!("{}", p.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rustrun volume create: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ls" | "list" => match vols.list() {
            Ok(list) => {
                for n in list {
                    println!("{n}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rustrun volume ls: {e}");
                ExitCode::from(1)
            }
        },
        "rm" | "remove" => {
            let Some(name) = args.get(1) else {
                eprintln!("rustrun volume rm: missing NAME");
                return ExitCode::from(1);
            };
            match vols.remove(name) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("rustrun volume rm: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("rustrun volume: unknown `{other}`");
            ExitCode::from(1)
        }
    }
}

fn cmd_compose(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let mut file: Option<std::path::PathBuf> = None;
    let mut sub: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--file" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun compose: -f needs a path");
                    return ExitCode::from(1);
                }
                file = Some(std::path::PathBuf::from(&args[i + 1]));
                i += 2;
            }
            s if s.starts_with("--file=") => {
                file = Some(std::path::PathBuf::from(&s["--file=".len()..]));
                i += 1;
            }
            "up" | "down" | "ps" | "convert" if sub.is_none() => {
                sub = Some(args[i].clone());
                i += 1;
            }
            other => {
                eprintln!("rustrun compose: unknown `{other}`");
                return ExitCode::from(1);
            }
        }
    }
    let Some(sub) = sub else {
        eprintln!("rustrun compose: up|down|ps|convert");
        return ExitCode::from(1);
    };
    let file = file.or_else(|| find_compose_file(std::path::Path::new(".")));
    let Some(file) = file else {
        eprintln!("rustrun compose: no compose.kdl found (use -f)");
        return ExitCode::from(1);
    };
    let doc = match load_compose(&file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rustrun compose: {e}");
            return ExitCode::from(1);
        }
    };
    match sub.as_str() {
        "convert" => {
            let src = file;
            let text = match std::fs::read_to_string(&src) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("rustrun compose convert: {e}");
                    return ExitCode::from(1);
                }
            };
            match yaml_to_kdl(&text) {
                Ok(kdl) => {
                    print!("{kdl}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rustrun compose convert: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ps" => cmd_ps(&["-a".into()]),
        "up" => {
            let store = match open_store() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("rustrun compose: {e}");
                    return ExitCode::from(1);
                }
            };
            for svc in &doc.services {
                if let Some(build) = &svc.build {
                    let opts = rustrun_image_build::BuildOptions {
                        tag: Some(format!("compose/{}", svc.name)),
                        dockerfile: std::path::PathBuf::from(build).join("Containerfile"),
                        context: std::path::PathBuf::from(build),
                        target: None,
                    };
                    let dockerfile = if opts.dockerfile.is_file() {
                        opts.dockerfile.clone()
                    } else {
                        std::path::PathBuf::from(build).join("Dockerfile")
                    };
                    let opts = rustrun_image_build::BuildOptions { dockerfile, ..opts };
                    let mut progress = |m: &str| eprintln!("[{}] {m}", svc.name);
                    if let Err(e) = rustrun_image_build::build_image(&store, &opts, &mut progress) {
                        eprintln!("rustrun compose: build {}: {e}", svc.name);
                        return ExitCode::from(1);
                    }
                }
                let image = svc
                    .image
                    .clone()
                    .unwrap_or_else(|| format!("compose/{}", svc.name));
                let run_opts = EngineRunOptions {
                    rm: false,
                    name: Some(svc.name.clone()),
                    pull: svc.image.is_some(),
                    network: svc.network.clone().unwrap_or_else(|| "bridge".into()),
                    publish: svc.ports.clone(),
                    volumes: svc.volumes.clone(),
                    detach: true,
                    env: svc
                        .environment
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect(),
                    ..EngineRunOptions::default()
                };
                let mut progress = |m: &str| eprintln!("[{}] {m}", svc.name);
                #[cfg(target_os = "linux")]
                {
                    if let Err(e) =
                        run_image(ctx, &store, &image, &svc.command, &run_opts, &mut progress)
                    {
                        eprintln!("rustrun compose: run {}: {e}", svc.name);
                        return ExitCode::from(1);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (ctx, store, image, run_opts, progress);
                    eprintln!("rustrun compose: Linux only");
                    return ExitCode::from(1);
                }
            }
            ExitCode::SUCCESS
        }
        "down" => {
            #[cfg(target_os = "linux")]
            {
                for svc in doc.services.iter().rev() {
                    let _ = stop_container(ctx, &store_root(), &svc.name, 5);
                    let _ = remove_container(ctx, &store_root(), &svc.name, true);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = ctx;
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("rustrun compose: unknown `{other}`");
            ExitCode::from(1)
        }
    }
}

fn cmd_shim(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let mut id = None;
    let mut bundle = None;
    let mut log = None;
    let mut store = None;
    let mut rm = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--id" => {
                id = args.get(i + 1).cloned();
                i += 2;
            }
            "--bundle" => {
                bundle = args.get(i + 1).cloned();
                i += 2;
            }
            "--log" => {
                log = args.get(i + 1).cloned();
                i += 2;
            }
            "--store" => {
                store = args.get(i + 1).cloned();
                i += 2;
            }
            "--rm" => {
                rm = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let (Some(id), Some(bundle), Some(log), Some(store)) = (id, bundle, log, store) else {
        eprintln!("rustrun _shim: requires --id --bundle --log --store");
        return ExitCode::from(1);
    };
    #[cfg(target_os = "linux")]
    {
        match run_shim(ctx, &id, &bundle, &log, &store, rm) {
            Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
            Err(e) => {
                eprintln!("rustrun _shim: {e}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, id, bundle, log, store, rm);
        ExitCode::from(1)
    }
}

fn cmd_engine_run(ctx: &mut RuntimeContext, args: &[String]) -> ExitCode {
    let mut opts = EngineRunOptions::default();
    let mut i = 0;
    let mut positional = Vec::new();
    while i < args.len() {
        match args[i].as_str() {
            "--rm" => {
                opts.rm = true;
                i += 1;
            }
            "-d" | "--detach" => {
                opts.detach = true;
                i += 1;
            }
            "--pull" => {
                opts.pull = true;
                i += 1;
            }
            "--name" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: --name needs a value");
                    return ExitCode::from(1);
                }
                opts.name = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--name=") => {
                opts.name = Some(s["--name=".len()..].to_string());
                i += 1;
            }
            "--network" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: --network needs a value");
                    return ExitCode::from(1);
                }
                opts.network = args[i + 1].clone();
                i += 2;
            }
            s if s.starts_with("--network=") => {
                opts.network = s["--network=".len()..].to_string();
                i += 1;
            }
            "-p" | "--publish" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: -p needs a value");
                    return ExitCode::from(1);
                }
                opts.publish.push(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--publish=") => {
                opts.publish.push(s["--publish=".len()..].to_string());
                i += 1;
            }
            "-P" | "--publish-all" => {
                opts.publish_all = true;
                i += 1;
            }
            "-v" | "--volume" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: -v needs a value");
                    return ExitCode::from(1);
                }
                opts.volumes.push(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--volume=") => {
                opts.volumes.push(s["--volume=".len()..].to_string());
                i += 1;
            }
            "--mount" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: --mount needs a value");
                    return ExitCode::from(1);
                }
                opts.mounts.push(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--mount=") => {
                opts.mounts.push(s["--mount=".len()..].to_string());
                i += 1;
            }
            "--restart" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: --restart needs a value");
                    return ExitCode::from(1);
                }
                match RestartPolicy::parse(&args[i + 1]) {
                    Ok(p) => opts.restart = p,
                    Err(e) => {
                        eprintln!("rustrun run: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            s if s.starts_with("--restart=") => {
                match RestartPolicy::parse(&s["--restart=".len()..]) {
                    Ok(p) => opts.restart = p,
                    Err(e) => {
                        eprintln!("rustrun run: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 1;
            }
            "-e" | "--env" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: -e needs a value");
                    return ExitCode::from(1);
                }
                opts.env.push(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--env=") => {
                opts.env.push(s["--env=".len()..].to_string());
                i += 1;
            }
            "-w" | "--workdir" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: -w needs a value");
                    return ExitCode::from(1);
                }
                opts.workdir = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--workdir=") => {
                opts.workdir = Some(s["--workdir=".len()..].to_string());
                i += 1;
            }
            "-u" | "--user" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: -u needs a value");
                    return ExitCode::from(1);
                }
                opts.user = Some(args[i + 1].clone());
                i += 2;
            }
            s if s.starts_with("--user=") => {
                opts.user = Some(s["--user=".len()..].to_string());
                i += 1;
            }
            "--entrypoint" => {
                if i + 1 >= args.len() {
                    eprintln!("rustrun run: --entrypoint needs a value");
                    return ExitCode::from(1);
                }
                opts.entrypoint = Some(vec![args[i + 1].clone()]);
                i += 2;
            }
            s if s.starts_with('-') => {
                eprintln!("rustrun run: unknown engine option `{s}`");
                return ExitCode::from(1);
            }
            _ => {
                positional.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    let Some(image) = positional.first() else {
        eprintln!("rustrun run: missing IMAGE");
        return ExitCode::from(1);
    };
    let cmd = positional[1..].to_vec();
    let store = match open_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rustrun run: {e}");
            return ExitCode::from(1);
        }
    };
    let mut progress = |msg: &str| eprintln!("{msg}");
    #[cfg(target_os = "linux")]
    {
        match run_image(ctx, &store, image, &cmd, &opts, &mut progress) {
            Ok(code) if code < 0 => ExitCode::from(1),
            Ok(code) => ExitCode::from(code.min(255) as u8),
            Err(e) => {
                eprintln!("rustrun run: {e}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, opts, progress, image, cmd, store);
        eprintln!("rustrun run: engine image run is only supported on Linux");
        ExitCode::from(1)
    }
}

fn is_engine_ps(args: &[String]) -> bool {
    // `ps` with only flags (-a) or empty → engine. `ps CONTAINER` → OCI cgroup.
    !args.iter().any(|a| !a.starts_with('-'))
}

pub fn is_engine_run(args: &[String]) -> bool {
    // Shared with OCI `run` (`-d`/`--detach`, `--console-socket`, …) — must NOT
    // force the engine path or the frozen suite's `run --detach ID` is stolen
    // and treated as `pull ID` from docker.io.
    for a in args {
        if a == "-b"
            || a == "--bundle"
            || a.starts_with("--bundle=")
            || a == "--console-socket"
            || a.starts_with("--console-socket=")
            || a == "--pid-file"
            || a.starts_with("--pid-file=")
            || a == "--preserve-fds"
            || a.starts_with("--preserve-fds=")
        {
            return false;
        }
    }

    let mut engine_exclusive = false;
    for a in args {
        if matches!(
            a.as_str(),
            "--rm"
                | "--pull"
                | "--name"
                | "-p"
                | "--publish"
                | "-P"
                | "--publish-all"
                | "-v"
                | "--volume"
                | "--mount"
                | "--network"
                | "-e"
                | "--env"
                | "-w"
                | "--workdir"
                | "-u"
                | "--user"
                | "--entrypoint"
                | "--restart"
        ) || a.starts_with("--name=")
            || a.starts_with("--publish=")
            || a.starts_with("--volume=")
            || a.starts_with("--mount=")
            || a.starts_with("--network=")
            || a.starts_with("--env=")
            || a.starts_with("--workdir=")
            || a.starts_with("--user=")
            || a.starts_with("--restart=")
        {
            engine_exclusive = true;
            break;
        }
    }

    // OCI suite / Podman: cwd is the bundle (config.json present). Prefer OCI
    // unless the caller passed engine-only flags.
    if !engine_exclusive && std::path::Path::new("config.json").is_file() {
        return false;
    }
    if engine_exclusive {
        return true;
    }

    let positional: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let Some(first) = positional.first() else {
        return false;
    };
    // Image refs look like repo:tag, registry/repo, or digest.
    if first.contains('/') || first.contains('@') || first.contains(':') {
        return true;
    }
    if let Ok(store) = open_store()
        && let Ok(r) = rustrun_engine::Reference::parse(first)
    {
        return store.resolve_tag(&r.canonical_name()).is_ok();
    }
    false
}

fn resolve_tag_name(name: &str) -> String {
    rustrun_engine::Reference::parse(name)
        .map(|r| r.canonical_name())
        .unwrap_or_else(|_| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn container_name_skips_option_values() {
        assert_eq!(container_name_arg(&argv(&["web", "KILL"])), Some("web"));
        assert_eq!(
            container_name_arg(&argv(&["-s", "TERM", "web"])),
            Some("web")
        );
        assert_eq!(
            container_name_arg(&argv(&["-u", "web", "--cwd", "/tmp", "ctr", "ls"])),
            Some("ctr")
        );
        assert_eq!(
            container_name_arg(&argv(&["--env=A=1", "-t", "ctr", "sh"])),
            Some("ctr")
        );
        assert_eq!(container_name_arg(&argv(&["--", "-odd"])), Some("-odd"));
        assert_eq!(container_name_arg(&argv(&["-a"])), None);
    }

    #[test]
    fn oci_container_id_wins_over_engine_name() {
        let root = std::env::temp_dir().join(format!("rustrun-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("web")).unwrap();
        let ctx = RuntimeContext {
            state_root: Some(root.to_string_lossy().into_owned()),
            ..RuntimeContext::default()
        };
        assert!(!is_engine_name(&ctx, &argv(&["web", "TERM"])));
        let _ = std::fs::remove_dir_all(&root);
    }
}
