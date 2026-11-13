//! Containerfile / Dockerfile build for rustrun (M7.4).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod parse;

pub use parse::{Dockerfile, Instruction, ParseError};

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use sha2::{Digest, Sha256};
use tar::Builder;

use rustrun_engine::{ImageStore, materialize_bundle, pull_image};
use rustrun_image_store::{ContentDigest, Descriptor};
use rustrun_registry::MEDIA_OCI_MANIFEST;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BuildError {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Engine(#[from] rustrun_engine::EngineError),
    #[error(transparent)]
    Store(#[from] rustrun_image_store::StoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("build requires a FROM instruction")]
    MissingFrom,
    #[error("unsafe path in build context: {0}")]
    UnsafePath(String),
    #[error("RUN failed (exit {status}): {detail}")]
    RunFailed { status: i32, detail: String },
    #[error("{0}")]
    Msg(String),
}

/// Options for `rustrun build`.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub tag: Option<String>,
    pub dockerfile: PathBuf,
    pub context: PathBuf,
    pub target: Option<String>,
}

/// Result of a successful build.
#[derive(Debug, Clone)]
pub struct BuildResult {
    pub tag: Option<String>,
    pub manifest_digest: ContentDigest,
}

/// Build an image from a Dockerfile/Containerfile.
pub fn build_image(
    store: &ImageStore,
    opts: &BuildOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<BuildResult, BuildError> {
    let text = fs::read_to_string(&opts.dockerfile)?;
    let df = Dockerfile::parse(&text)?;

    let work = std::env::temp_dir().join(format!("rustrun-build-{}", short_id()));
    fs::create_dir_all(&work)?;
    let rootfs = work.join("rootfs");
    let mut cfg = ImageBuildConfig::default();
    let mut started = false;
    let mut stages: std::collections::BTreeMap<String, PathBuf> = std::collections::BTreeMap::new();
    let mut current_stage: Option<String> = None;

    for inst in &df.instructions {
        // Stop after requested target stage.
        if let (Some(target), Instruction::From { as_name, .. }) = (&opts.target, inst) {
            if started {
                if let Some(name) = &current_stage {
                    if name == target {
                        break;
                    }
                }
            }
            let _ = as_name;
        }

        match inst {
            Instruction::From { image, as_name } => {
                if started {
                    if let Some(name) = current_stage.take() {
                        let snap = work.join(format!("stage-{name}"));
                        if snap.exists() {
                            let _ = fs::remove_dir_all(&snap);
                        }
                        copy_dir_recursive(&rootfs, &snap)?;
                        stages.insert(name, snap);
                    }
                    if rootfs.exists() {
                        fs::remove_dir_all(&rootfs)?;
                    }
                }
                progress(&format!("FROM {image}"));
                ensure_image(store, image, progress)?;
                let bundle = work.join("from-bundle");
                let _ = fs::remove_dir_all(&bundle);
                materialize_bundle(store, image, &bundle, None)?;
                if rootfs.exists() {
                    fs::remove_dir_all(&rootfs)?;
                }
                fs::rename(bundle.join("rootfs"), &rootfs)?;
                let _ = fs::remove_dir_all(&bundle);
                cfg = ImageBuildConfig::default();
                // Seed env/workdir/user/cmd from image config if present in store — keep defaults.
                current_stage = as_name.clone();
                started = true;
            }
            Instruction::Run(cmd) if started => {
                progress(&format!("RUN {cmd}"));
                let cache_key = layer_cache_key("RUN", cmd, &cfg);
                if try_restore_layer_cache(store, &cache_key, &rootfs, progress)? {
                    // cached
                } else {
                    run_in_rootfs(store, &work, &rootfs, &cfg, cmd, progress)?;
                    let _ = save_layer_cache(store, &cache_key, &rootfs);
                }
            }
            Instruction::Copy {
                sources,
                dest,
                from,
            } if started => {
                progress(&format!("COPY {} → {dest}", sources.join(" ")));
                let src_root = match from {
                    Some(name) => stages.get(name).ok_or_else(|| {
                        BuildError::Msg(format!("unknown COPY --from stage `{name}`"))
                    })?,
                    None => &opts.context,
                };
                copy_into_rootfs(src_root, &rootfs, sources, dest, &cfg.workdir)?;
            }
            Instruction::Add { sources, dest } if started => {
                progress(&format!("ADD {} → {dest}", sources.join(" ")));
                copy_into_rootfs(&opts.context, &rootfs, sources, dest, &cfg.workdir)?;
            }
            Instruction::Env(pairs) if started => {
                for (k, v) in pairs {
                    cfg.set_env(k, v);
                }
            }
            Instruction::Workdir(p) if started => {
                cfg.workdir = resolve_workdir(&cfg.workdir, p);
                let abs = rootfs_join(&rootfs, &cfg.workdir)?;
                fs::create_dir_all(abs)?;
            }
            Instruction::User(u) if started => {
                cfg.user = Some(u.clone());
            }
            Instruction::Expose(ports) if started => {
                cfg.expose.extend(ports.iter().cloned());
            }
            Instruction::Entrypoint(args) if started => {
                cfg.entrypoint = Some(args.clone());
            }
            Instruction::Cmd(args) if started => {
                cfg.cmd = Some(args.clone());
            }
            Instruction::Label(pairs) if started => {
                for (k, v) in pairs {
                    cfg.labels.insert(k.clone(), v.clone());
                }
            }
            Instruction::Arg { name, default } => {
                if let Some(d) = default {
                    cfg.args.insert(name.clone(), d.clone());
                }
            }
            Instruction::Skip { keyword, .. } => {
                progress(&format!("skipping {keyword} (not implemented yet)"));
            }
            _ => {}
        }
    }

    if !started {
        let _ = fs::remove_dir_all(&work);
        return Err(BuildError::MissingFrom);
    }

    if let Some(target) = &opts.target {
        if current_stage.as_deref() != Some(target.as_str()) && !stages.contains_key(target) {
            // If we broke out of the loop at target, current_stage should match.
            if current_stage.as_deref() != Some(target.as_str()) {
                progress(&format!(
                    "warning: target `{target}` may not match final stage"
                ));
            }
        }
    }

    progress("committing image");
    let result = commit_image(store, &rootfs, &cfg, opts.tag.as_deref())?;
    let _ = fs::remove_dir_all(&work);
    Ok(result)
}

#[derive(Debug, Clone)]
struct ImageBuildConfig {
    env: Vec<(String, String)>,
    workdir: PathBuf,
    user: Option<String>,
    expose: Vec<String>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    labels: std::collections::BTreeMap<String, String>,
    args: std::collections::BTreeMap<String, String>,
}

impl Default for ImageBuildConfig {
    fn default() -> Self {
        Self {
            env: vec![(
                "PATH".into(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            )],
            workdir: PathBuf::from("/"),
            user: None,
            expose: Vec::new(),
            entrypoint: None,
            cmd: None,
            labels: std::collections::BTreeMap::new(),
            args: std::collections::BTreeMap::new(),
        }
    }
}

impl ImageBuildConfig {
    fn set_env(&mut self, k: &str, v: &str) {
        if let Some(slot) = self.env.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v.to_string();
        } else {
            self.env.push((k.to_string(), v.to_string()));
        }
    }

    fn env_strings(&self) -> Vec<String> {
        self.env.iter().map(|(k, v)| format!("{k}={v}")).collect()
    }
}

fn ensure_image(
    store: &ImageStore,
    image: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    if let Ok(r) = rustrun_registry::Reference::parse(image) {
        if store.resolve_tag(&r.canonical_name()).is_ok() {
            return Ok(());
        }
    }
    if store.resolve_tag(image).is_ok() {
        return Ok(());
    }
    progress(&format!("pulling {image}"));
    let _ = pull_image(store, image, progress)?;
    Ok(())
}

fn layer_cache_key(kind: &str, body: &str, cfg: &ImageBuildConfig) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update(b"\0");
    h.update(body.as_bytes());
    h.update(b"\0");
    h.update(cfg.workdir.to_string_lossy().as_bytes());
    for (k, v) in &cfg.env {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

fn cache_blob_path(store: &ImageStore, key: &str) -> PathBuf {
    store.root().join("build-cache").join(format!("{key}.tar.gz"))
}

fn try_restore_layer_cache(
    store: &ImageStore,
    key: &str,
    rootfs: &Path,
    progress: &mut dyn FnMut(&str),
) -> Result<bool, BuildError> {
    let path = cache_blob_path(store, key);
    if !path.is_file() {
        return Ok(false);
    }
    progress(&format!("cache hit {key}"));
    if rootfs.exists() {
        fs::remove_dir_all(rootfs)?;
    }
    fs::create_dir_all(rootfs)?;
    let file = fs::File::open(&path)?;
    let dec = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);
    archive.unpack(rootfs)?;
    Ok(true)
}

fn save_layer_cache(store: &ImageStore, key: &str, rootfs: &Path) -> Result<(), BuildError> {
    let dir = store.root().join("build-cache");
    fs::create_dir_all(&dir)?;
    let path = cache_blob_path(store, key);
    let tmp = path.with_extension("tmp");
    {
        let file = fs::File::create(&tmp)?;
        let enc = GzEncoder::new(file, Compression::fast());
        let mut builder = Builder::new(enc);
        builder.append_dir_all(".", rootfs)?;
        let enc = builder.into_inner()?;
        enc.finish()?;
    }
    fs::rename(tmp, path)?;
    Ok(())
}

fn run_in_rootfs(
    store: &ImageStore,
    work: &Path,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    cmd: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    let mode = std::env::var("RUSTRUN_BUILD_RUN").unwrap_or_else(|_| "auto".into());
    if mode == "oci" || mode == "auto" {
        match run_via_oci(store, work, rootfs, cfg, cmd, progress) {
            Ok(()) => return Ok(()),
            Err(e) if mode == "oci" => return Err(e),
            Err(e) => {
                progress(&format!("OCI RUN failed ({e}); falling back to chroot"));
            }
        }
    }
    run_via_chroot(rootfs, cfg, cmd, progress)
}

fn run_via_chroot(
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    cmd: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    let shell_cmd = format!("cd {} && {cmd}", cfg.workdir.display());
    let mut command = Command::new("chroot");
    command.arg(rootfs).arg("/bin/sh").arg("-c").arg(&shell_cmd);
    for (k, v) in &cfg.env {
        command.env(k, v);
    }
    progress(&format!("chroot RUN: {shell_cmd}"));
    let out = command.output()?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(BuildError::RunFailed {
            status: out.status.code().unwrap_or(1),
            detail,
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_via_oci(
    _store: &ImageStore,
    work: &Path,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    cmd: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    use rustrun_engine::EngineError;

    let bundle = work.join(format!("run-bundle-{}", short_id()));
    fs::create_dir_all(&bundle)?;
    // Move rootfs into bundle for OCI run, then move back.
    let bundle_rootfs = bundle.join("rootfs");
    if bundle_rootfs.exists() {
        fs::remove_dir_all(&bundle_rootfs)?;
    }
    // Prefer rename; fall back to copy if cross-device.
    if fs::rename(rootfs, &bundle_rootfs).is_err() {
        copy_dir_recursive(rootfs, &bundle_rootfs)?;
        fs::remove_dir_all(rootfs)?;
    }

    let shell_cmd = format!("cd {} && {cmd}", cfg.workdir.display());
    let mut config: serde_json::Value = serde_json::from_str(&crun_rs::default_spec_json(true, true))
        .map_err(|e| BuildError::Msg(e.to_string()))?;
    if let Some(process) = config.get_mut("process") {
        process["terminal"] = json!(false);
        process["args"] = json!(["/bin/sh", "-c", shell_cmd]);
        process["cwd"] = json!("/");
        process["env"] = json!(cfg.env_strings());
        if let Some(user) = &cfg.user {
            if let Ok(uid) = user.parse::<u32>() {
                process["user"] = json!({ "uid": uid, "gid": uid });
            }
        }
    }
    if let Some(root) = config.get_mut("root") {
        root["path"] = json!("rootfs");
        root["readonly"] = json!(false);
    }
    // Prefer host network + loose namespaces for build RUNs.
    if let Some(linux) = config.get_mut("linux") {
        if let Some(ns) = linux.get_mut("namespaces").and_then(|n| n.as_array_mut()) {
            ns.retain(|n| {
                !matches!(
                    n.get("type").and_then(|t| t.as_str()),
                    Some("network" | "user")
                )
            });
        }
    }
    fs::write(
        bundle.join("config.json"),
        serde_json::to_vec_pretty(&config)?,
    )?;

    let id = format!("build-{}", short_id());
    progress(&format!("OCI RUN: {shell_cmd}"));
    let ctx = crun_rs::RuntimeContext {
        force_no_cgroup: true,
        ..crun_rs::RuntimeContext::default()
    };
    let code = ctx
        .run(&id, &bundle.to_string_lossy())
        .map_err(|e| BuildError::Engine(EngineError::Runtime(e.to_string())))?;
    let _ = ctx.delete(&id, true);
    if code != 0 {
        // Move rootfs back even on failure so the caller can inspect.
        let _ = fs::rename(&bundle_rootfs, rootfs);
        let _ = fs::remove_dir_all(&bundle);
        return Err(BuildError::RunFailed {
            status: code,
            detail: format!("OCI RUN exited {code}"),
        });
    }
    if fs::rename(&bundle_rootfs, rootfs).is_err() {
        copy_dir_recursive(&bundle_rootfs, rootfs)?;
    }
    let _ = fs::remove_dir_all(&bundle);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run_via_oci(
    _store: &ImageStore,
    _work: &Path,
    _rootfs: &Path,
    _cfg: &ImageBuildConfig,
    _cmd: &str,
    _progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    Err(BuildError::Msg("OCI RUN is Linux-only".into()))
}

fn copy_into_rootfs(
    src_root: &Path,
    rootfs: &Path,
    sources: &[String],
    dest: &str,
    workdir: &Path,
) -> Result<(), BuildError> {
    let dest_path = if dest.starts_with('/') {
        PathBuf::from(dest)
    } else {
        workdir.join(dest)
    };
    let dest_abs = rootfs_join(rootfs, &dest_path)?;
    let multi = sources.len() > 1 || dest.ends_with('/');
    if multi {
        fs::create_dir_all(&dest_abs)?;
    } else if let Some(parent) = dest_abs.parent() {
        fs::create_dir_all(parent)?;
    }

    for src in sources {
        let from = safe_join(src_root, Path::new(src))?;
        let file_name = from
            .file_name()
            .ok_or_else(|| BuildError::UnsafePath(src.clone()))?;
        let to = if multi || dest.ends_with('/') {
            dest_abs.join(file_name)
        } else {
            dest_abs.clone()
        };
        if from.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            if let Some(p) = to.parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn resolve_workdir(current: &Path, next: &Path) -> PathBuf {
    if next.is_absolute() {
        next.to_path_buf()
    } else {
        current.join(next)
    }
}

fn rootfs_join(rootfs: &Path, rel: &Path) -> Result<PathBuf, BuildError> {
    let rel = if rel.is_absolute() {
        PathBuf::from(rel.strip_prefix("/").unwrap_or(rel))
    } else {
        rel.to_path_buf()
    };
    safe_join(rootfs, &rel)
}

fn safe_join(root: &Path, rel: &Path) -> Result<PathBuf, BuildError> {
    let mut out = root.to_path_buf();
    for c in rel.components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(BuildError::UnsafePath(rel.display().to_string()));
            }
        }
    }
    Ok(out)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), BuildError> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let to = dst.join(ent.file_name());
        let ft = ent.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&ent.path(), &to)?;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(ent.path())?;
                let _ = fs::remove_file(&to);
                std::os::unix::fs::symlink(&target, &to)?;
            }
            #[cfg(not(unix))]
            {
                return Err(BuildError::Msg(
                    "symlink copy is not supported on this platform".into(),
                ));
            }
        } else {
            fs::copy(ent.path(), &to)?;
        }
    }
    Ok(())
}

fn commit_image(
    store: &ImageStore,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    tag: Option<&str>,
) -> Result<BuildResult, BuildError> {
    let _lock = store.lock()?;
    let layer_bytes = tar_gzip_dir(rootfs)?;
    let (layer_digest, layer_size) = store.put_blob_bytes(None, &layer_bytes)?;

    let diff_id = sha256_uncompressed_tar(rootfs)?;

    let config = json!({
        "architecture": std::env::consts::ARCH,
        "os": "linux",
        "config": {
            "User": cfg.user.clone().unwrap_or_default(),
            "Env": cfg.env_strings(),
            "Entrypoint": cfg.entrypoint,
            "Cmd": cfg.cmd.clone().unwrap_or_else(|| vec!["/bin/sh".into()]),
            "WorkingDir": cfg.workdir.to_string_lossy(),
            "Labels": cfg.labels,
            "ExposedPorts": cfg.expose.iter().map(|p| (p.clone(), json!({}))).collect::<serde_json::Map<_,_>>(),
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [diff_id]
        },
        "history": [{
            "created_by": "rustrun build",
            "comment": "rustrun image-build"
        }]
    });
    // Fix architecture naming for OCI (x86_64 → amd64).
    let mut config = config;
    if let Some(arch) = config.get_mut("architecture") {
        let a = arch.as_str().unwrap_or("");
        *arch = json!(match a {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        });
    }
    let config_bytes = serde_json::to_vec(&config)?;
    let (config_digest, config_size) = store.put_blob_bytes(None, &config_bytes)?;

    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_OCI_MANIFEST,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest.as_str(),
            "size": config_size as i64
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_digest.as_str(),
            "size": layer_size as i64
        }]
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let (manifest_digest, manifest_size) = store.put_blob_bytes(None, &manifest_bytes)?;
    store.add_index_manifest(Descriptor {
        media_type: MEDIA_OCI_MANIFEST.to_string(),
        digest: manifest_digest.as_str(),
        size: manifest_size as i64,
        annotations: None,
    })?;

    if let Some(tag) = tag {
        let name = rustrun_registry::Reference::parse(tag)
            .map(|r| r.canonical_name())
            .unwrap_or_else(|_| tag.to_string());
        store.tag(&name, &manifest_digest)?;
        return Ok(BuildResult {
            tag: Some(name),
            manifest_digest,
        });
    }
    Ok(BuildResult {
        tag: None,
        manifest_digest,
    })
}

fn tar_gzip_dir(dir: &Path) -> Result<Vec<u8>, BuildError> {
    let raw = pack_tar(dir)?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

fn sha256_uncompressed_tar(dir: &Path) -> Result<String, BuildError> {
    let bytes = pack_tar(dir)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn pack_tar(dir: &Path) -> Result<Vec<u8>, BuildError> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        // Alpine rootfs has dangling symlinks; never follow them while packing.
        builder.follow_symlinks(false);
        append_tree(&mut builder, dir, Path::new(""))?;
        builder
            .finish()
            .map_err(|e| BuildError::Msg(format!("tar finish: {e}")))?;
    }
    Ok(raw)
}

fn append_tree<W: Write>(
    builder: &mut Builder<W>,
    src: &Path,
    arc_prefix: &Path,
) -> Result<(), BuildError> {
    let mut entries: Vec<_> = fs::read_dir(src)?.collect();
    entries.sort_by_key(|e| {
        e.as_ref()
            .map(|d| d.file_name())
            .unwrap_or_default()
    });
    for ent in entries {
        let ent = ent?;
        let path = ent.path();
        let name = if arc_prefix.as_os_str().is_empty() {
            PathBuf::from(ent.file_name())
        } else {
            arc_prefix.join(ent.file_name())
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue, // skip unreadable nodes
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = match fs::read_link(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&meta, tar::HeaderMode::Deterministic);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            if let Err(e) = builder.append_link(&mut header, &name, &target) {
                // Best-effort: skip pathological links
                let _ = e;
            }
        } else if ft.is_dir() {
            builder
                .append_dir(&name, &path)
                .map_err(|e| BuildError::Msg(format!("tar dir {}: {e}", name.display())))?;
            append_tree(builder, &path, &name)?;
        } else if ft.is_file() {
            let mut file = match std::fs::File::open(&path) {
                Ok(f) => f,
                Err(_) => continue,
            };
            builder
                .append_file(&name, &mut file)
                .map_err(|e| BuildError::Msg(format!("tar file {}: {e}", name.display())))?;
        }
        // Skip sockets/devices/fifos for portable image layers.
    }
    Ok(())
}

fn short_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}
