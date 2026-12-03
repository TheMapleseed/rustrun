//! Containerfile / Dockerfile build for rustrun.
//!
//! Each stage's instructions run against one rootfs directory, and the final
//! stage is committed as a single-layer OCI image. `RUN` goes through the
//! OCI runtime when it can and falls back to `chroot`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod parse;
mod rootdir;

pub use parse::{Dockerfile, Instruction, ParseError};

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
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

use rootdir::{Node, RootDir};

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
    Path(#[from] crun_utils::PathError),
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

impl From<libcrun_sys::rustix::io::Errno> for BuildError {
    fn from(errno: libcrun_sys::rustix::io::Errno) -> Self {
        Self::Io(errno.into())
    }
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

/// Build an image from a Dockerfile/Containerfile and store it, tagged when
/// `opts.tag` is set.
///
/// The temporary work directory is removed after a successful build; after
/// a failed instruction it is left in place.
pub fn build_image(
    store: &ImageStore,
    opts: &BuildOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<BuildResult, BuildError> {
    let dockerfile = Dockerfile::parse(&fs::read_to_string(&opts.dockerfile)?)?;
    let mut build = Build::new(store, opts)?;
    build.run(&dockerfile.instructions, progress)?;
    if !build.started {
        build.remove_work_dir();
        return Err(BuildError::MissingFrom);
    }
    if let Some(target) = &opts.target
        && build.current_stage.as_deref() != Some(target.as_str())
        && !build.stages.contains_key(target)
    {
        progress(&format!(
            "warning: target `{target}` may not match final stage"
        ));
    }

    progress("committing image");
    let result = commit_image(store, &build.rootfs, &build.cfg, opts.tag.as_deref())?;
    build.remove_work_dir();
    Ok(result)
}

/// One build in progress: its work directory, the rootfs being built and
/// the image config collected so far.
struct Build<'a> {
    store: &'a ImageStore,
    opts: &'a BuildOptions,
    work: PathBuf,
    rootfs: PathBuf,
    cfg: ImageBuildConfig,
    /// Finished `FROM … AS name` stages, for `COPY --from`.
    stages: BTreeMap<String, PathBuf>,
    /// Name of the stage being built, if it has one.
    current_stage: Option<String>,
    /// Whether a `FROM` has been seen; instructions before it are ignored.
    started: bool,
    /// Digest of what the rootfs holds: the base image's manifest folded
    /// with every step since that changed the rootfs. A cached `RUN` result
    /// is only reused in the state it was made in.
    rootfs_state: String,
}

impl<'a> Build<'a> {
    fn new(store: &'a ImageStore, opts: &'a BuildOptions) -> Result<Self, BuildError> {
        let work = std::env::temp_dir().join(format!("rustrun-build-{}", short_id()));
        fs::create_dir_all(&work)?;
        Ok(Self {
            store,
            opts,
            rootfs: work.join("rootfs"),
            work,
            cfg: ImageBuildConfig::default(),
            stages: BTreeMap::new(),
            current_stage: None,
            started: false,
            rootfs_state: String::new(),
        })
    }

    /// Apply `instructions` in order, stopping at the `FROM` that follows
    /// the `--target` stage.
    fn run(
        &mut self,
        instructions: &[Instruction],
        progress: &mut dyn FnMut(&str),
    ) -> Result<(), BuildError> {
        for instruction in instructions {
            match instruction {
                Instruction::From { image, as_name } => {
                    if self.target_reached() {
                        break;
                    }
                    self.start_stage(image, as_name.clone(), progress)?;
                }
                Instruction::Arg {
                    name,
                    default: Some(default),
                } => {
                    self.cfg.args.insert(name.clone(), default.clone());
                }
                Instruction::Skip { keyword, .. } => {
                    progress(&format!("skipping {keyword} (not implemented yet)"));
                }
                other if self.started => self.apply(other, progress)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn target_reached(&self) -> bool {
        self.started
            && self.opts.target.is_some()
            && self.current_stage.as_deref() == self.opts.target.as_deref()
    }

    /// `FROM`: keep the finished stage (if named) for `COPY --from`, then
    /// replace the rootfs with `image`'s and start from a fresh config.
    fn start_stage(
        &mut self,
        image: &str,
        name: Option<String>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<(), BuildError> {
        if self.started {
            if let Some(finished) = self.current_stage.take() {
                self.save_stage(finished)?;
            }
            remove_dir_if_present(&self.rootfs)?;
        }
        progress(&format!("FROM {image}"));
        ensure_image(self.store, image, progress)?;
        let bundle = self.work.join("from-bundle");
        // Only ever left over from an earlier stage of this build.
        let _ = fs::remove_dir_all(&bundle);
        let base = materialize_bundle(self.store, image, &bundle, None)?;
        remove_dir_if_present(&self.rootfs)?;
        fs::rename(bundle.join("rootfs"), &self.rootfs)?;
        // Only the bundle's config is left; the work dir removal gets it.
        let _ = fs::remove_dir_all(&bundle);
        self.rootfs_state = digest_fields(&[b"FROM", base.manifest_digest.as_str().as_bytes()]);
        self.cfg = ImageBuildConfig::default();
        self.current_stage = name;
        self.started = true;
        Ok(())
    }

    fn save_stage(&mut self, name: String) -> Result<(), BuildError> {
        let snapshot = self.work.join(format!("stage-{name}"));
        if snapshot.exists() {
            let _ = fs::remove_dir_all(&snapshot);
        }
        copy_dir_recursive(&self.rootfs, &snapshot)?;
        self.stages.insert(name, snapshot);
        Ok(())
    }

    /// Every instruction that only runs after a `FROM`.
    fn apply(
        &mut self,
        instruction: &Instruction,
        progress: &mut dyn FnMut(&str),
    ) -> Result<(), BuildError> {
        let cfg = &mut self.cfg;
        match instruction {
            Instruction::Run(cmd) => self.run_command(cmd, progress)?,
            Instruction::Copy {
                sources,
                dest,
                from,
            } => {
                progress(&format!("COPY {} → {dest}", sources.join(" ")));
                let source_root = match from {
                    Some(stage) => self.stages.get(stage).ok_or_else(|| {
                        BuildError::Msg(format!("unknown COPY --from stage `{stage}`"))
                    })?,
                    None => &self.opts.context,
                };
                let source = RootDir::open(source_root)?;
                let copied = sources_digest(&source, sources)?;
                let rootfs = RootDir::open(&self.rootfs)?;
                copy_into_rootfs(&source, &rootfs, sources, dest, &cfg.workdir)?;
                self.record_step(&[b"COPY", dest.as_bytes(), copied.as_bytes()]);
            }
            Instruction::Add { sources, dest } => {
                progress(&format!("ADD {} → {dest}", sources.join(" ")));
                let source = RootDir::open(&self.opts.context)?;
                let copied = sources_digest(&source, sources)?;
                let rootfs = RootDir::open(&self.rootfs)?;
                copy_into_rootfs(&source, &rootfs, sources, dest, &cfg.workdir)?;
                self.record_step(&[b"ADD", dest.as_bytes(), copied.as_bytes()]);
            }
            Instruction::Env(pairs) => {
                for (key, value) in pairs {
                    cfg.set_env(key, value);
                }
            }
            Instruction::Workdir(path) => {
                cfg.workdir = cfg.workdir.join(path);
                RootDir::open(&self.rootfs)?.create_dir(&image_path(&cfg.workdir)?)?;
                self.record_step(&[b"WORKDIR"]);
            }
            Instruction::User(user) => cfg.user = Some(user.clone()),
            Instruction::Expose(ports) => cfg.expose.extend(ports.iter().cloned()),
            Instruction::Entrypoint(args) => cfg.entrypoint = Some(args.clone()),
            Instruction::Cmd(args) => cfg.cmd = Some(args.clone()),
            Instruction::Label(pairs) => cfg.labels.extend(pairs.iter().cloned()),
            Instruction::From { .. } | Instruction::Arg { .. } | Instruction::Skip { .. } => {}
        }
        Ok(())
    }

    /// `RUN`, or restore its result from the layer cache.
    fn run_command(&mut self, cmd: &str, progress: &mut dyn FnMut(&str)) -> Result<(), BuildError> {
        progress(&format!("RUN {cmd}"));
        self.record_step(&[b"RUN", cmd.as_bytes()]);
        if try_restore_layer_cache(self.store, &self.rootfs_state, &self.rootfs, progress)? {
            return Ok(());
        }
        run_in_rootfs(&self.work, &self.rootfs, &self.cfg, cmd, progress)?;
        // The cache only saves time; a build whose cache write fails is
        // still correct.
        let _ = save_layer_cache(self.store, &self.rootfs_state, &self.rootfs);
        Ok(())
    }

    /// Fold a step that changed the rootfs into `rootfs_state`, together
    /// with the settings it ran with.
    fn record_step(&mut self, step: &[&[u8]]) {
        let cfg = &self.cfg;
        let env_count = (cfg.env.len() as u64).to_le_bytes();
        let mut fields: Vec<&[u8]> = vec![
            self.rootfs_state.as_bytes(),
            cfg.workdir.as_os_str().as_encoded_bytes(),
            cfg.user.as_deref().unwrap_or("").as_bytes(),
            &env_count,
        ];
        for (key, value) in &cfg.env {
            fields.extend([key.as_bytes(), value.as_bytes()]);
        }
        fields.extend(step);
        self.rootfs_state = digest_fields(&fields);
    }

    /// Best effort: the directory lives under the temp dir and holds nothing
    /// the caller needs.
    fn remove_work_dir(&self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

#[derive(Debug, Clone)]
struct ImageBuildConfig {
    env: Vec<(String, String)>,
    workdir: PathBuf,
    user: Option<String>,
    expose: Vec<String>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    labels: BTreeMap<String, String>,
    args: BTreeMap<String, String>,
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
            labels: BTreeMap::new(),
            args: BTreeMap::new(),
        }
    }
}

impl ImageBuildConfig {
    /// Set `key`, keeping its position if it is already set.
    fn set_env(&mut self, key: &str, value: &str) {
        match self.env.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value.to_string(),
            None => self.env.push((key.to_string(), value.to_string())),
        }
    }

    fn env_strings(&self) -> Vec<String> {
        self.env.iter().map(|(k, v)| format!("{k}={v}")).collect()
    }
}

/// Pull `image` unless the store already has it.
fn ensure_image(
    store: &ImageStore,
    image: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    let canonical = rustrun_registry::Reference::parse(image)
        .map(|r| r.canonical_name())
        .ok();
    let stored = |name: &str| store.resolve_tag(name).is_ok();
    if canonical.as_deref().is_some_and(stored) || stored(image) {
        return Ok(());
    }
    progress(&format!("pulling {image}"));
    pull_image(store, image, progress)?;
    Ok(())
}

/// Hex SHA-256 of `fields`. Each field is length-prefixed, so different
/// field lists never feed the hash the same bytes.
fn digest_fields(fields: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for field in fields {
        hash_field(&mut hasher, field);
    }
    hex::encode(hasher.finalize())
}

fn hash_field(hasher: &mut Sha256, field: &[u8]) {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field);
}

/// Digest of what `copy_into_rootfs` copies for `sources`: each source's
/// name and its tree (names, file modes and contents, link targets).
fn sources_digest(source: &RootDir, sources: &[String]) -> Result<String, BuildError> {
    let mut hasher = Sha256::new();
    for name in sources {
        hash_field(&mut hasher, name.as_bytes());
        hash_node(&mut hasher, source.node(&image_path(Path::new(name))?)?)?;
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_node(hasher: &mut Sha256, node: Node) -> Result<(), BuildError> {
    match node {
        Node::Dir(dir) => {
            let names = rootdir::entries(&dir)?;
            hash_field(hasher, b"dir");
            hash_field(hasher, &(names.len() as u64).to_le_bytes());
            for name in names {
                hash_field(hasher, name.as_encoded_bytes());
                hash_node(hasher, rootdir::child(&dir, &name)?)?;
            }
        }
        Node::File { mut file, mode } => {
            let mut content = Sha256::new();
            std::io::copy(&mut file, &mut HashWriter(&mut content))?;
            hash_field(hasher, b"file");
            hash_field(hasher, &mode.to_le_bytes());
            hash_field(hasher, &content.finalize());
        }
        Node::Link(target) => {
            hash_field(hasher, b"link");
            hash_field(hasher, target.as_os_str().as_encoded_bytes());
        }
        Node::Special => hash_field(hasher, b"special"),
    }
    Ok(())
}

/// Feeds what is written to it into a hash.
struct HashWriter<'a>(&'a mut Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn cache_blob_path(store: &ImageStore, key: &str) -> PathBuf {
    store
        .root()
        .join("build-cache")
        .join(format!("{key}.tar.gz"))
}

/// Replace `rootfs` with the cached result for `key`; `false` on a miss.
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
    remove_dir_if_present(rootfs)?;
    fs::create_dir_all(rootfs)?;
    let archive = flate2::read::GzDecoder::new(fs::File::open(&path)?);
    tar::Archive::new(archive).unpack(rootfs)?;
    Ok(true)
}

fn save_layer_cache(store: &ImageStore, key: &str, rootfs: &Path) -> Result<(), BuildError> {
    fs::create_dir_all(store.root().join("build-cache"))?;
    let path = cache_blob_path(store, key);
    let tmp = path.with_extension("tmp");
    let mut builder = Builder::new(GzEncoder::new(fs::File::create(&tmp)?, Compression::fast()));
    // Absolute links in the rootfs point into the image, not at the host.
    builder.follow_symlinks(false);
    builder.append_dir_all(".", rootfs)?;
    builder.into_inner()?.finish()?;
    fs::rename(tmp, path)?;
    Ok(())
}

/// Run `cmd` with `/bin/sh -c` in the rootfs. `RUSTRUN_BUILD_RUN` picks how:
/// `oci` (the runtime only), `chroot`, or `auto` (the runtime, falling back
/// to chroot when it fails).
fn run_in_rootfs(
    work: &Path,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    cmd: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    let mode = std::env::var("RUSTRUN_BUILD_RUN").unwrap_or_else(|_| "auto".into());
    if mode == "oci" || mode == "auto" {
        match run_via_oci(work, rootfs, cfg, cmd, progress) {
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
    command
        .arg(rootfs)
        .args(["/bin/sh", "-c", &shell_cmd])
        .envs(cfg.env.iter().map(|(k, v)| (k, v)));
    progress(&format!("chroot RUN: {shell_cmd}"));
    let out = command.output()?;
    if !out.status.success() {
        return Err(BuildError::RunFailed {
            status: out.status.code().unwrap_or(1),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Run `cmd` as a throwaway OCI container: the rootfs is moved into a
/// temporary bundle and moved back afterwards. Host network, no user
/// namespace, no cgroup.
#[cfg(target_os = "linux")]
fn run_via_oci(
    work: &Path,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    cmd: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    use rustrun_engine::EngineError;

    let bundle = work.join(format!("run-bundle-{}", short_id()));
    fs::create_dir_all(&bundle)?;
    let bundle_rootfs = bundle.join("rootfs");
    remove_dir_if_present(&bundle_rootfs)?;
    move_dir(rootfs, &bundle_rootfs)?;

    let shell_cmd = format!("cd {} && {cmd}", cfg.workdir.display());
    let config = run_config(cfg, &shell_cmd)?;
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
    // The container has exited; deleting its state is cleanup only.
    let _ = ctx.delete(&id, true);
    if code != 0 {
        // The build fails with the exit status either way; moving the
        // rootfs back only keeps the work dir inspectable.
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
    // Leftovers inside the work dir, which is removed after the build.
    let _ = fs::remove_dir_all(&bundle);
    Ok(())
}

/// The runtime's default spec, changed to run `shell_cmd` with the build
/// environment, a writable rootfs, the host network and no user namespace.
#[cfg(target_os = "linux")]
fn run_config(cfg: &ImageBuildConfig, shell_cmd: &str) -> Result<serde_json::Value, BuildError> {
    let mut config: serde_json::Value =
        serde_json::from_str(&crun_rs::default_spec_json(true, true))
            .map_err(|e| BuildError::Msg(e.to_string()))?;
    if let Some(process) = config.get_mut("process") {
        process["terminal"] = json!(false);
        process["args"] = json!(["/bin/sh", "-c", shell_cmd]);
        process["cwd"] = json!("/");
        process["env"] = json!(cfg.env_strings());
        if let Some(uid) = cfg
            .user
            .as_deref()
            .and_then(|user| user.parse::<u32>().ok())
        {
            process["user"] = json!({ "uid": uid, "gid": uid });
        }
    }
    if let Some(root) = config.get_mut("root") {
        root["path"] = json!("rootfs");
        root["readonly"] = json!(false);
    }
    if let Some(namespaces) = config
        .get_mut("linux")
        .and_then(|linux| linux.get_mut("namespaces"))
        .and_then(|n| n.as_array_mut())
    {
        namespaces.retain(|n| {
            !matches!(
                n.get("type").and_then(|t| t.as_str()),
                Some("network" | "user")
            )
        });
    }
    Ok(config)
}

#[cfg(not(target_os = "linux"))]
fn run_via_oci(
    _work: &Path,
    _rootfs: &Path,
    _cfg: &ImageBuildConfig,
    _cmd: &str,
    _progress: &mut dyn FnMut(&str),
) -> Result<(), BuildError> {
    Err(BuildError::Msg("OCI RUN is Linux-only".into()))
}

/// Rename `from` to `to`, copying instead when they are on different
/// filesystems.
#[cfg(target_os = "linux")]
fn move_dir(from: &Path, to: &Path) -> Result<(), BuildError> {
    if fs::rename(from, to).is_err() {
        copy_dir_recursive(from, to)?;
        fs::remove_dir_all(from)?;
    }
    Ok(())
}

/// `COPY` / `ADD`: copy `sources` from `source` to `dest` in the rootfs.
/// With several sources, or a `dest` ending in `/`, `dest` is a directory
/// that receives each source by name.
fn copy_into_rootfs(
    source: &RootDir,
    rootfs: &RootDir,
    sources: &[String],
    dest: &str,
    workdir: &Path,
) -> Result<(), BuildError> {
    let dest_path = image_path(&workdir.join(dest))?;
    let into_directory = sources.len() > 1 || dest.ends_with('/');
    if into_directory {
        rootfs.create_dir(&dest_path)?;
    }

    for name in sources {
        let source_path = image_path(Path::new(name))?;
        let to = if into_directory {
            // `.` names the source tree itself.
            let file_name = match source_path.rsplit_once('/') {
                Some((_, last)) if !last.is_empty() => last,
                _ => source.name()?,
            };
            image_path(&Path::new(&dest_path).join(file_name))?
        } else {
            dest_path.clone()
        };
        if let Some((parent, _)) = to.rsplit_once('/') {
            rootfs.create_dir(if parent.is_empty() { "/" } else { parent })?;
        }
        copy_node(source.node(&source_path)?, rootfs, &to)?;
    }
    Ok(())
}

/// Copy `node` to `to` in `rootfs`: directories recursively, files with
/// their mode, links as links.
fn copy_node(node: Node, rootfs: &RootDir, to: &str) -> Result<(), BuildError> {
    match node {
        Node::Dir(dir) => {
            rootfs.create_dir(to)?;
            for name in rootdir::entries(&dir)? {
                let child_to = image_path(&Path::new(to).join(&name))?;
                copy_node(rootdir::child(&dir, &name)?, rootfs, &child_to)?;
            }
        }
        Node::File { mut file, mode } => {
            let mut copy = rootfs.create_file(to)?;
            std::io::copy(&mut file, &mut copy)?;
            // After the write, which may clear set-id bits.
            copy.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        Node::Link(target) => rootfs.create_link(to, &target)?,
        Node::Special => {
            return Err(BuildError::Msg(format!(
                "cannot copy `{to}`: fifos, sockets and devices are not copied"
            )));
        }
    }
    Ok(())
}

/// `path` as an absolute path inside an image (or the build context), with
/// `.` dropped and `..` refused. Relative paths are taken from the root.
fn image_path(path: &Path) -> Result<String, BuildError> {
    let mut out = String::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                out.push('/');
                out.push_str(rootdir::utf8(part)?);
            }
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(BuildError::UnsafePath(path.display().to_string()));
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

fn remove_dir_if_present(path: &Path) -> Result<(), BuildError> {
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

/// Copy a directory tree, recreating symlinks rather than following them.
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), BuildError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if file_type.is_symlink() {
            let target = fs::read_link(entry.path())?;
            // `to` usually does not exist; if it cannot be removed,
            // `symlink` reports the error.
            let _ = fs::remove_file(&to);
            std::os::unix::fs::symlink(&target, &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// Store the rootfs as a one-layer OCI image (layer, config, manifest),
/// list it in `index.json` and tag it.
fn commit_image(
    store: &ImageStore,
    rootfs: &Path,
    cfg: &ImageBuildConfig,
    tag: Option<&str>,
) -> Result<BuildResult, BuildError> {
    let _lock = store.lock()?;
    let layer_tar = pack_tar(rootfs)?;
    let diff_id = format!("sha256:{}", hex::encode(Sha256::digest(&layer_tar)));
    let (layer_digest, layer_size) = store.put_blob_bytes(None, &gzip(&layer_tar)?)?;

    let exposed_ports: serde_json::Map<_, _> = cfg
        .expose
        .iter()
        .map(|port| (port.clone(), json!({})))
        .collect();
    let config = json!({
        "architecture": oci_architecture(),
        "os": "linux",
        "config": {
            "User": cfg.user.clone().unwrap_or_default(),
            "Env": cfg.env_strings(),
            "Entrypoint": cfg.entrypoint,
            "Cmd": cfg.cmd.clone().unwrap_or_else(|| vec!["/bin/sh".into()]),
            "WorkingDir": cfg.workdir.to_string_lossy(),
            "Labels": cfg.labels,
            "ExposedPorts": exposed_ports,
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

    let tag = tag.map(|tag| {
        rustrun_registry::Reference::parse(tag)
            .map(|r| r.canonical_name())
            .unwrap_or_else(|_| tag.to_string())
    });
    if let Some(name) = &tag {
        store.tag(name, &manifest_digest)?;
    }
    Ok(BuildResult {
        tag,
        manifest_digest,
    })
}

/// This host's architecture under its OCI (Go) name.
fn oci_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>, BuildError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

/// `dir` as an uncompressed tar with entries in name order and normalised
/// metadata, so the same tree always gives the same layer digest.
fn pack_tar(dir: &Path) -> Result<Vec<u8>, BuildError> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        // Images contain dangling symlinks (Alpine has several); they are
        // stored as links, never followed.
        builder.follow_symlinks(false);
        append_tree(&mut builder, dir, Path::new(""))?;
        builder
            .finish()
            .map_err(|e| BuildError::Msg(format!("tar finish: {e}")))?;
    }
    Ok(raw)
}

/// Append `src` to the archive under `arc_prefix`. Regular files,
/// directories and symlinks are stored; sockets, devices and fifos are left
/// out of image layers. Entries that cannot be read, and symlinks that
/// cannot be encoded, are skipped.
fn append_tree<W: Write>(
    builder: &mut Builder<W>,
    src: &Path,
    arc_prefix: &Path,
) -> Result<(), BuildError> {
    let mut entries: Vec<_> = fs::read_dir(src)?.collect();
    entries.sort_by_key(|e| e.as_ref().map(|d| d.file_name()).unwrap_or_default());
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = arc_prefix.join(entry.file_name());
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let Ok(target) = fs::read_link(&path) else {
                continue;
            };
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&meta, tar::HeaderMode::Deterministic);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            // A link the tar format cannot encode is left out of the layer.
            let _ = builder.append_link(&mut header, &name, &target);
        } else if file_type.is_dir() {
            builder
                .append_dir(&name, &path)
                .map_err(|e| BuildError::Msg(format!("tar dir {}: {e}", name.display())))?;
            append_tree(builder, &path, &name)?;
        } else if file_type.is_file() {
            let Ok(mut file) = fs::File::open(&path) else {
                continue;
            };
            builder
                .append_file(&name, &mut file)
                .map_err(|e| BuildError::Msg(format!("tar file {}: {e}", name.display())))?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_cache_keeps_symlinks_as_links() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().join("store")).unwrap();
        let host_file = dir.path().join("host-secret");
        fs::write(&host_file, "secret").unwrap();
        let rootfs = dir.path().join("rootfs");
        fs::create_dir(&rootfs).unwrap();
        std::os::unix::fs::symlink(&host_file, rootfs.join("leak")).unwrap();

        save_layer_cache(&store, "key", &rootfs).unwrap();
        let restored = dir.path().join("restored");
        assert!(try_restore_layer_cache(&store, "key", &restored, &mut |_| {}).unwrap());

        let leak = restored.join("leak");
        assert!(
            fs::symlink_metadata(&leak)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&leak).unwrap(), host_file);
    }

    fn build_on<'a>(store: &'a ImageStore, opts: &'a BuildOptions, base: &str) -> Build<'a> {
        let work = opts.context.join(format!("work-{base}"));
        let rootfs = work.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        fs::write(rootfs.join(format!("from-{base}")), "").unwrap();
        Build {
            store,
            opts,
            rootfs,
            work,
            cfg: ImageBuildConfig::default(),
            stages: BTreeMap::new(),
            current_stage: None,
            started: true,
            rootfs_state: digest_fields(&[b"FROM", base.as_bytes()]),
        }
    }

    #[test]
    fn cached_run_is_reused_only_in_the_same_rootfs_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().join("store")).unwrap();
        let opts = BuildOptions {
            tag: None,
            dockerfile: dir.path().join("Dockerfile"),
            context: dir.path().to_path_buf(),
            target: None,
        };
        let mut alpine = build_on(&store, &opts, "alpine");
        alpine.record_step(&[b"RUN", b"true"]);
        save_layer_cache(&store, &alpine.rootfs_state, &alpine.rootfs).unwrap();

        let mut debian = build_on(&store, &opts, "debian");
        debian.record_step(&[b"RUN", b"true"]);
        assert!(
            !try_restore_layer_cache(&store, &debian.rootfs_state, &debian.rootfs, &mut |_| {})
                .unwrap()
        );
        assert!(debian.rootfs.join("from-debian").exists());

        let mut again = build_on(&store, &opts, "alpine");
        again.record_step(&[b"RUN", b"true"]);
        assert_eq!(again.rootfs_state, alpine.rootfs_state);

        let mut copied_first = build_on(&store, &opts, "alpine");
        copied_first.record_step(&[b"COPY", b"/app", b"digest"]);
        copied_first.record_step(&[b"RUN", b"true"]);
        assert_ne!(copied_first.rootfs_state, alpine.rootfs_state);

        let mut other_env = build_on(&store, &opts, "alpine");
        other_env.cfg.set_env("A", "1");
        other_env.record_step(&[b"RUN", b"true"]);
        assert_ne!(other_env.rootfs_state, alpine.rootfs_state);
    }

    #[test]
    fn copy_and_workdir_resolve_links_inside_the_tree() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "secret").unwrap();
        let rootfs_path = dir.path().join("rootfs");
        fs::create_dir_all(rootfs_path.join("usr")).unwrap();
        symlink(&outside, rootfs_path.join("app")).unwrap();
        symlink(&outside, rootfs_path.join("usr/lib")).unwrap();
        let context_path = dir.path().join("context");
        fs::create_dir_all(context_path.join("tree/sub")).unwrap();
        fs::create_dir_all(context_path.join("libs/lib")).unwrap();
        fs::write(context_path.join("file"), "x").unwrap();
        fs::write(context_path.join("tree/sub/f"), "y").unwrap();
        fs::write(context_path.join("libs/lib/evil"), "z").unwrap();
        let stage_path = dir.path().join("stage");
        fs::create_dir(&stage_path).unwrap();
        symlink(&secret, stage_path.join("leak")).unwrap();

        let context = RootDir::open(&context_path).unwrap();
        let rootfs = RootDir::open(&rootfs_path).unwrap();
        let stage = RootDir::open(&stage_path).unwrap();
        let workdir = Path::new("/");
        let copy = |source: &RootDir, name: &str, dest: &str| {
            copy_into_rootfs(source, &rootfs, &[name.to_string()], dest, workdir)
        };
        let nothing_outside = || fs::read_dir(&outside).unwrap().next().is_none();

        // The links' targets do not exist inside the rootfs yet.
        let _ = copy(&context, "file", "/app/file");
        let _ = copy(&context, "tree", "/app/");
        let _ = copy(&context, "libs", "/usr");
        let _ = rootfs.create_dir(&image_path(Path::new("/app/work")).unwrap());
        assert!(nothing_outside());
        assert!(copy(&stage, "leak", "/x").is_err());
        assert!(!rootfs_path.join("x").exists());

        let inside = rootfs_path.join(outside.strip_prefix("/").unwrap());
        fs::create_dir_all(&inside).unwrap();
        copy(&context, "file", "/app/file").unwrap();
        copy(&context, "tree", "/app/").unwrap();
        copy(&context, "libs", "/usr").unwrap();
        rootfs
            .create_dir(&image_path(Path::new("/app/work")).unwrap())
            .unwrap();
        assert!(nothing_outside());
        assert_eq!(fs::read_to_string(inside.join("file")).unwrap(), "x");
        assert_eq!(fs::read_to_string(inside.join("tree/sub/f")).unwrap(), "y");
        assert_eq!(fs::read_to_string(inside.join("evil")).unwrap(), "z");
        assert!(inside.join("work").is_dir());
    }

    #[test]
    fn copy_keeps_modes_and_links_and_refuses_fifos() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let context_path = dir.path().join("context");
        fs::create_dir_all(context_path.join("app")).unwrap();
        fs::write(context_path.join("app/run"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(
            context_path.join("app/run"),
            fs::Permissions::from_mode(0o751),
        )
        .unwrap();
        symlink("/etc/hosts", context_path.join("app/hosts")).unwrap();
        let rootfs_path = dir.path().join("rootfs");
        fs::create_dir(&rootfs_path).unwrap();
        let context = RootDir::open(&context_path).unwrap();
        let rootfs = RootDir::open(&rootfs_path).unwrap();

        copy_into_rootfs(&context, &rootfs, &["app".into()], "/opt/", Path::new("/")).unwrap();
        let run = fs::metadata(rootfs_path.join("opt/app/run")).unwrap();
        assert_eq!(run.permissions().mode() & 0o7777, 0o751);
        assert_eq!(
            fs::read_link(rootfs_path.join("opt/app/hosts")).unwrap(),
            Path::new("/etc/hosts")
        );

        libcrun_sys::rustix::fs::mknodat(
            libcrun_sys::rustix::fs::CWD,
            context_path.join("pipe"),
            libcrun_sys::rustix::fs::FileType::Fifo,
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o600),
            0,
        )
        .unwrap();
        assert!(
            copy_into_rootfs(&context, &rootfs, &["pipe".into()], "/pipe", Path::new("/")).is_err()
        );
    }

    #[test]
    fn sources_digest_follows_content_mode_and_links() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let context = dir.path();
        fs::create_dir(context.join("app")).unwrap();
        fs::write(context.join("app/main"), "one").unwrap();
        std::os::unix::fs::symlink("main", context.join("app/link")).unwrap();
        let sources = ["app".to_string()];
        let root = RootDir::open(context).unwrap();
        let digest = || sources_digest(&root, &sources).unwrap();

        let first = digest();
        assert_eq!(digest(), first);
        fs::write(context.join("app/main"), "two").unwrap();
        let changed_content = digest();
        assert_ne!(changed_content, first);
        fs::set_permissions(context.join("app/main"), fs::Permissions::from_mode(0o700)).unwrap();
        let changed_mode = digest();
        assert_ne!(changed_mode, changed_content);
        fs::remove_file(context.join("app/link")).unwrap();
        std::os::unix::fs::symlink("other", context.join("app/link")).unwrap();
        assert_ne!(digest(), changed_mode);
        assert!(sources_digest(&root, &["../x".to_string()]).is_err());
    }
}
