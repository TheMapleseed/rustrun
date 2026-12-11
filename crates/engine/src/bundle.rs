//! Map OCI image config → runtime bundle (`config.json` + `rootfs/`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use rustrun_image_store::{ContentDigest, ImageStore};

use crate::error::EngineError;
use crate::unpack::unpack_layers;

#[derive(Debug, Deserialize)]
struct ImageManifest {
    config: Digested,
    layers: Vec<Digested>,
}

#[derive(Debug, Deserialize)]
struct Digested {
    digest: String,
}

#[derive(Debug, Deserialize)]
struct ImageConfig {
    #[serde(default, rename = "architecture")]
    #[allow(dead_code)]
    architecture: Option<String>,
    #[serde(default)]
    config: Option<ConfigBody>,
    #[serde(default)]
    #[allow(dead_code)]
    rootfs: Option<RootfsMeta>,
}

#[derive(Debug, Deserialize)]
struct ConfigBody {
    #[serde(default, rename = "User")]
    user: Option<String>,
    #[serde(default, rename = "Env")]
    env: Option<Vec<String>>,
    #[serde(default, rename = "Entrypoint")]
    entrypoint: Option<Vec<String>>,
    #[serde(default, rename = "Cmd")]
    cmd: Option<Vec<String>>,
    #[serde(default, rename = "WorkingDir")]
    working_dir: Option<String>,
    #[serde(default, rename = "Labels")]
    labels: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, rename = "ExposedPorts")]
    exposed_ports: Option<std::collections::BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
struct RootfsMeta {
    #[serde(default)]
    #[allow(dead_code)]
    diff_ids: Option<Vec<String>>,
}

/// Prepared OCI runtime bundle directory.
#[derive(Debug)]
pub struct Bundle {
    pub path: PathBuf,
    /// Manifest of the image the rootfs was unpacked from.
    pub manifest_digest: ContentDigest,
}

/// Build a runtime bundle from a local image tag or digest name.
pub fn materialize_bundle(
    store: &ImageStore,
    image: &str,
    bundle_dir: &Path,
    cmd_override: Option<&[String]>,
) -> Result<Bundle, EngineError> {
    let manifest_digest = resolve_manifest(store, image)?;
    let manifest_bytes = store.read_blob(&manifest_digest)?;
    let manifest: ImageManifest = serde_json::from_slice(&manifest_bytes)?;

    let mut layers = Vec::new();
    for layer in &manifest.layers {
        layers.push(ContentDigest::parse(&layer.digest)?);
    }

    let config_digest = ContentDigest::parse(&manifest.config.digest)?;
    let config_bytes = store.read_blob(&config_digest)?;
    let image_config: ImageConfig = serde_json::from_slice(&config_bytes)?;

    let rootfs = bundle_dir.join("rootfs");
    if rootfs.exists() {
        fs::remove_dir_all(&rootfs)?;
    }
    fs::create_dir_all(bundle_dir)?;
    unpack_layers(store, &layers, &rootfs)?;

    let config_json = build_runtime_config(&image_config, cmd_override)?;
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_vec_pretty(&config_json)?,
    )?;

    Ok(Bundle {
        path: bundle_dir.to_path_buf(),
        manifest_digest,
    })
}

/// Return ExposedPorts keys from a local image (`80/tcp`, …).
pub fn image_exposed_ports(store: &ImageStore, image: &str) -> Result<Vec<String>, EngineError> {
    let manifest_digest = resolve_manifest(store, image)?;
    let manifest_bytes = store.read_blob(&manifest_digest)?;
    let manifest: ImageManifest = serde_json::from_slice(&manifest_bytes)?;
    let config_digest = ContentDigest::parse(&manifest.config.digest)?;
    let config_bytes = store.read_blob(&config_digest)?;
    let image_config: ImageConfig = serde_json::from_slice(&config_bytes)?;
    Ok(image_config
        .config
        .and_then(|c| c.exposed_ports)
        .map(|m| m.into_keys().collect())
        .unwrap_or_default())
}

fn resolve_manifest(store: &ImageStore, image: &str) -> Result<ContentDigest, EngineError> {
    if let Ok(d) = ContentDigest::parse(image)
        && store.has_blob(&d)
    {
        return Ok(d);
    }
    // Try canonical and raw tag forms.
    let candidates = [image.to_string(), normalize_short_name(image)];
    for c in &candidates {
        if let Ok(d) = store.resolve_tag(c) {
            return Ok(d);
        }
    }
    // Reference parse → canonical
    if let Ok(r) = rustrun_registry::Reference::parse(image)
        && let Ok(d) = store.resolve_tag(&r.canonical_name())
    {
        return Ok(d);
    }
    Err(EngineError::ImageNotFound(image.to_string()))
}

fn normalize_short_name(image: &str) -> String {
    if let Ok(r) = rustrun_registry::Reference::parse(image) {
        r.canonical_name()
    } else {
        image.to_string()
    }
}

fn build_runtime_config(
    image: &ImageConfig,
    cmd_override: Option<&[String]>,
) -> Result<Value, EngineError> {
    let body = image.config.as_ref();
    let mut args: Vec<String> = Vec::new();
    if let Some(body) = body {
        if let Some(ep) = &body.entrypoint {
            args.extend(ep.clone());
        }
        if let Some(over) = cmd_override {
            if !over.is_empty() {
                // Docker semantics: override replaces CMD; entrypoint kept.
                if body.entrypoint.is_some() {
                    args.extend(over.iter().cloned());
                } else {
                    args = over.to_vec();
                }
            } else if let Some(cmd) = &body.cmd {
                args.extend(cmd.clone());
            }
        } else if let Some(cmd) = &body.cmd {
            args.extend(cmd.clone());
        }
    } else if let Some(over) = cmd_override {
        args = over.to_vec();
    }
    if args.is_empty() {
        args = vec!["/bin/sh".into()];
    }

    let cwd = body
        .and_then(|b| b.working_dir.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".into());
    let mut env = body.and_then(|b| b.env.clone()).unwrap_or_else(|| {
        vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()]
    });
    if !env.iter().any(|e| e.starts_with("TERM=")) {
        env.push("TERM=xterm".into());
    }
    let (uid, gid) = parse_user(body.and_then(|b| b.user.as_deref()));

    // Image Labels are metadata. Never promote runtime-control annotation
    // keys (S-A1): an image must not set `run.oci.*`, CRIU config, wasm
    // handler selection, or CRI sandbox type via Labels alone.
    let mut annotations = serde_json::Map::new();
    if let Some(labels) = body.and_then(|b| b.labels.as_ref()) {
        for (k, v) in labels {
            if label_safe_for_runtime_annotation(k) {
                annotations.insert(k.clone(), json!(v));
            }
        }
    }

    // Start from the same default as `rustrun spec` so mounts/namespaces match
    // the runtime (avoids incomplete configs that fail create).
    let mut config = base_runtime_spec()?;
    if let Some(process) = config.get_mut("process") {
        process["terminal"] = json!(false);
        process["user"] = json!({ "uid": uid, "gid": gid });
        process["args"] = json!(args);
        process["env"] = json!(env);
        process["cwd"] = json!(cwd);
    }
    if let Some(root) = config.get_mut("root") {
        root["path"] = json!("rootfs");
        root["readonly"] = json!(false);
    }
    config["hostname"] = json!("rustrun");
    if !annotations.is_empty() {
        config["annotations"] = Value::Object(annotations);
    }
    Ok(config)
}

fn base_runtime_spec() -> Result<Value, EngineError> {
    #[cfg(target_os = "linux")]
    {
        let raw = crun_rs::default_spec_json(true, true);
        Ok(serde_json::from_str(&raw)?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Host check builds: enough structure for unit tests; Linux uses libcrun.
        Ok(json!({
            "ociVersion": "1.0.0",
            "process": {
                "terminal": false,
                "user": { "uid": 0, "gid": 0 },
                "args": ["sh"],
                "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
                "cwd": "/"
            },
            "root": { "path": "rootfs", "readonly": false },
            "hostname": "rustrun",
            "mounts": [],
            "linux": { "namespaces": [] }
        }))
    }
}

fn parse_user(user: Option<&str>) -> (u32, u32) {
    let Some(user) = user.filter(|s| !s.is_empty()) else {
        return (0, 0);
    };
    // Numeric `uid:gid` or `uid` only; name-based users stay root until passwd map exists.
    let mut parts = user.split(':');
    let uid = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let gid = parts.next().and_then(|s| s.parse().ok()).unwrap_or(uid);
    (uid, gid)
}

/// Labels that would become OCI annotations and change runtime behaviour.
///
/// Prefixes match `libcrun` `UNSAFE_ANNOTATION_PREFIXES` / features JSON
/// `potentiallyUnsafeConfigAnnotations` (plus a broader wasm-image prefix so
/// any `module.wasm.image/…` label is kept out of the runtime config).
fn label_safe_for_runtime_annotation(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    const BLOCKED_PREFIXES: &[&str] = &[
        "run.oci.",
        "org.criu.",
        "krun.",
        "module.wasm.image/",
        "io.kubernetes.cri.",
    ];
    !BLOCKED_PREFIXES.iter().any(|p| k.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_runtime_control_labels() {
        assert!(!label_safe_for_runtime_annotation(
            "run.oci.hooks.stdout"
        ));
        assert!(!label_safe_for_runtime_annotation(
            "run.oci.keep_original_groups"
        ));
        assert!(!label_safe_for_runtime_annotation("run.oci.handler"));
        assert!(!label_safe_for_runtime_annotation("run.oci.seccomp.plugins"));
        assert!(!label_safe_for_runtime_annotation("org.criu.config"));
        assert!(!label_safe_for_runtime_annotation(
            "module.wasm.image/variant"
        ));
        assert!(!label_safe_for_runtime_annotation(
            "io.kubernetes.cri.container-type"
        ));
        assert!(!label_safe_for_runtime_annotation("krun.use_passt"));
        assert!(!label_safe_for_runtime_annotation("krun.nested_virt"));
        assert!(!label_safe_for_runtime_annotation("krun.tap_name"));
        // Case-insensitive: image authors can vary label case.
        assert!(!label_safe_for_runtime_annotation("Run.OCI.Handler"));
        assert!(!label_safe_for_runtime_annotation("Krun.Cpus"));
    }

    #[test]
    fn allows_ordinary_labels() {
        assert!(label_safe_for_runtime_annotation("maintainer"));
        assert!(label_safe_for_runtime_annotation("org.opencontainers.image.title"));
        assert!(label_safe_for_runtime_annotation("com.example.app"));
    }

    #[test]
    fn build_runtime_config_drops_unsafe_labels() {
        let image = ImageConfig {
            architecture: None,
            config: Some(ConfigBody {
                user: None,
                env: None,
                entrypoint: None,
                cmd: Some(vec!["/bin/true".into()]),
                working_dir: None,
                labels: Some(
                    [
                        ("maintainer".into(), "ok".into()),
                        ("run.oci.handler".into(), "wasm".into()),
                        ("org.criu.config".into(), "/tmp/evil".into()),
                    ]
                    .into_iter()
                    .collect(),
                ),
                exposed_ports: None,
            }),
            rootfs: None,
        };
        let cfg = build_runtime_config(&image, None).unwrap();
        let ann = cfg["annotations"].as_object().unwrap();
        assert_eq!(ann.get("maintainer").and_then(|v| v.as_str()), Some("ok"));
        assert!(!ann.contains_key("run.oci.handler"));
        assert!(!ann.contains_key("org.criu.config"));
    }
}
