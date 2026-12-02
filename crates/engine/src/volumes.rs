//! Named volumes and `--mount` / `-v` for engine run.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::EngineError;

pub struct VolumeStore {
    root: PathBuf,
}

impl VolumeStore {
    pub fn open(store_root: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let root = store_root.into().join("volumes");
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn data_path(&self, name: &str) -> PathBuf {
        self.root.join(name).join("_data")
    }

    pub fn create(&self, name: &str) -> Result<PathBuf, EngineError> {
        validate_name(name)?;
        let data = self.data_path(name);
        fs::create_dir_all(&data)?;
        Ok(data)
    }

    pub fn ensure(&self, name: &str) -> Result<PathBuf, EngineError> {
        self.create(name)
    }

    pub fn remove(&self, name: &str) -> Result<(), EngineError> {
        validate_name(name)?;
        let dir = self.root.join(name);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<String>, EngineError> {
        let mut out = Vec::new();
        let rd = match fs::read_dir(&self.root) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for ent in rd {
            let ent = ent?;
            if ent.file_type()?.is_dir() {
                out.push(ent.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }
}

fn validate_name(name: &str) -> Result<(), EngineError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(EngineError::Msg(format!("invalid volume name `{name}`")));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
    Bind,
    Volume,
    Tmpfs,
}

/// Parsed `-v` / `--mount` into an OCI mount.
#[derive(Debug, Clone)]
pub struct VolumeMount {
    pub kind: MountKind,
    pub source: Option<PathBuf>,
    pub destination: String,
    pub read_only: bool,
    pub named: Option<String>,
    pub tmpfs_size: Option<String>,
    pub tmpfs_mode: Option<String>,
}

impl VolumeMount {
    /// Docker-style `-v` specs.
    pub fn parse(spec: &str, vols: &VolumeStore) -> Result<Self, EngineError> {
        let (spec, read_only) = if let Some(rest) = spec.strip_suffix(":ro") {
            (rest, true)
        } else if let Some(rest) = spec.strip_suffix(":rw") {
            (rest, false)
        } else {
            (spec, false)
        };
        let parts: Vec<&str> = spec.splitn(2, ':').collect();
        match parts.as_slice() {
            [dest] => {
                let name = format!("anon-{}", crate::state::now_unix());
                let source = vols.ensure(&name)?;
                Ok(Self {
                    kind: MountKind::Volume,
                    source: Some(source),
                    destination: (*dest).to_string(),
                    read_only,
                    named: Some(name),
                    tmpfs_size: None,
                    tmpfs_mode: None,
                })
            }
            [src, dest] => {
                if src.starts_with('/') || src.starts_with('.') {
                    let source = PathBuf::from(src);
                    if !source.exists() {
                        fs::create_dir_all(&source)?;
                    }
                    Ok(Self {
                        kind: MountKind::Bind,
                        source: Some(source),
                        destination: (*dest).to_string(),
                        read_only,
                        named: None,
                        tmpfs_size: None,
                        tmpfs_mode: None,
                    })
                } else {
                    let source = vols.ensure(src)?;
                    Ok(Self {
                        kind: MountKind::Volume,
                        source: Some(source),
                        destination: (*dest).to_string(),
                        read_only,
                        named: Some((*src).to_string()),
                        tmpfs_size: None,
                        tmpfs_mode: None,
                    })
                }
            }
            _ => Err(EngineError::Msg(format!("invalid -v spec `{spec}`"))),
        }
    }

    /// Docker-style `--mount type=bind,source=...,target=...`.
    pub fn parse_mount(spec: &str, vols: &VolumeStore) -> Result<Self, EngineError> {
        let mut kind = None;
        let mut source = None;
        let mut target = None;
        let mut read_only = false;
        let mut tmpfs_size = None;
        let mut tmpfs_mode = None;
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "type" => {
                        kind = Some(match v {
                            "bind" => MountKind::Bind,
                            "volume" => MountKind::Volume,
                            "tmpfs" => MountKind::Tmpfs,
                            other => {
                                return Err(EngineError::Msg(format!(
                                    "unsupported --mount type `{other}`"
                                )));
                            }
                        });
                    }
                    "source" | "src" => source = Some(v.to_string()),
                    "target" | "dst" | "destination" => target = Some(v.to_string()),
                    "readonly" | "ro" => read_only = v != "false" && v != "0",
                    "tmpfs-size" | "size" => tmpfs_size = Some(v.to_string()),
                    "tmpfs-mode" | "mode" => tmpfs_mode = Some(v.to_string()),
                    _ => {}
                }
            } else if part == "readonly" || part == "ro" {
                read_only = true;
            }
        }
        let destination =
            target.ok_or_else(|| EngineError::Msg(format!("--mount missing target: `{spec}`")))?;
        let kind = kind.unwrap_or(MountKind::Volume);
        match kind {
            MountKind::Tmpfs => Ok(Self {
                kind,
                source: None,
                destination,
                read_only,
                named: None,
                tmpfs_size,
                tmpfs_mode,
            }),
            MountKind::Bind => {
                let src = source.ok_or_else(|| {
                    EngineError::Msg(format!("--mount bind missing source: `{spec}`"))
                })?;
                let path = PathBuf::from(&src);
                if !path.exists() {
                    fs::create_dir_all(&path)?;
                }
                Ok(Self {
                    kind,
                    source: Some(path),
                    destination,
                    read_only,
                    named: None,
                    tmpfs_size: None,
                    tmpfs_mode: None,
                })
            }
            MountKind::Volume => {
                let name = source.unwrap_or_else(|| format!("anon-{}", crate::state::now_unix()));
                let path = vols.ensure(&name)?;
                Ok(Self {
                    kind,
                    source: Some(path),
                    destination,
                    read_only,
                    named: Some(name),
                    tmpfs_size: None,
                    tmpfs_mode: None,
                })
            }
        }
    }
}

/// Append mounts into an OCI config.json value.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn apply_volume_mounts(
    config: &mut serde_json::Value,
    mounts: &[VolumeMount],
) -> Result<(), EngineError> {
    let arr = config
        .as_object_mut()
        .ok_or_else(|| EngineError::Msg("config.json root not object".into()))?
        .entry("mounts")
        .or_insert_with(|| serde_json::json!([]));
    let list = arr
        .as_array_mut()
        .ok_or_else(|| EngineError::Msg("config.json mounts not array".into()))?;
    for m in mounts {
        match m.kind {
            MountKind::Tmpfs => {
                let mut options = Vec::new();
                if let Some(sz) = &m.tmpfs_size {
                    options.push(format!("size={sz}"));
                }
                if let Some(mode) = &m.tmpfs_mode {
                    options.push(format!("mode={mode}"));
                }
                list.push(serde_json::json!({
                    "destination": m.destination,
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": options
                }));
            }
            MountKind::Bind | MountKind::Volume => {
                let source = m
                    .source
                    .as_ref()
                    .ok_or_else(|| EngineError::Msg("bind/volume mount missing source".into()))?;
                let mut options = vec!["rbind".to_string(), "rprivate".to_string()];
                if m.read_only {
                    options.push("ro".into());
                } else {
                    options.push("rw".into());
                }
                list.push(serde_json::json!({
                    "destination": m.destination,
                    "type": "bind",
                    "source": source,
                    "options": options
                }));
            }
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn volume_dir(store_root: &Path) -> PathBuf {
    store_root.join("volumes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parse_mount_tmpfs() {
        let dir = tempdir().unwrap();
        let vols = VolumeStore::open(dir.path()).unwrap();
        let m = VolumeMount::parse_mount("type=tmpfs,target=/run,tmpfs-size=64m", &vols).unwrap();
        assert_eq!(m.kind, MountKind::Tmpfs);
        assert_eq!(m.destination, "/run");
        assert_eq!(m.tmpfs_size.as_deref(), Some("64m"));
    }
}
