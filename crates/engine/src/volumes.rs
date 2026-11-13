//! Named volumes for engine `-v` / `volume` commands.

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

/// Parse Docker-style `-v` specs into (host_or_vol, container_path, read_only).
#[derive(Debug, Clone)]
pub struct VolumeMount {
    pub source: PathBuf,
    pub destination: String,
    pub read_only: bool,
    pub named: Option<String>,
}

impl VolumeMount {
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
                // anonymous volume
                let name = format!("anon-{}", crate::state::now_unix());
                let source = vols.ensure(&name)?;
                Ok(Self {
                    source,
                    destination: (*dest).to_string(),
                    read_only,
                    named: Some(name),
                })
            }
            [src, dest] => {
                if src.starts_with('/') || src.starts_with('.') {
                    let source = PathBuf::from(src);
                    if !source.exists() {
                        fs::create_dir_all(&source)?;
                    }
                    Ok(Self {
                        source,
                        destination: (*dest).to_string(),
                        read_only,
                        named: None,
                    })
                } else {
                    let source = vols.ensure(src)?;
                    Ok(Self {
                        source,
                        destination: (*dest).to_string(),
                        read_only,
                        named: Some((*src).to_string()),
                    })
                }
            }
            _ => Err(EngineError::Msg(format!("invalid -v spec `{spec}`"))),
        }
    }
}

/// Append bind mounts into an OCI config.json value.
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
        let mut options = vec!["rbind".to_string(), "rprivate".to_string()];
        if m.read_only {
            options.push("ro".into());
        } else {
            options.push("rw".into());
        }
        list.push(serde_json::json!({
            "destination": m.destination,
            "type": "bind",
            "source": m.source,
            "options": options
        }));
    }
    Ok(())
}

#[allow(dead_code)]
pub fn volume_dir(store_root: &Path) -> PathBuf {
    store_root.join("volumes")
}
