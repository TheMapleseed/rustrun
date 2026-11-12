//! Container config load — pure Rust via `crun-oci-spec` (no libocispec).

use std::path::Path;

use crun_oci_spec::Spec;

/// In-memory container configuration (Rust product path).
#[derive(Debug, Clone)]
pub struct Container {
    pub spec: Spec,
    pub config_json: String,
    pub config_path: Option<String>,
    pub host_uid: u32,
    pub host_gid: u32,
}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(
                f,
                "load: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ),
            LoadError::Json(e) => write!(f, "load: `{e}`"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoadError::Io(e) => Some(e),
            LoadError::Json(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for LoadError {
    fn from(value: std::io::Error) -> Self {
        LoadError::Io(value)
    }
}

impl From<serde_json::Error> for LoadError {
    fn from(value: serde_json::Error) -> Self {
        LoadError::Json(value)
    }
}

fn normalize_empty_namespace_paths(spec: &mut Spec) {
    let Some(linux) = spec.linux.as_mut() else {
        return;
    };
    let Some(namespaces) = linux.namespaces.as_mut() else {
        return;
    };
    for ns in namespaces {
        if ns.path.as_deref() == Some("") {
            ns.path = None;
        }
    }
}

impl Container {
    pub fn from_memory(json: &str) -> Result<Self, LoadError> {
        let mut spec = Spec::from_json(json)?;
        normalize_empty_namespace_paths(&mut spec);
        Ok(Self {
            spec,
            config_json: json.to_string(),
            config_path: None,
            host_uid: libcrun_sys::rustix::process::geteuid().as_raw(),
            host_gid: libcrun_sys::rustix::process::getegid().as_raw(),
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, LoadError> {
        let json = std::fs::read_to_string(path)?;
        let mut c = Self::from_memory(&json)?;
        c.config_path = Some(path.display().to_string());
        Ok(c)
    }

    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.spec.annotation(key)
    }

    pub fn annotations_len(&self) -> usize {
        self.spec.annotations.as_ref().map(|m| m.len()).unwrap_or(0)
    }

    pub fn config_json(&self) -> &str {
        &self.config_json
    }

    pub fn uid(&self) -> u32 {
        self.host_uid
    }

    pub fn gid(&self) -> u32 {
        self.host_gid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_memory_and_annotation() {
        let json = r#"{
            "ociVersion": "1.0.0",
            "process": { "args": ["true"], "cwd": "/" },
            "root": { "path": "rootfs" },
            "annotations": { "run.oci.test": "1" },
            "linux": {
                "namespaces": [ { "type": "pid", "path": "" } ]
            }
        }"#;
        let c = Container::from_memory(json).expect("load");
        assert_eq!(c.annotation("run.oci.test"), Some("1"));
        assert_eq!(c.annotations_len(), 1);
        let path = c.spec.linux.as_ref().unwrap().namespaces.as_ref().unwrap()[0]
            .path
            .as_ref();
        assert!(path.is_none());
    }
}
