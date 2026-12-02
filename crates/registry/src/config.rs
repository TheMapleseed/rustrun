//! Engine registry config (`registries.kdl`) — mirrors + insecure hosts.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::RegistryError;

/// Loaded from `$RUSTRUN_STORE/registries.kdl` (or `$RUSTRUN_REGISTRIES`).
#[derive(Debug, Clone, Default)]
pub struct RegistriesConfig {
    pub insecure: Vec<String>,
    /// registry host → mirror host (no scheme); pull uses mirror for that registry.
    pub mirrors: Vec<(String, String)>,
}

impl RegistriesConfig {
    pub fn load_default() -> Self {
        if let Ok(p) = std::env::var("RUSTRUN_REGISTRIES") {
            return Self::load_path(Path::new(&p)).unwrap_or_default();
        }
        if let Ok(store) = std::env::var("RUSTRUN_STORE") {
            let p = PathBuf::from(store).join("registries.kdl");
            if p.is_file() {
                return Self::load_path(&p).unwrap_or_default();
            }
        }
        let xdg = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            });
        if let Some(base) = xdg {
            let p = base.join("rustrun").join("registries.kdl");
            if p.is_file() {
                return Self::load_path(&p).unwrap_or_default();
            }
        }
        let rootful = Path::new("/var/lib/rustrun/registries.kdl");
        if rootful.is_file() {
            return Self::load_path(rootful).unwrap_or_default();
        }
        Self::default()
    }

    pub fn load_path(path: &Path) -> Result<Self, RegistryError> {
        let text = fs::read_to_string(path).map_err(RegistryError::Io)?;
        Ok(parse_kdl(&text))
    }

    pub fn is_insecure(&self, host: &str) -> bool {
        let host = host.split('/').next().unwrap_or(host);
        self.insecure
            .iter()
            .any(|h| h == host || host.starts_with(&format!("{h}:")))
            || host.starts_with("localhost")
            || host.starts_with("127.0.0.1")
            || host.starts_with("[::1]")
    }

    pub fn mirror_for(&self, registry_host: &str) -> Option<&str> {
        self.mirrors
            .iter()
            .find(|(src, _)| {
                src == registry_host
                    || *src == "docker.io" && registry_host == "registry-1.docker.io"
            })
            .map(|(_, m)| m.as_str())
    }
}

/// Minimal KDL:
/// ```kdl
/// insecure "localhost:5000"
/// mirror "docker.io" "mirror.example.com"
/// ```
pub fn parse_kdl(text: &str) -> RegistriesConfig {
    let mut cfg = RegistriesConfig::default();
    for line in text.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        let parts = split_args(t);
        if parts.is_empty() {
            continue;
        }
        match parts[0].as_str() {
            "insecure" | "insecure-registry" => {
                if let Some(h) = parts.get(1) {
                    cfg.insecure.push(h.clone());
                }
            }
            "mirror" if parts.len() >= 3 => {
                cfg.mirrors.push((parts[1].clone(), parts[2].clone()));
            }
            _ => {}
        }
    }
    cfg
}

fn split_args(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for c in line.chars() {
        match c {
            '"' if !in_q => in_q = true,
            '"' if in_q => in_q = false,
            ' ' | '\t' if !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic() {
        let cfg = parse_kdl(
            r#"
insecure "localhost:5000"
mirror "docker.io" "mirror.example.com"
"#,
        );
        assert!(cfg.is_insecure("localhost:5000"));
        assert_eq!(cfg.mirror_for("docker.io"), Some("mirror.example.com"));
    }
}
