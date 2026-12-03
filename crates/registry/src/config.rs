//! Engine registry config (`registries.kdl`): mirrors and insecure hosts.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::RegistryError;

const CONFIG_FILE: &str = "registries.kdl";

#[derive(Debug, Clone, Default)]
pub struct RegistriesConfig {
    /// Hosts (optionally `host:port`) pulled over plain HTTP; `*` means all.
    pub insecure: Vec<String>,
    /// Registry host → mirror host (no scheme) to pull that registry from.
    pub mirrors: Vec<(String, String)>,
}

impl RegistriesConfig {
    /// The config from [`Self::default_path`], or an empty one.
    ///
    /// A file that cannot be read is treated as empty: that means HTTPS
    /// everywhere and no mirrors, the safe direction to fail in.
    pub fn load_default() -> Self {
        Self::default_path()
            .and_then(|path| Self::load_path(&path).ok())
            .unwrap_or_default()
    }

    /// `$RUSTRUN_REGISTRIES` when set, else the first existing
    /// `registries.kdl` in `$RUSTRUN_STORE`, the per-user data directory and
    /// `/var/lib/rustrun`.
    fn default_path() -> Option<PathBuf> {
        if let Some(path) = env::var_os("RUSTRUN_REGISTRIES") {
            return Some(PathBuf::from(path));
        }
        let user_data = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")));
        [
            env::var_os("RUSTRUN_STORE").map(PathBuf::from),
            user_data.map(|dir| dir.join("rustrun")),
            Some(PathBuf::from("/var/lib/rustrun")),
        ]
        .into_iter()
        .flatten()
        .map(|dir| dir.join(CONFIG_FILE))
        .find(|path| path.is_file())
    }

    pub fn load_path(path: &Path) -> Result<Self, RegistryError> {
        let text = fs::read_to_string(path).map_err(RegistryError::Io)?;
        Ok(parse_kdl(&text))
    }

    /// Whether `host` (a registry name, possibly with a port) may be pulled
    /// over plain HTTP.
    pub fn is_insecure(&self, host: &str) -> bool {
        let host = host.split('/').next().unwrap_or(host);
        self.insecure
            .iter()
            .any(|h| h == host || host.starts_with(&format!("{h}:")))
            || host.starts_with("localhost")
            || host.starts_with("127.0.0.1")
            || host.starts_with("[::1]")
    }

    /// The mirror configured for `registry_host`; a `docker.io` mirror also
    /// covers `registry-1.docker.io`.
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

/// Parse the one-node-per-line subset of KDL the config uses:
///
/// ```kdl
/// insecure "localhost:5000"
/// mirror "docker.io" "mirror.example.com"
/// ```
///
/// `#` starts a comment; unknown or incomplete nodes are ignored.
pub fn parse_kdl(text: &str) -> RegistriesConfig {
    let mut cfg = RegistriesConfig::default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        match split_args(line).as_slice() {
            [node, host, ..] if node == "insecure" || node == "insecure-registry" => {
                cfg.insecure.push(host.clone());
            }
            [node, registry, mirror, ..] if node == "mirror" => {
                cfg.mirrors.push((registry.clone(), mirror.clone()));
            }
            _ => {}
        }
    }
    cfg
}

/// Split on blanks outside double quotes; the quotes themselves are dropped.
fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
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
