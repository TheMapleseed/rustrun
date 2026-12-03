//! On-disk engine container metadata (daemonless Podman-style).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::EngineError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ContainerStatus {
    Created,
    Running,
    Stopped,
    Exited,
}

/// Docker/Podman-compatible restart policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    No,
    Always,
    OnFailure,
    UnlessStopped,
}

impl RestartPolicy {
    pub fn parse(s: &str) -> Result<Self, EngineError> {
        match s {
            "no" | "" => Ok(Self::No),
            "always" => Ok(Self::Always),
            "on-failure" => Ok(Self::OnFailure),
            "unless-stopped" => Ok(Self::UnlessStopped),
            other => Err(EngineError::Msg(format!(
                "invalid --restart `{other}` (no|always|on-failure|unless-stopped)"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Always => "always",
            Self::OnFailure => "on-failure",
            Self::UnlessStopped => "unless-stopped",
        }
    }

    /// Whether the container should be restarted after `exit_code`.
    pub fn should_restart(&self, exit_code: i32, stopped_by_user: bool) -> bool {
        match self {
            Self::No => false,
            Self::Always => !stopped_by_user,
            Self::OnFailure => !stopped_by_user && exit_code != 0,
            Self::UnlessStopped => !stopped_by_user,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerRecord {
    pub id: String,
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    pub status: ContainerStatus,
    pub pid: Option<i32>,
    pub bundle: PathBuf,
    pub log_path: PathBuf,
    pub network: String,
    pub publish: Vec<String>,
    pub volumes: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    pub created_unix: u64,
    pub exit_code: Option<i32>,
    pub rm: bool,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default)]
    pub stopped_by_user: bool,
    #[serde(default)]
    pub publish_all: bool,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub restart_count: u32,
}

pub struct ContainerStore {
    root: PathBuf,
}

impl ContainerStore {
    pub fn open(store_root: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let root = store_root.into().join("containers");
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir(id).join("meta.json")
    }

    pub fn save(&self, rec: &ContainerRecord) -> Result<(), EngineError> {
        let dir = self.dir(&rec.id);
        fs::create_dir_all(&dir)?;
        let tmp = dir.join("meta.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(rec)?)?;
        fs::rename(&tmp, self.meta_path(&rec.id))?;
        Ok(())
    }

    pub fn load(&self, id_or_name: &str) -> Result<ContainerRecord, EngineError> {
        if let Ok(r) = self.load_id(id_or_name) {
            return Ok(r);
        }
        for r in self.list()? {
            if r.name == id_or_name || r.id == id_or_name || r.id.starts_with(id_or_name) {
                return Ok(r);
            }
        }
        Err(EngineError::Msg(format!("no such container: {id_or_name}")))
    }

    fn load_id(&self, id: &str) -> Result<ContainerRecord, EngineError> {
        let path = self.meta_path(id);
        let data =
            fs::read(&path).map_err(|_| EngineError::Msg(format!("no such container: {id}")))?;
        Ok(serde_json::from_slice(&data)?)
    }

    pub fn list(&self) -> Result<Vec<ContainerRecord>, EngineError> {
        let mut out = Vec::new();
        let rd = match fs::read_dir(&self.root) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for ent in rd {
            let ent = ent?;
            if !ent.file_type()?.is_dir() {
                continue;
            }
            let id = ent.file_name().to_string_lossy().into_owned();
            if let Ok(mut rec) = self.load_id(&id) {
                refresh_status(&mut rec);
                out.push(rec);
            }
        }
        out.sort_by_key(|r| std::cmp::Reverse(r.created_unix));
        Ok(out)
    }

    pub fn name_exists(&self, name: &str, except_id: Option<&str>) -> Result<bool, EngineError> {
        for r in self.list()? {
            if r.name == name && except_id != Some(r.id.as_str()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn rename(&self, id_or_name: &str, new_name: &str) -> Result<ContainerRecord, EngineError> {
        validate_container_name(new_name)?;
        let mut rec = self.load(id_or_name)?;
        if self.name_exists(new_name, Some(&rec.id))? {
            return Err(EngineError::Msg(format!(
                "container name `{new_name}` already in use"
            )));
        }
        rec.name = new_name.to_string();
        self.save(&rec)?;
        Ok(rec)
    }

    pub fn remove(&self, id: &str) -> Result<(), EngineError> {
        let dir = self.dir(id);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }

    pub fn log_path_for(store_root: &Path, id: &str) -> PathBuf {
        store_root.join("containers").join(id).join("container.log")
    }
}

/// Check a user-chosen container name against Docker's rule: an ASCII letter
/// or digit, then letters, digits, `_`, `.` or `-`.
///
/// The name becomes the runtime container id and is written into `ip` and
/// `nft` command lines, so nothing outside that set may get through.
pub fn validate_container_name(name: &str) -> Result<(), EngineError> {
    let mut chars = name.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if valid {
        Ok(())
    } else {
        Err(EngineError::Msg(format!("invalid container name `{name}`")))
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn refresh_status(rec: &mut ContainerRecord) {
    if let Some(pid) = rec.pid {
        if pid > 0 && Path::new(&format!("/proc/{pid}")).exists() {
            rec.status = ContainerStatus::Running;
        } else if matches!(
            rec.status,
            ContainerStatus::Running | ContainerStatus::Created
        ) {
            rec.status = ContainerStatus::Exited;
            rec.pid = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_names_follow_docker_rules() {
        for good in ["web", "web-1", "db_2.primary", "0abc"] {
            assert!(validate_container_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-web",
            ".web",
            "_web",
            "web 1",
            "x; add table inet injected",
            "a/b",
            "näme",
        ] {
            assert!(validate_container_name(bad).is_err(), "{bad}");
        }
    }
}
