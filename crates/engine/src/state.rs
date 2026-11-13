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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerRecord {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: ContainerStatus,
    pub pid: Option<i32>,
    pub bundle: PathBuf,
    pub log_path: PathBuf,
    pub network: String,
    pub publish: Vec<String>,
    pub volumes: Vec<String>,
    pub created_unix: u64,
    pub exit_code: Option<i32>,
    pub rm: bool,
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
        out.sort_by(|a, b| b.created_unix.cmp(&a.created_unix));
        Ok(out)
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
