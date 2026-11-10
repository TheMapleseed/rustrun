//! Checkpoint / restore entry points (CRIU).

use std::path::{Path, PathBuf};

use crun_cgroup::CgroupMode;
use crun_criu::{self, CheckpointRequest, CheckpointRestoreOptions, CriuError};

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;

impl From<CriuError> for Error {
    fn from(value: CriuError) -> Self {
        Error::Message(value.to_string())
    }
}

impl RuntimeContext {
    /// Checkpoint a running container (C `libcrun_container_checkpoint`).
    ///
    /// Without the `criu` feature this returns the C "compiled without CRIU"
    /// message after validating the container is running. On a successful
    /// dump that is not `leave_running` / `pre_dump`, the container is force
    /// deleted (C parity).
    pub fn checkpoint(&self, id: &str, mut opts: CheckpointRestoreOptions) -> Result<()> {
        if opts.image_path.is_none() {
            opts.image_path = Some(crun_criu::default_image_path()?);
        }
        let status = self.require_running(id)?;
        let rootfs = absolute_rootfs(&status.bundle, &status.rootfs);
        let freezer = freezer_cgroup_path(&status.cgroup_path);

        let req = CheckpointRequest {
            pid: status.pid as i32,
            rootfs,
            freezer_cgroup: freezer,
            external_descriptors: status.external_descriptors.clone(),
            opts: opts.clone(),
        };
        crun_criu::checkpoint(&req)?;

        if !(opts.leave_running || opts.pre_dump) {
            self.delete(id, true)?;
        }
        Ok(())
    }

    /// Restore a container from a CRIU image (C `libcrun_container_restore`).
    ///
    /// Full restore orchestration (proxy process, cgroup enter, status write,
    /// keyring, seccomp regenerate) lands with the native CRIU path. For now
    /// this validates options / bundle and returns the C-compatible
    /// unavailable / not-implemented error from `crun-criu`.
    pub fn restore(&mut self, id: &str, mut opts: CheckpointRestoreOptions) -> Result<()> {
        if opts.image_path.is_none() {
            opts.image_path = Some(crun_criu::default_image_path()?);
        }

        // Prefer an absolute bundle (C restore chdir/realpath behaviour).
        if let Some(ref bundle) = self.bundle.clone() {
            let abs = absolute_path(Path::new(bundle))?;
            self.bundle = Some(abs.to_string_lossy().into_owned());
            std::env::set_current_dir(&abs)
                .map_err(|e| Error::Message(format!("chdir `{}` failed: {e}", abs.display())))?;
        } else {
            let cwd = std::env::current_dir()?;
            self.bundle = Some(cwd.to_string_lossy().into_owned());
        }

        let bundle = self
            .bundle
            .as_deref()
            .ok_or_else(|| Error::Message("missing bundle".into()))?;
        let rootfs = Path::new(bundle).join("rootfs");
        let cgroup_path = String::new();

        let pid = crun_criu::restore(&rootfs, &cgroup_path, &opts)?;
        let _ = (id, pid);
        Ok(())
    }

    /// True when this build advertises CRIU support.
    pub fn criu_enabled() -> bool {
        crun_criu::criu_available()
    }
}

fn freezer_cgroup_path(cgroup_path: &str) -> Option<String> {
    if cgroup_path.is_empty() {
        return None;
    }
    let trimmed = cgroup_path.trim_start_matches('/');
    let mode = crun_cgroup::cgroup_mode().unwrap_or(CgroupMode::Unified);
    let path = match mode {
        CgroupMode::Unified => format!("/sys/fs/cgroup/{trimmed}"),
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            format!("/sys/fs/cgroup/freezer/{trimmed}")
        }
    };
    Some(path)
}

fn absolute_rootfs(bundle: &str, rootfs: &str) -> PathBuf {
    let p = Path::new(rootfs);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        Path::new(bundle).join(p)
    }
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir()?;
    Ok(cwd.join(path))
}
