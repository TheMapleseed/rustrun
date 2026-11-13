//! Exclusive store lock (pull/build vs delete).

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;

use crate::error::StoreError;

/// RAII exclusive lock on `store.lock` under the store root.
pub struct StoreLock {
    _file: File,
    path: PathBuf,
}

impl StoreLock {
    pub fn acquire(store_root: &Path) -> Result<Self, StoreError> {
        let path = store_root.join("store.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| StoreError::io(&path, e))?;
        file.lock_exclusive()
            .map_err(|e| StoreError::Lock(format!("{}: {e}", path.display())))?;
        Ok(Self { _file: file, path })
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
        let _ = &self.path;
    }
}
