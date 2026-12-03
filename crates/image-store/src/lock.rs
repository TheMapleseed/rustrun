//! Exclusive store lock, so a pull or build never races a delete.

use std::fs::{File, OpenOptions};
use std::path::Path;

use fs2::FileExt;

use crate::error::StoreError;

/// Exclusive `flock` on `<store>/store.lock`, held until dropped.
pub struct StoreLock {
    file: File,
}

impl StoreLock {
    /// Block until no other process holds the store lock.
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
        Ok(Self { file })
    }
}

impl Drop for StoreLock {
    /// Unlock explicitly: a child forked while the lock is held shares the
    /// open file, and closing only our descriptor would leave it locked.
    /// There is nobody to report an unlock failure to here.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
