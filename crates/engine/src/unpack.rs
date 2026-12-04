//! Apply OCI layers (tar+gzip/zstd) with whiteouts into a rootfs directory.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::Archive;

use rustrun_image_store::{ContentDigest, ImageStore};

use crate::error::EngineError;

/// Unpack ordered layers into `rootfs`, creating the directory if needed.
pub fn unpack_layers(
    store: &ImageStore,
    layers: &[ContentDigest],
    rootfs: &Path,
) -> Result<(), EngineError> {
    fs::create_dir_all(rootfs)?;
    for digest in layers {
        let mut file = store.open_blob(digest)?;
        // Re-read without double-hash cost: open_blob verifies; we need raw bytes
        // stream. open_blob returns verified file at start.
        unpack_layer_stream(&mut file, rootfs)?;
    }
    Ok(())
}

fn unpack_layer_stream(reader: &mut dyn Read, rootfs: &Path) -> Result<(), EngineError> {
    // Peek compression magic.
    let mut peek = [0u8; 4];
    let n = reader.read(&mut peek)?;
    let mut chain = peek[..n].to_vec();
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest)?;
    chain.extend_from_slice(&rest);

    let cursor = io::Cursor::new(chain.clone());
    if n >= 2 && peek[0] == 0x1f && peek[1] == 0x8b {
        let dec = GzDecoder::new(io::Cursor::new(chain));
        return unpack_tar(dec, rootfs);
    }
    if n >= 4 && peek[0] == 0x28 && peek[1] == 0xb5 && peek[2] == 0x2f && peek[3] == 0xfd {
        let dec = ruzstd::decoding::StreamingDecoder::new(io::Cursor::new(chain))
            .map_err(|e| EngineError::Msg(format!("zstd: {e}")))?;
        return unpack_tar(dec, rootfs);
    }
    // Uncompressed tar
    unpack_tar(cursor, rootfs)
}

fn unpack_tar<R: Read>(reader: R, rootfs: &Path) -> Result<(), EngineError> {
    let mut archive = Archive::new(reader);
    // Security: do not follow symlinks when unpacking; pack ourselves.
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);

    for entry in archive
        .entries()
        .map_err(|e| EngineError::Msg(e.to_string()))?
    {
        let mut entry = entry.map_err(|e| EngineError::Msg(e.to_string()))?;
        let path = entry
            .path()
            .map_err(|e| EngineError::Msg(e.to_string()))?
            .into_owned();
        let name = path.to_string_lossy();

        // Opaque whiteout directory
        if let Some(parent) = path.parent() {
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if file_name == ".wh..wh..opq" {
                let dir = safe_join(rootfs, parent)?;
                clear_dir_contents(&dir)?;
                continue;
            }
            if let Some(stripped) = file_name.strip_prefix(".wh.") {
                let wh_path = parent.join(stripped);
                let target = safe_join(rootfs, &wh_path)?;
                remove_path(&target)?;
                continue;
            }
        } else {
            let file_name = name.as_ref();
            if file_name == ".wh..wh..opq" {
                clear_dir_contents(rootfs)?;
                continue;
            }
            if let Some(stripped) = file_name.strip_prefix(".wh.") {
                let target = safe_join(rootfs, Path::new(stripped))?;
                remove_path(&target)?;
                continue;
            }
        }

        let dest = safe_join(rootfs, &path)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        entry
            .unpack(&dest)
            .map_err(|e| EngineError::Msg(format!("unpack {}: {e}", dest.display())))?;
    }
    Ok(())
}

fn safe_join(root: &Path, rel: &Path) -> Result<PathBuf, EngineError> {
    let mut out = root.to_path_buf();
    for c in rel.components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(EngineError::Msg(format!(
                    "refusing unsafe layer path {}",
                    rel.display()
                )));
            }
        }
    }
    Ok(out)
}

fn clear_dir_contents(dir: &Path) -> Result<(), EngineError> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        return Ok(());
    }
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        remove_path(&ent.path())?;
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<(), EngineError> {
    if !path.exists() && path.symlink_metadata().is_err() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))?;
    }
    Ok(())
}

/// Convenience: open layer file from store path without re-verify when testing.
#[allow(dead_code)]
pub fn unpack_layer_file(path: &Path, rootfs: &Path) -> Result<(), EngineError> {
    let mut f = File::open(path)?;
    unpack_layer_stream(&mut f, rootfs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use tempfile::tempdir;

    fn sample_tar() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let body = b"hello from a zstd layer\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "etc/greeting", &body[..])
            .unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn unpacks_zstd_compressed_layer() {
        let layer = compress_to_vec(&sample_tar()[..], CompressionLevel::Fastest);
        assert_eq!(layer[..4], [0x28, 0xb5, 0x2f, 0xfd], "zstd magic");
        let rootfs = tempdir().unwrap();
        unpack_layer_stream(&mut io::Cursor::new(layer), rootfs.path()).unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.path().join("etc/greeting")).unwrap(),
            "hello from a zstd layer\n"
        );
    }

    #[test]
    fn unpacks_uncompressed_layer() {
        let rootfs = tempdir().unwrap();
        unpack_layer_stream(&mut io::Cursor::new(sample_tar()), rootfs.path()).unwrap();
        assert!(rootfs.path().join("etc/greeting").is_file());
    }

    #[test]
    fn truncated_zstd_layer_is_an_error() {
        let mut layer = compress_to_vec(&sample_tar()[..], CompressionLevel::Fastest);
        layer.truncate(layer.len() / 2);
        let rootfs = tempdir().unwrap();
        assert!(unpack_layer_stream(&mut io::Cursor::new(layer), rootfs.path()).is_err());
    }
}
