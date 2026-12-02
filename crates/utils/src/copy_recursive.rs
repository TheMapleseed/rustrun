//! Recursive directory copy (C `copy_recursive_fd_to_fd`).

use std::ffi::OsString;
use std::os::fd::OwnedFd;

use libcrun_sys::rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, RawMode, Uid, chmodat, chownat, mkdirat, openat,
    readlinkat, statat, symlinkat,
};

use crate::fileio::{FileIoError, copy_from_fd_to_fd};

/// Permission bits C copies with `fchmodat` (`ALLPERMS`).
const ALLPERMS: RawMode = 0o7777;

/// C `copy_recursive_fd_to_fd` — takes ownership of both directory fds
/// (closed on return, including recursive children).
pub fn copy_recursive_fd_to_fd(
    srcdirfd: OwnedFd,
    dfd: OwnedFd,
    srcname: &str,
    destname: &str,
) -> Result<(), FileIoError> {
    // Snapshot names first so we can keep using `srcdirfd` for openat/statat
    // (C `fdopendir` consumes the fd into DIR*; rustix `Dir::new` does too).
    let names: Vec<OsString> = {
        let dir = Dir::read_from(&srcdirfd).map_err(|e| {
            FileIoError::Message(format!(
                "open directory `{srcname}`: {}",
                crate::errno_message(e.raw_os_error())
            ))
        })?;
        let mut out = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|e| {
                FileIoError::Message(format!(
                    "readdir `{srcname}`: {}",
                    crate::errno_message(e.raw_os_error())
                ))
            })?;
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            out.push(OsString::from(name.to_string_lossy().as_ref()));
        }
        out
    };

    for name_os in names {
        let name = name_os.to_string_lossy();
        let name = name.as_ref();

        let st = statat(&srcdirfd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
            FileIoError::Message(format!(
                "stat `{srcname}/{name}`: {}",
                crate::errno_message(e.raw_os_error())
            ))
        })?;
        let mode = st.st_mode;
        let file_type = FileType::from_raw_mode(mode);
        let uid = st.st_uid;
        let gid = st.st_gid;
        #[cfg(target_os = "linux")]
        let rdev = st.st_rdev;
        let size = st.st_size as usize;

        match file_type {
            FileType::RegularFile => {
                let srcfd = openat(
                    &srcdirfd,
                    name,
                    OFlags::NONBLOCK | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| {
                    FileIoError::Message(format!(
                        "open `{srcname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                let destfd = openat(
                    &dfd,
                    name,
                    OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::from_bits_truncate(0o777),
                )
                .map_err(|e| {
                    FileIoError::Message(format!(
                        "open `{destname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                copy_from_fd_to_fd(&srcfd, &destfd, true)?;
            }
            FileType::Directory => {
                mkdirat(&dfd, name, Mode::from_raw_mode(mode)).map_err(|e| {
                    FileIoError::Message(format!(
                        "mkdir `{destname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                let srcfd = openat(
                    &srcdirfd,
                    name,
                    OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| {
                    FileIoError::Message(format!(
                        "open directory `{srcname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                let destfd = openat(
                    &dfd,
                    name,
                    OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|e| {
                    FileIoError::Message(format!(
                        "open directory `{destname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                copy_recursive_fd_to_fd(srcfd, destfd, name, name)?;
            }
            FileType::Symlink => {
                let buf = vec![0u8; size.saturating_add(1).max(256)];
                let target = readlinkat(&srcdirfd, name, buf).map_err(|e| {
                    // C `safe_readlinkat` → `readlink `%s``.
                    FileIoError::Message(format!(
                        "readlink `{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
                symlinkat(target.to_bytes(), &dfd, name).map_err(|e| {
                    FileIoError::Message(format!(
                        "symlinkat `{destname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
            }
            #[cfg(target_os = "linux")]
            FileType::BlockDevice
            | FileType::CharacterDevice
            | FileType::Fifo
            | FileType::Socket => {
                use libcrun_sys::rustix::fs::mknodat;
                mknodat(&dfd, name, file_type, Mode::from_raw_mode(mode), rdev).map_err(|e| {
                    FileIoError::Message(format!(
                        "mknodat `{destname}/{name}`: {}",
                        crate::errno_message(e.raw_os_error())
                    ))
                })?;
            }
            _ => {}
        }

        chownat(
            &dfd,
            name,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|e| {
            FileIoError::Message(format!(
                "fchownat `{destname}/{name}`: {}",
                crate::errno_message(e.raw_os_error())
            ))
        })?;

        match chmodat(
            &dfd,
            name,
            Mode::from_raw_mode(mode & ALLPERMS),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(()) => {}
            Err(e) if e == libcrun_sys::rustix::io::Errno::NOTSUP => {}
            Err(e) => {
                return Err(FileIoError::Message(format!(
                    "fchmodat `{destname}/{name}`: {}",
                    crate::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use libcrun_sys::rustix::fs::open;
    use std::fs;

    #[test]
    fn copies_tree_with_file_and_subdir() {
        let base = std::env::temp_dir().join(format!("crun-copy-rec-{}", std::process::id()));
        let src = base.join("src");
        let dst = base.join("dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("a"), b"one").unwrap();
        fs::write(src.join("sub").join("b"), b"two").unwrap();

        let srcfd = open(
            &src,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let dstfd = open(
            &dst,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        copy_recursive_fd_to_fd(srcfd, dstfd, "src", "dst").unwrap();
        assert_eq!(fs::read(dst.join("a")).unwrap(), b"one");
        assert_eq!(fs::read(dst.join("sub").join("b")).unwrap(), b"two");
        let _ = fs::remove_dir_all(&base);
    }
}
