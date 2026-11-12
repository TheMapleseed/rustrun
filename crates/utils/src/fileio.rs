//! File read/write helpers (C `write_file` / `read_all_fd*` / `set_blocking_fd`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use libcrun_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use libcrun_sys::rustix::io::Errno;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[derive(Debug)]
pub enum FileIoError {
    Message(String),
    /// C `EFBIG` when content exceeds `max_size`.
    TooBig {
        description: String,
        max: usize,
    },
    Io(io::Error),
}

impl std::fmt::Display for FileIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileIoError::Message(m) => write!(f, "{m}"),
            FileIoError::TooBig { description, max } => {
                write!(f, "`{description}` is bigger than {max} bytes")
            }
            FileIoError::Io(e) => write!(
                f,
                "{}",
                crate::errno_message(e.raw_os_error().unwrap_or(0))
            ),
        }
    }
}

impl std::error::Error for FileIoError {}

impl From<io::Error> for FileIoError {
    fn from(value: io::Error) -> Self {
        FileIoError::Io(value)
    }
}

impl FileIoError {
    /// Raw errno when available (`EFBIG` for [`FileIoError::TooBig`]).
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            FileIoError::TooBig { .. } => Some(Errno::FBIG.raw_os_error()),
            FileIoError::Io(e) => e.raw_os_error(),
            FileIoError::Message(_) => None,
        }
    }
}

/// C `write_file` — `O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC`, mode `0700`.
pub fn write_file(path: impl AsRef<Path>, data: &[u8]) -> Result<usize, FileIoError> {
    let path = path.as_ref();
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o700);
    let mut f = opts.open(path).map_err(|e| {
        FileIoError::Message(format!(
            "open `{}` for writing: {}",
            path.display(),
            crate::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    f.write_all(data).map_err(|e| {
        FileIoError::Message(format!(
            "write to `{}`: {}",
            path.display(),
            crate::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(data.len())
}

/// C `read_all_file` (no size cap).
pub fn read_all_file(path: impl AsRef<Path>) -> Result<Vec<u8>, FileIoError> {
    let path = path.as_ref();
    let path = if path.as_os_str() == "-" {
        Path::new("/dev/stdin")
    } else {
        path
    };
    let mut f = File::open(path).map_err(|e| {
        FileIoError::Message(format!(
            "open `{}`: {}",
            path.display(),
            crate::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let known = f.metadata().ok().map(|m| m.len());
    read_all_fd_internal(&mut f, &path.display().to_string(), known, None)
}

/// C `read_all_file_at` — open `path` under `dirfd` and read fully.
pub fn read_all_file_at(dirfd: impl AsFd, path: &str) -> Result<Vec<u8>, FileIoError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, openat};

    let fd: OwnedFd = openat(
        dirfd.as_fd(),
        path,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        FileIoError::Message(format!(
            "open `{path}`: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let mut f = File::from(fd);
    let known = f.metadata().ok().map(|m| m.len());
    read_all_fd_internal(&mut f, path, known, None)
}

/// C `read_all_fd_with_max_size`.
///
/// `known_size` is the `fstat` size when available (`Some(0)` / `None` → grow until EOF).
pub fn read_all_fd_with_max_size(
    reader: &mut impl Read,
    description: &str,
    known_size: Option<u64>,
    max_size: usize,
) -> Result<Vec<u8>, FileIoError> {
    read_all_fd_internal(reader, description, known_size, Some(max_size))
}

fn read_all_fd_internal(
    reader: &mut impl Read,
    description: &str,
    known_size: Option<u64>,
    max_size: Option<usize>,
) -> Result<Vec<u8>, FileIoError> {
    if let (Some(max), Some(size)) = (max_size, known_size)
        && size > 0
        && size as usize > max
    {
        return Err(FileIoError::TooBig {
            description: description.to_string(),
            max,
        });
    }

    let size = known_size.unwrap_or(0);
    let mut allocated = if size == 0 { 1023usize } else { size as usize };
    let mut buf = vec![0u8; allocated];
    let mut nread = 0usize;

    loop {
        if size != 0 && nread >= size as usize {
            break;
        }
        if nread == buf.len() {
            if size != 0 {
                break;
            }
            allocated += 4096;
            buf.resize(allocated, 0);
        }
        match reader.read(&mut buf[nread..]) {
            Ok(0) => break,
            Ok(n) => {
                nread += n;
                if let Some(max) = max_size
                    && nread > max
                {
                    return Err(FileIoError::TooBig {
                        description: description.to_string(),
                        max,
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(FileIoError::Message(format!(
                    "read from file `{description}`: {e}"
                )));
            }
        }
    }
    buf.truncate(nread);
    Ok(buf)
}

/// C `set_blocking_fd`.
pub fn set_blocking_fd(fd: impl AsFd, blocking: bool) -> Result<(), FileIoError> {
    let flags = fcntl_getfl(&fd).map_err(|e| {
        FileIoError::Message(format!(
            "fcntl: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let new_flags = if blocking {
        flags.difference(OFlags::NONBLOCK)
    } else {
        flags.union(OFlags::NONBLOCK)
    };
    fcntl_setfl(&fd, new_flags).map_err(|e| {
        FileIoError::Message(format!(
            "fcntl: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

/// C `safe_write` — retry on `EINTR`/`EAGAIN` until `buf` is fully written.
pub fn safe_write(fd: impl AsFd, fname: &str, buf: &[u8]) -> Result<(), FileIoError> {
    use libcrun_sys::rustix::io::write;
    let mut written = 0usize;
    while written < buf.len() {
        match write(&fd, &buf[written..]) {
            Ok(0) => {
                return Err(FileIoError::Message(format!(
                    "write to `{fname}`: short write"
                )));
            }
            Ok(n) => written += n,
            Err(e) if e == Errno::INTR || e == Errno::AGAIN => continue,
            Err(e) => {
                return Err(FileIoError::Message(format!(
                    "write to `{fname}`: {}",
                    crate::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    Ok(())
}

/// C `write_file_at_with_flags` — `openat` + [`safe_write`].
pub fn write_file_at_with_flags(
    dirfd: impl AsFd,
    flags: OFlags,
    mode: libcrun_sys::rustix::fs::Mode,
    name: &str,
    data: &[u8],
) -> Result<usize, FileIoError> {
    use libcrun_sys::rustix::fs::openat;
    let fd = openat(
        dirfd.as_fd(),
        name,
        OFlags::CLOEXEC | OFlags::WRONLY | flags,
        mode,
    )
    .map_err(|e| {
        FileIoError::Message(format!(
            "open `{name}` for writing: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    safe_write(&fd, name, data)?;
    Ok(data.len())
}

/// C `copy_from_fd_to_fd`.
///
/// When `consume` is true, keep copying until EOF (or `EAGAIN`/`EIO` on
/// non-blocking/hung-up inputs). Prefer `copy_file_range` on Linux, falling
/// back to read/write when unsupported.
pub fn copy_from_fd_to_fd(
    src: impl AsFd,
    dst: impl AsFd,
    consume: bool,
) -> Result<(), FileIoError> {
    use libcrun_sys::rustix::io::{Errno, read, write};

    let pagesize = libcrun_sys::rustix::param::page_size().max(4096);

    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::fs::copy_file_range;
        let mut can_copy_file_range = true;
        loop {
            if can_copy_file_range {
                match copy_file_range(&src, None, &dst, None, pagesize) {
                    Ok(0) => {
                        if consume {
                            // EOF.
                            return Ok(());
                        }
                        return Ok(());
                    }
                    Ok(_) => {
                        if !consume {
                            return Ok(());
                        }
                        continue;
                    }
                    Err(e) if e == Errno::INVAL || e == Errno::XDEV => {
                        can_copy_file_range = false;
                    }
                    Err(e) if consume && e == Errno::AGAIN => return Ok(()),
                    Err(e) if e == Errno::IO => return Ok(()),
                    Err(e) => {
                        return Err(FileIoError::Message(format!(
                            "copy_file_range: {}",
                            crate::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }

            let mut buffer = vec![0u8; pagesize];
            let nread = match read(&src, &mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if consume && e == Errno::AGAIN => return Ok(()),
                Err(e) if e == Errno::IO => return Ok(()),
                Err(e) if e == Errno::INTR => continue,
                Err(e) => {
                    return Err(FileIoError::Message(format!(
                        "read: {}",
                        crate::errno_message(e.raw_os_error())
                    )));
                }
            };
            let mut remaining = nread;
            let mut offset = 0usize;
            while remaining > 0 {
                match write(&dst, &buffer[offset..offset + remaining]) {
                    Ok(0) => {
                        return Err(FileIoError::Message("write: short write".into()));
                    }
                    Ok(n) => {
                        remaining -= n;
                        offset += n;
                    }
                    Err(e) if e == Errno::INTR || e == Errno::AGAIN => continue,
                    Err(e) => {
                        return Err(FileIoError::Message(format!(
                            "write: {}",
                            crate::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            if !consume {
                return Ok(());
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        loop {
            let mut buffer = vec![0u8; pagesize];
            let nread = match read(&src, &mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if consume && e == Errno::AGAIN => return Ok(()),
                Err(e) if e == Errno::IO => return Ok(()),
                Err(e) if e == Errno::INTR => continue,
                Err(e) => {
                    return Err(FileIoError::Message(format!(
                        "read: {}",
                        crate::errno_message(e.raw_os_error())
                    )));
                }
            };
            let mut remaining = nread;
            let mut offset = 0usize;
            while remaining > 0 {
                match write(&dst, &buffer[offset..offset + remaining]) {
                    Ok(0) => {
                        return Err(FileIoError::Message("write: short write".into()));
                    }
                    Ok(n) => {
                        remaining -= n;
                        offset += n;
                    }
                    Err(e) if e == Errno::INTR || e == Errno::AGAIN => continue,
                    Err(e) => {
                        return Err(FileIoError::Message(format!(
                            "write: {}",
                            crate::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            if !consume {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn write_read_file_powers_of_two() {
        let dir = std::env::temp_dir().join(format!("crun-fileio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("write-file");
        let max = 1 << 10;
        let written: Vec<u8> = (0..max).map(|i| i as u8).collect();
        let mut i = 1usize;
        while i <= max {
            write_file(&path, &written[..i]).unwrap();
            let got = read_all_file(&path).unwrap();
            assert_eq!(got, &written[..i]);
            i *= 2;
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn read_all_fd_max_size_regular_and_pipe() {
        let dir = std::env::temp_dir().join(format!("crun-fileio-max-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file");
        let max = 1024usize;
        let data = vec![b'x'; max + 1];

        for size in [max, max + 1] {
            write_file(&path, &data[..size]).unwrap();
            let mut f = File::open(&path).unwrap();
            let known = f.metadata().unwrap().len();
            let res = read_all_fd_with_max_size(&mut f, "test", Some(known), max);
            if size <= max {
                assert_eq!(res.unwrap().len(), size);
            } else {
                let e = res.unwrap_err();
                assert_eq!(e.raw_os_error(), Some(Errno::FBIG.raw_os_error()));
            }
        }

        for size in [max, max + 1] {
            let (mut r, mut w) = io::pipe().expect("pipe");
            w.write_all(&data[..size]).unwrap();
            drop(w);
            let res = read_all_fd_with_max_size(&mut r, "test", Some(0), max);
            if size <= max {
                assert_eq!(res.unwrap().len(), size);
            } else {
                let e = res.unwrap_err();
                assert_eq!(e.raw_os_error(), Some(Errno::FBIG.raw_os_error()));
            }
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn set_blocking_roundtrip() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        set_blocking_fd(&a, false).unwrap();
        let flags = fcntl_getfl(&a).unwrap();
        assert!(flags.contains(OFlags::NONBLOCK));
        set_blocking_fd(&a, true).unwrap();
        let flags = fcntl_getfl(&a).unwrap();
        assert!(!flags.contains(OFlags::NONBLOCK));
    }

    #[test]
    fn safe_write_and_copy_consume() {
        let (mut r, w) = io::pipe().expect("pipe");
        let data = b"hello-copy-from-fd";
        safe_write(&w, "pipe", data).unwrap();
        drop(w);
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, data);

        let (r2, w2) = io::pipe().expect("pipe");
        safe_write(&w2, "pipe", data).unwrap();
        drop(w2);
        let (mut out_r, out_w) = io::pipe().expect("pipe");
        copy_from_fd_to_fd(&r2, &out_w, true).unwrap();
        drop(out_w);
        let mut got = Vec::new();
        out_r.read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn write_file_at_with_flags_creates() {
        use libcrun_sys::rustix::fs::Mode;
        let dir = std::env::temp_dir().join(format!("crun-fileio-at-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("at-file");
        let dirfd = libcrun_sys::rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        write_file_at_with_flags(
            &dirfd,
            OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_truncate(0o600),
            "at-file",
            b"xyz",
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"xyz");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
