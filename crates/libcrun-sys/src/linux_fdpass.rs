//! Pass file descriptors over Unix sockets (`SCM_RIGHTS`).

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg,
    sendmsg, socket_with,
};

/// Send `fd` to a connected Unix stream socket, with optional byte payload.
pub fn send_fd(socket: BorrowedFd<'_>, fd: RawFd, payload: &[u8]) -> Result<(), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    // SAFETY: `fd` is a live descriptor owned by the caller for the duration of sendmsg.
    #[allow(unsafe_code)]
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    let fds = [borrowed];
    if !cmsg.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(Errno::NOMEM);
    }
    let data = if payload.is_empty() {
        &[0_u8][..]
    } else {
        payload
    };
    let iov = [IoSlice::new(data)];
    sendmsg(socket, &iov, &mut cmsg, SendFlags::empty())?;
    Ok(())
}

/// Send `fd` using any `AsFd` socket.
pub fn send_fd_as(socket: impl AsFd, fd: RawFd, payload: &[u8]) -> Result<(), Errno> {
    send_fd(socket.as_fd(), fd, payload)
}

/// `send_fd` for a raw socket fd the caller guarantees is open for the call.
pub fn send_fd_raw(socket: RawFd, fd: RawFd, payload: &[u8]) -> Result<(), Errno> {
    // SAFETY: caller keeps `socket` open for the duration of sendmsg.
    #[allow(unsafe_code)]
    let borrowed = unsafe { BorrowedFd::borrow_raw(socket) };
    send_fd(borrowed, fd, payload)
}

/// Receive one file descriptor from a Unix stream socket (`SCM_RIGHTS`).
pub fn recv_fd(socket: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let (fd, _) = recv_fd_payload(socket, &mut [0_u8; 1])?;
    fd.ok_or(Errno::NOMSG)
}

/// Receive an optional `SCM_RIGHTS` fd plus a byte payload (e.g. mount index).
pub fn recv_fd_payload(
    socket: BorrowedFd<'_>,
    payload: &mut [u8],
) -> Result<(Option<OwnedFd>, usize), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut iov = [IoSliceMut::new(payload)];
    let ret = recvmsg(socket, &mut iov, &mut cmsg, RecvFlags::empty())?;
    let mut fd = None;
    for msg in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = msg
            && let Some(got) = fds.next()
        {
            fd = Some(got);
        }
    }
    Ok((fd, ret.bytes))
}

/// Receive one fd from any `AsFd` socket.
pub fn recv_fd_as(socket: impl AsFd) -> Result<OwnedFd, Errno> {
    recv_fd(socket.as_fd())
}

/// Linux `sockaddr_un.sun_path` capacity (C `sizeof(addr.sun_path)`).
const UNIX_PATH_MAX: usize = 108;

/// Connect a Unix client socket to `path` (`CLOEXEC`).
///
/// When `path` is longer than `sun_path`, open it with `O_PATH` and connect via
/// `/proc/self/fd/N` (C `open_unix_domain_client_socket`).
pub fn connect_unix_socket(path: &str, dgram: bool) -> Result<OwnedFd, Errno> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::fd::AsRawFd;

    let sock_type = if dgram {
        SocketType::DGRAM
    } else {
        SocketType::STREAM
    };
    let sock = socket_with(
        AddressFamily::UNIX,
        sock_type,
        SocketFlags::CLOEXEC,
        None,
    )?;

    let connect_path;
    let _opath;
    let path = if path.len() >= UNIX_PATH_MAX {
        let fd = open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
        connect_path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        if connect_path.len() >= UNIX_PATH_MAX {
            return Err(Errno::NAMETOOLONG);
        }
        _opath = fd;
        connect_path.as_str()
    } else {
        path
    };

    let addr = SocketAddrUnix::new(path)?;
    connect(&sock, &addr)?;
    Ok(sock)
}

/// Connect a `SOCK_STREAM` Unix client socket to `path` (`CLOEXEC`).
pub fn connect_unix_stream(path: &str) -> Result<OwnedFd, Errno> {
    connect_unix_socket(path, false)
}

/// Bind a Unix socket at `path` (`CLOEXEC`); listen when not `dgram`.
///
/// Long paths bind via `/proc/self/fd/<dirfd>/<base>` (C `open_unix_domain_socket`).
pub fn bind_unix_socket(path: &str, dgram: bool) -> Result<OwnedFd, Errno> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::net::{bind, listen};
    use std::os::fd::AsRawFd;
    use std::path::Path;

    let sock_type = if dgram {
        SocketType::DGRAM
    } else {
        SocketType::STREAM
    };
    let sock = socket_with(
        AddressFamily::UNIX,
        sock_type,
        SocketFlags::CLOEXEC,
        None,
    )?;

    let addr = if path.len() >= UNIX_PATH_MAX {
        let p = Path::new(path);
        let parent = p.parent().ok_or(Errno::INVAL)?;
        let base = p.file_name().ok_or(Errno::INVAL)?;
        let dirfd = open(
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let via = format!(
            "/proc/self/fd/{}/{}",
            dirfd.as_raw_fd(),
            base.to_string_lossy()
        );
        if via.len() >= UNIX_PATH_MAX {
            return Err(Errno::NAMETOOLONG);
        }
        // Keep dirfd alive through bind.
        let addr = SocketAddrUnix::new(via.as_str())?;
        bind(&sock, &addr)?;
        let _ = dirfd;
        if !dgram {
            listen(&sock, 1)?;
        }
        return Ok(sock);
    } else {
        SocketAddrUnix::new(path)?
    };

    bind(&sock, &addr)?;
    if !dgram {
        listen(&sock, 1)?;
    }
    Ok(sock)
}
