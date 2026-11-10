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
        if let RecvAncillaryMessage::ScmRights(mut fds) = msg {
            if let Some(got) = fds.next() {
                fd = Some(got);
            }
        }
    }
    Ok((fd, ret.bytes))
}

/// Receive one fd from any `AsFd` socket.
pub fn recv_fd_as(socket: impl AsFd) -> Result<OwnedFd, Errno> {
    recv_fd(socket.as_fd())
}

/// Connect a `SOCK_STREAM` Unix client socket to `path` (`CLOEXEC`).
pub fn connect_unix_stream(path: &str) -> Result<OwnedFd, Errno> {
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let addr = SocketAddrUnix::new(path)?;
    connect(&sock, &addr)?;
    Ok(sock)
}
