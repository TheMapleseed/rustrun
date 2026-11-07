//! Pass file descriptors over Unix sockets (`SCM_RIGHTS`).

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

/// Send `fd` to a connected Unix stream socket, with optional byte payload.
pub fn send_fd(socket: BorrowedFd<'_>, fd: RawFd, payload: &[u8]) -> Result<(), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    let fds = [fd];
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

/// Receive one file descriptor from a Unix stream socket (`SCM_RIGHTS`).
pub fn recv_fd(socket: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut buf = [0_u8; 1];
    let mut iov = [IoSliceMut::new(&mut buf)];
    recvmsg(socket, &mut iov, &mut cmsg, RecvFlags::empty())?;
    for msg in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = msg {
            if let Some(fd) = fds.next() {
                return Ok(fd);
            }
        }
    }
    Err(Errno::NOMSG)
}

/// Receive one fd from any `AsFd` socket.
pub fn recv_fd_as(socket: impl AsFd) -> Result<OwnedFd, Errno> {
    recv_fd(socket.as_fd())
}
