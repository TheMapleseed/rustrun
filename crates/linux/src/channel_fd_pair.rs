//! C `channel_fd_pair` — ring-buffered fd↔fd copy with epoll interest toggles.

use std::os::fd::OwnedFd;

use crun_utils::RingBuffer;

#[derive(Debug)]
pub enum ChannelError {
    Message(String),
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ChannelError {}

/// Bidirectional pump state for one direction (C `struct channel_fd_pair`).
pub struct ChannelFdPair {
    in_fd: OwnedFd,
    out_fd: OwnedFd,
    rb: RingBuffer,
    /// Last registered epoll events for `in_fd` (`-1` = not registered).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    infd_epoll_events: i32,
    /// Last registered epoll events for `out_fd`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    outfd_epoll_events: i32,
}

impl ChannelFdPair {
    /// C `channel_fd_pair_new`.
    pub fn new(in_fd: OwnedFd, out_fd: OwnedFd, size: usize) -> Self {
        Self {
            in_fd,
            out_fd,
            rb: RingBuffer::new(size),
            infd_epoll_events: -1,
            outfd_epoll_events: -1,
        }
    }

    pub fn in_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.in_fd.as_fd()
    }

    pub fn out_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.out_fd.as_fd()
    }

    /// Raw fd for epoll `EventData` matching (C `events[i].data.fd`).
    pub fn in_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.in_fd.as_raw_fd()
    }

    /// Raw fd for epoll `EventData` matching.
    pub fn out_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.out_fd.as_raw_fd()
    }

    /// C `channel_fd_pair_process`.
    #[cfg(target_os = "linux")]
    pub fn process(&mut self, epoll_fd: Option<&OwnedFd>) -> Result<(), ChannelError> {
        use std::os::fd::AsFd;

        use libcrun_sys::rustix::event::epoll::EventFlags;

        let mut is_input_eagain = false;
        let mut is_output_eagain = false;

        for _ in 0..1000 {
            let mut repeat = false;
            if self.rb.space_available() > 0 {
                match self.rb.read_from(&self.in_fd) {
                    Ok((n, eagain)) => {
                        is_input_eagain = eagain;
                        if n > 0 {
                            repeat = true;
                        }
                    }
                    Err(e) => {
                        // C `ring_buffer_read` → `readv`.
                        return Err(ChannelError::Message(format!(
                            "readv: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            if self.rb.data_available() > 0 {
                match self.rb.write_to(&self.out_fd) {
                    Ok((n, eagain)) => {
                        is_output_eagain = eagain;
                        if n > 0 {
                            repeat = true;
                        }
                    }
                    Err(e) => {
                        // C `ring_buffer_write` → `writev`.
                        return Err(ChannelError::Message(format!(
                            "writev: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            } else {
                is_output_eagain = false;
            }
            if !repeat {
                break;
            }
        }

        if let Some(epoll_fd) = epoll_fd {
            let available = self.rb.space_available();
            let used = self.rb.data_available();

            let in_events = if available > 0 && !is_output_eagain {
                let mut ev = EventFlags::IN;
                if is_input_eagain {
                    ev |= EventFlags::ET;
                }
                ev.bits() as i32
            } else {
                0
            };
            if in_events != self.infd_epoll_events {
                epoll_helper_toggle(epoll_fd, self.in_fd.as_fd(), in_events)?;
                self.infd_epoll_events = in_events;
            }

            let out_events = if used > 0 {
                let mut ev = EventFlags::OUT;
                if is_output_eagain {
                    ev |= EventFlags::ET;
                }
                ev.bits() as i32
            } else {
                0
            };
            if out_events != self.outfd_epoll_events {
                epoll_helper_toggle(epoll_fd, self.out_fd.as_fd(), out_events)?;
                self.outfd_epoll_events = out_events;
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn process(&mut self, _epoll_fd: Option<&OwnedFd>) -> Result<(), ChannelError> {
        Err(ChannelError::Message(
            "channel_fd_pair requires Linux epoll".into(),
        ))
    }

    /// C `channel_fd_pair_flush`.
    pub fn flush(&mut self) -> Result<(), ChannelError> {
        let mut is_input_eagain = false;
        for _ in 0..1000 {
            if !is_input_eagain && self.rb.space_available() > 0 {
                match self.rb.read_from(&self.in_fd) {
                    Ok((_, eagain)) => is_input_eagain = eagain,
                    Err(e) => {
                        return Err(ChannelError::Message(format!(
                            "readv: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            if self.rb.data_available() == 0 {
                if is_input_eagain {
                    break;
                }
                continue;
            }
            match self.rb.write_to(&self.out_fd) {
                Ok((_, eagain)) if eagain => break,
                Ok(_) => {}
                Err(e) => {
                    return Err(ChannelError::Message(format!(
                        "writev: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
        Ok(())
    }
}

/// C `epoll_helper_toggle`.
#[cfg(target_os = "linux")]
fn epoll_helper_toggle(
    epoll_fd: impl std::os::fd::AsFd,
    fd: impl std::os::fd::AsFd,
    events: i32,
) -> Result<(), ChannelError> {
    use std::os::fd::AsRawFd;

    use libcrun_sys::rustix::event::epoll::{self, EventData, EventFlags};
    use libcrun_sys::rustix::io::Errno;

    let raw = fd.as_fd().as_raw_fd();
    let data = EventData::new_u64(raw as u64);
    // C `epoll_helper_toggle`: `epoll_ctl `%s` `%d`` with add|del (MOD keeps "add").
    if events == 0 {
        match epoll::delete(epoll_fd.as_fd(), fd.as_fd()) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::NOENT || e == Errno::PERM => Ok(()),
            Err(e) => Err(ChannelError::Message(format!(
                "epoll_ctl `del` `{raw}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))),
        }
    } else {
        let flags = EventFlags::from_bits_truncate(events as u32);
        match epoll::add(epoll_fd.as_fd(), fd.as_fd(), data, flags) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::EXIST => epoll::modify(epoll_fd.as_fd(), fd.as_fd(), data, flags)
                .map_err(|e| {
                    ChannelError::Message(format!(
                        "epoll_ctl `add` `{raw}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                }),
            Err(e) if e == Errno::NOENT || e == Errno::PERM => Ok(()),
            Err(e) => Err(ChannelError::Message(format!(
                "epoll_ctl `add` `{raw}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::buffer::spare_capacity;
    use libcrun_sys::rustix::event::Timespec;
    use libcrun_sys::rustix::event::epoll::{self, CreateFlags};
    use libcrun_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use libcrun_sys::rustix::io::write;
    use libcrun_sys::rustix::pipe::{PipeFlags, pipe_with};

    fn set_nb(fd: impl AsFd) {
        let flags = fcntl_getfl(&fd).unwrap();
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK).unwrap();
    }

    #[test]
    fn no_busy_loop_on_blocked_output() {
        let (in_r, in_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (out_r, out_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        set_nb(&in_r);
        set_nb(&in_w);
        set_nb(&out_r);
        set_nb(&out_w);

        let buf = [b'X'; 4096];
        loop {
            match write(&out_w, &buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }

        write(&in_w, b"A").unwrap();

        let epoll_fd = epoll::create(CreateFlags::CLOEXEC).unwrap();
        let mut channel = ChannelFdPair::new(in_r, out_w, 4096);
        channel.process(Some(&epoll_fd)).unwrap();

        write(&in_w, b"B").unwrap();

        let mut events = Vec::with_capacity(1);
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        epoll::wait(&epoll_fd, spare_capacity(&mut events), Some(&zero)).unwrap();
        if !events.is_empty() {
            let in_raw = channel.in_fd().as_raw_fd();
            assert!(
                events[0].data.u64() != in_raw as u64,
                "epoll fired on input fd while output is blocked"
            );
        }
        let _ = out_r;
    }
}
