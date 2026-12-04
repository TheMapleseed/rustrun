//! Minimal netlink helpers to move a network device into another netns.

use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::io::FromRawFd;

use rustix::io::Errno;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 0x02;
const NLMSG_DONE: u16 = 0x03;
const IFLA_IFNAME: u16 = 3;
const IFLA_NET_NS_FD: u16 = 28;
const IFA_F_PERMANENT: u32 = 0x80;
const RT_SCOPE_UNIVERSE: u8 = 0;

#[repr(C)]
struct NlMsgHdr {
    len: u32,
    type_: u16,
    flags: u16,
    seq: u32,
    pid: u32,
}

#[repr(C)]
struct IfInfoMsg {
    family: u8,
    _pad: u8,
    type_: u16,
    index: i32,
    flags: u32,
    change: u32,
}

#[repr(C)]
struct RtAttr {
    len: u16,
    type_: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAddrMsg {
    family: u8,
    prefixlen: u8,
    flags: u8,
    scope: u8,
    index: u32,
}

/// A permanent, globally-scoped address snapshot for restore after a netns move.
#[derive(Debug, Clone)]
pub struct SavedIfAddr {
    pub family: u8,
    pub prefixlen: u8,
    pub flags: u8,
    pub scope: u8,
    /// Raw `rtattr` payload following `ifaddrmsg` (`IFA_PAYLOAD`).
    pub rta: Vec<u8>,
}

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// Open a `NETLINK_ROUTE` socket bound to the current netns.
pub fn open_netlink_route() -> Result<OwnedFd, Errno> {
    // SAFETY: AF_NETLINK SOCK_RAW NETLINK_ROUTE socket.
    #[allow(unsafe_code)]
    let sock = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if sock < 0 {
        return Err(errno_last());
    }
    // SAFETY: sockaddr_nl is a C POD; zeroed is a valid empty address.
    #[allow(unsafe_code)]
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: bind to netlink.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::bind(
            sock,
            &local as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&local) as libc::socklen_t,
        )
    };
    if ret < 0 {
        // SAFETY: close on failure.
        #[allow(unsafe_code)]
        unsafe {
            libc::close(sock);
        }
        return Err(errno_last());
    }
    // SAFETY: sock is a fresh owned fd.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(sock) })
}

/// Look up interface index by name (`if_nametoindex`).
pub fn if_nametoindex(name: &str) -> Result<u32, Errno> {
    let c = std::ffi::CString::new(name).map_err(|_| Errno::INVAL)?;
    // SAFETY: if_nametoindex with NUL-terminated name.
    #[allow(unsafe_code)]
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 { Err(errno_last()) } else { Ok(idx) }
}

fn append_attr(buf: &mut Vec<u8>, type_: u16, data: &[u8]) {
    let len = 4 + data.len();
    let aligned = align(len);
    let start = buf.len();
    buf.resize(start + aligned, 0);
    let hdr = RtAttr {
        len: len as u16,
        type_,
    };
    // SAFETY: write header + payload into reserved bytes.
    #[allow(unsafe_code)]
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr().add(start) as *mut RtAttr, hdr);
        std::ptr::copy_nonoverlapping(data.as_ptr(), buf.as_mut_ptr().add(start + 4), data.len());
    }
}

/// Move interface `ifindex` into the network namespace of `netns_fd`, renaming to `new_name`.
pub fn move_link_to_netns(
    sock: BorrowedFd<'_>,
    ifindex: u32,
    netns_fd: RawFd,
    new_name: &str,
) -> Result<(), Errno> {
    let mut buf = Vec::with_capacity(512);
    let hdr_len = std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<IfInfoMsg>();
    buf.resize(hdr_len, 0);

    let seq = 1_u32;
    let hdr = NlMsgHdr {
        len: 0,
        type_: RTM_NEWLINK,
        flags: NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid: 0,
    };
    let ifi = IfInfoMsg {
        family: libc::AF_UNSPEC as u8,
        _pad: 0,
        type_: 0,
        index: ifindex as i32,
        flags: 0,
        change: 0,
    };
    // SAFETY: write fixed headers.
    #[allow(unsafe_code)]
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut NlMsgHdr, hdr);
        std::ptr::write_unaligned(
            buf.as_mut_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *mut IfInfoMsg,
            ifi,
        );
    }

    let netns_bytes = netns_fd.to_ne_bytes();
    append_attr(&mut buf, IFLA_NET_NS_FD, &netns_bytes);
    let mut name_bytes = new_name.as_bytes().to_vec();
    name_bytes.push(0);
    append_attr(&mut buf, IFLA_IFNAME, &name_bytes);

    let total = align(buf.len()) as u32;
    // SAFETY: update nlmsg_len.
    #[allow(unsafe_code)]
    unsafe {
        (*(buf.as_mut_ptr() as *mut NlMsgHdr)).len = total;
    }
    buf.resize(total as usize, 0);

    // SAFETY: send netlink request.
    #[allow(unsafe_code)]
    let sent = unsafe { libc::send(sock.as_raw_fd(), buf.as_ptr() as *const _, buf.len(), 0) };
    if sent < 0 {
        return Err(errno_last());
    }

    let mut recv_buf = [0_u8; 8192];
    // SAFETY: recv netlink ack.
    #[allow(unsafe_code)]
    let n = unsafe {
        libc::recv(
            sock.as_raw_fd(),
            recv_buf.as_mut_ptr() as *mut _,
            recv_buf.len(),
            0,
        )
    };
    if n < 0 {
        return Err(errno_last());
    }
    if (n as usize) < std::mem::size_of::<NlMsgHdr>() + 4 {
        return Err(Errno::INVAL);
    }
    // SAFETY: read response header.
    #[allow(unsafe_code)]
    let resp: NlMsgHdr = unsafe { std::ptr::read_unaligned(recv_buf.as_ptr() as *const NlMsgHdr) };
    if resp.type_ == NLMSG_ERROR {
        // Payload starts with i32 error code.
        // SAFETY: read errno from NLMSG_ERROR payload.
        #[allow(unsafe_code)]
        let err_code: i32 = unsafe {
            std::ptr::read_unaligned(
                recv_buf.as_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *const i32
            )
        };
        if err_code == 0 {
            return Ok(());
        }
        return Err(Errno::from_raw_os_error(-err_code));
    }
    Ok(())
}

fn nlmsg_ok(hdr: &NlMsgHdr, remaining: isize) -> bool {
    remaining as usize >= std::mem::size_of::<NlMsgHdr>()
        && (hdr.len as usize) >= std::mem::size_of::<NlMsgHdr>()
        && (hdr.len as isize) <= remaining
}

fn wait_for_ack(sock: BorrowedFd<'_>, seq: u32) -> Result<(), Errno> {
    let mut recv_buf = [0_u8; 8192];
    loop {
        // SAFETY: recv netlink ack.
        #[allow(unsafe_code)]
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                recv_buf.as_mut_ptr() as *mut _,
                recv_buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(errno_last());
        }
        if (n as usize) < std::mem::size_of::<NlMsgHdr>() {
            return Err(Errno::INVAL);
        }
        // SAFETY: read response header.
        #[allow(unsafe_code)]
        let resp: NlMsgHdr =
            unsafe { std::ptr::read_unaligned(recv_buf.as_ptr() as *const NlMsgHdr) };
        if resp.seq != seq {
            continue;
        }
        if resp.type_ == NLMSG_ERROR {
            // SAFETY: read errno from NLMSG_ERROR payload.
            #[allow(unsafe_code)]
            let err_code: i32 = unsafe {
                std::ptr::read_unaligned(
                    recv_buf.as_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *const i32
                )
            };
            if err_code == 0 {
                return Ok(());
            }
            return Err(Errno::from_raw_os_error(-err_code));
        }
        return Err(Errno::INVAL);
    }
}

/// Dump permanent, globally-scoped addresses on `ifindex` (C `get_ip_addresses`).
pub fn get_permanent_global_addrs(
    sock: BorrowedFd<'_>,
    ifindex: u32,
) -> Result<Vec<SavedIfAddr>, Errno> {
    let mut buf = Vec::with_capacity(256);
    let hdr_len = std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<IfAddrMsg>();
    buf.resize(hdr_len, 0);
    let seq = 2_u32;
    let hdr = NlMsgHdr {
        len: hdr_len as u32,
        type_: RTM_GETADDR,
        flags: NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        pid: 0,
    };
    let ifa = IfAddrMsg {
        family: libc::AF_UNSPEC as u8,
        prefixlen: 0,
        flags: 0,
        scope: 0,
        index: ifindex,
    };
    // SAFETY: write GETADDR dump request.
    #[allow(unsafe_code)]
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut NlMsgHdr, hdr);
        std::ptr::write_unaligned(
            buf.as_mut_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *mut IfAddrMsg,
            ifa,
        );
    }
    // SAFETY: send dump request.
    #[allow(unsafe_code)]
    let sent = unsafe { libc::send(sock.as_raw_fd(), buf.as_ptr() as *const _, buf.len(), 0) };
    if sent < 0 {
        return Err(errno_last());
    }

    let mut out = Vec::new();
    let mut recv_buf = [0_u8; 8192];
    loop {
        // SAFETY: recv dump responses.
        #[allow(unsafe_code)]
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                recv_buf.as_mut_ptr() as *mut _,
                recv_buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(errno_last());
        }
        let mut remaining = n;
        let mut offset = 0_usize;
        while remaining > 0 {
            if (remaining as usize) < std::mem::size_of::<NlMsgHdr>() {
                break;
            }
            // SAFETY: parse nlmsghdr at offset.
            #[allow(unsafe_code)]
            let nlh: NlMsgHdr = unsafe {
                std::ptr::read_unaligned(recv_buf.as_ptr().add(offset) as *const NlMsgHdr)
            };
            if !nlmsg_ok(&nlh, remaining) {
                break;
            }
            if nlh.seq == seq {
                match nlh.type_ {
                    NLMSG_DONE => return Ok(out),
                    NLMSG_ERROR => {
                        // SAFETY: read error code.
                        #[allow(unsafe_code)]
                        let err_code: i32 = unsafe {
                            std::ptr::read_unaligned(
                                recv_buf
                                    .as_ptr()
                                    .add(offset + std::mem::size_of::<NlMsgHdr>())
                                    as *const i32,
                            )
                        };
                        if err_code != 0 {
                            return Err(Errno::from_raw_os_error(-err_code));
                        }
                    }
                    _ => {
                        let ifa_off = offset + std::mem::size_of::<NlMsgHdr>();
                        if ifa_off + std::mem::size_of::<IfAddrMsg>() > offset + nlh.len as usize {
                            break;
                        }
                        // SAFETY: read ifaddrmsg.
                        #[allow(unsafe_code)]
                        let msg: IfAddrMsg = unsafe {
                            std::ptr::read_unaligned(
                                recv_buf.as_ptr().add(ifa_off) as *const IfAddrMsg
                            )
                        };
                        if msg.index == ifindex {
                            let flags = u32::from(msg.flags);
                            if flags & IFA_F_PERMANENT != 0 && msg.scope == RT_SCOPE_UNIVERSE {
                                let rta_off = ifa_off + std::mem::size_of::<IfAddrMsg>();
                                let rta_end = offset + nlh.len as usize;
                                let rta = recv_buf[rta_off..rta_end].to_vec();
                                out.push(SavedIfAddr {
                                    family: msg.family,
                                    prefixlen: msg.prefixlen,
                                    flags: msg.flags,
                                    scope: msg.scope,
                                    rta,
                                });
                            }
                        }
                    }
                }
            }
            let step = align(nlh.len as usize);
            offset += step;
            remaining -= step as isize;
        }
    }
}

/// Restore previously saved addresses onto `ifindex` (C `configure_ip_addresses`).
pub fn configure_saved_addrs(
    sock: BorrowedFd<'_>,
    ifindex: u32,
    addrs: &[SavedIfAddr],
) -> Result<(), Errno> {
    for (i, addr) in addrs.iter().enumerate() {
        let mut buf = Vec::with_capacity(512);
        let hdr_len = std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<IfAddrMsg>();
        buf.resize(hdr_len, 0);
        let seq = 10 + i as u32;
        let hdr = NlMsgHdr {
            len: 0,
            type_: RTM_NEWADDR,
            flags: NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
            seq,
            pid: 0,
        };
        let ifa = IfAddrMsg {
            family: addr.family,
            prefixlen: addr.prefixlen,
            flags: addr.flags,
            scope: addr.scope,
            index: ifindex,
        };
        // SAFETY: write NEWADDR headers.
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr() as *mut NlMsgHdr, hdr);
            std::ptr::write_unaligned(
                buf.as_mut_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *mut IfAddrMsg,
                ifa,
            );
        }
        // Append raw rtattr blob as-is (already aligned in the dump).
        buf.extend_from_slice(&addr.rta);
        let total = align(buf.len()) as u32;
        // SAFETY: set nlmsg_len.
        #[allow(unsafe_code)]
        unsafe {
            (*(buf.as_mut_ptr() as *mut NlMsgHdr)).len = total;
        }
        buf.resize(total as usize, 0);
        // SAFETY: send NEWADDR.
        #[allow(unsafe_code)]
        let sent = unsafe { libc::send(sock.as_raw_fd(), buf.as_ptr() as *const _, buf.len(), 0) };
        if sent < 0 {
            return Err(errno_last());
        }
        wait_for_ack(sock, seq)?;
    }
    Ok(())
}

/// Bring named interface up (`SIOCSIFFLAGS` / `IFF_UP`) in the current netns.
pub fn set_named_interface_up(name: &str) -> Result<(), Errno> {
    if name.is_empty() || name.len() >= libc::IF_NAMESIZE {
        return Err(Errno::INVAL);
    }
    // SAFETY: AF_INET datagram for ioctl.
    #[allow(unsafe_code)]
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(errno_last());
    }
    let mut ifr = Ifreq::named(name);
    // SAFETY: get current flags.
    #[allow(unsafe_code)]
    let get = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr as *mut _) };
    if get < 0 {
        let e = errno_last();
        // SAFETY: close socket we opened.
        #[allow(unsafe_code)]
        unsafe {
            libc::close(sock);
        }
        return Err(e);
    }
    ifr.flags |= libc::IFF_UP as libc::c_short;
    // SAFETY: apply IFF_UP.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &mut ifr as *mut _) };
    // SAFETY: close socket we opened.
    #[allow(unsafe_code)]
    unsafe {
        libc::close(sock);
    }
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

#[repr(C)]
struct Ifreq {
    name: [std::os::raw::c_char; libc::IF_NAMESIZE],
    flags: libc::c_short,
    _pad: [u8; 22],
}

impl Ifreq {
    fn named(name: &str) -> Self {
        let mut buf = [0; libc::IF_NAMESIZE];
        for (i, b) in name
            .as_bytes()
            .iter()
            .enumerate()
            .take(libc::IF_NAMESIZE - 1)
        {
            buf[i] = *b as std::os::raw::c_char;
        }
        Self {
            name: buf,
            flags: 0,
            _pad: [0; 22],
        }
    }
}
