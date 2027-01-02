//! Linux UDP GSO (`UDP_SEGMENT`) and GRO (`UDP_GRO`) socket offload helpers.
//!
//! Provides runtime capability probing, socket configuration, and batched
//! `sendmsg(2)` / `recvmsg(2)` helpers on Linux, with automatic graceful
//! fallback to standard single-datagram UDP I/O on non-Linux targets (e.g.
//! macOS) or kernels/NICs that do not support UDP offload.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::OnceLock;

/// Default GSO segment size in bytes (safe QUIC / WireGuard payload size).
pub const DEFAULT_GSO_SEGMENT_SIZE: u16 = 1200;
/// Linux kernel `UDP_MAX_SEGMENTS` upper bound per GSO `sendmsg(2)` call.
pub const MAX_GSO_SEGMENTS: usize = 64;

/// Runtime UDP offload capabilities supported by the host kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpOffloadCapabilities {
    /// Kernel supports `UDP_SEGMENT` (Generic Segmentation Offload).
    pub gso: bool,
    /// Kernel supports `UDP_GRO` (Generic Receive Offload).
    pub gro: bool,
}

/// Configuration for UDP GSO/GRO socket offload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOffloadConfig {
    /// Attempt to enable `UDP_SEGMENT` (GSO) on outbound sends.
    pub gso: bool,
    /// Attempt to enable `UDP_GRO` (GRO) on inbound receives.
    ///
    /// Only enable `gro` when the reader parses `UDP_GRO` cmsg metadata (such
    /// as [`recv_gro_batch`] or `quinn-udp`), because plain `recv_from` would
    /// otherwise observe coalesced multi-datagram buffers.
    pub gro: bool,
    /// Default segment size in bytes for `UDP_SEGMENT` (`0` disables default
    /// socket-level segmentation, allowing per-message cmsg GSO).
    pub gso_segment_size: u16,
}

impl Default for UdpOffloadConfig {
    fn default() -> Self {
        Self {
            gso: true,
            gro: true,
            gso_segment_size: DEFAULT_GSO_SEGMENT_SIZE,
        }
    }
}

impl UdpOffloadConfig {
    /// Enables per-message GSO only (`gso_segment_size: 0`, so callers opt in
    /// per datagram via `UDP_SEGMENT` cmsg rather than setting a socket-wide
    /// default that would chop single packets larger than 1200 bytes; safe for
    /// sockets whose receive loop uses standard `recv_from` without `UDP_GRO`
    /// cmsg parsing, or where the transport layer manages `UDP_GRO` itself).
    pub const fn gso_only() -> Self {
        Self {
            gso: true,
            gro: false,
            gso_segment_size: 0,
        }
    }

    /// Disables both GSO and GRO.
    pub const fn disabled() -> Self {
        Self {
            gso: false,
            gro: false,
            gso_segment_size: 0,
        }
    }
}

/// Result of a batched GRO receive call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvGroBatch {
    /// Total bytes written into the caller's receive buffer.
    pub bytes: usize,
    /// Coalesced segment size reported by `UDP_GRO` cmsg, or `0` if the kernel
    /// delivered a single uncoalesced datagram.
    pub segment_size: u16,
    /// Source address of the received datagram(s).
    pub peer: SocketAddr,
}

impl RecvGroBatch {
    /// Iterates over individual datagram slices within `buf[..self.bytes]`.
    pub fn segments<'a>(&self, buf: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        let total = self.bytes.min(buf.len());
        let data = &buf[..total];
        let step = if self.segment_size == 0 || (self.segment_size as usize) >= total {
            total.max(1)
        } else {
            self.segment_size as usize
        };
        data.chunks(step)
    }
}

/// Probes the running kernel for UDP GSO and GRO support (uncached).
pub fn probe_capabilities() -> UdpOffloadCapabilities {
    imp::probe_capabilities()
}

/// Returns cached host kernel UDP GSO/GRO capabilities.
pub fn capabilities() -> UdpOffloadCapabilities {
    static CAPS: OnceLock<UdpOffloadCapabilities> = OnceLock::new();
    *CAPS.get_or_init(probe_capabilities)
}

/// Configures UDP GSO/GRO options on `socket` according to `config`,
/// gracefully ignoring unsupported options and returning the capabilities that
/// were actually enabled on the socket.
pub fn configure_udp_socket(
    socket: &socket2::Socket,
    config: &UdpOffloadConfig,
) -> UdpOffloadCapabilities {
    imp::configure_udp_socket(socket, config)
}

/// Sends `payload` to `dst`, using Linux `UDP_SEGMENT` (GSO) when supported
/// and `payload.len() > segment_size`, with automatic fallback to chunked
/// `send_to` calls on non-Linux or unsupported kernels/NICs.
///
/// Returns the total number of payload bytes sent.
pub fn send_gso_batch(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if payload.is_empty() {
        return Ok(0);
    }
    imp::send_gso_batch(socket, dst, payload, segment_size)
}

/// Receives one or more coalesced UDP datagrams using `recvmsg(2)` with
/// `UDP_GRO` cmsg parsing on Linux, or `recv_from` on non-Linux targets.
pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
    imp::recv_gro_batch(socket, buf)
}

fn send_chunked_fallback(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if segment_size == 0 || payload.len() <= segment_size as usize {
        return socket.send_to(payload, dst);
    }
    let mut sent = 0usize;
    for chunk in payload.chunks(segment_size as usize) {
        sent += socket.send_to(chunk, dst)?;
    }
    Ok(sent)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        DEFAULT_GSO_SEGMENT_SIZE, MAX_GSO_SEGMENTS, RecvGroBatch, UdpOffloadCapabilities,
        UdpOffloadConfig, send_chunked_fallback,
    };

    // Linux <linux/udp.h> constants.
    const SOL_UDP: libc::c_int = libc::IPPROTO_UDP;
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

    static GSO_DISABLED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    union CmsgBuf<const N: usize> {
        _align: libc::cmsghdr,
        bytes: [u8; N],
    }

    fn set_udp_sockopt<T>(fd: RawFd, optname: libc::c_int, val: &T) -> io::Result<()> {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                SOL_UDP,
                optname,
                (val as *const T).cast::<libc::c_void>(),
                mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) else {
            return UdpOffloadCapabilities::default();
        };
        let fd = sock.as_raw_fd();
        let gso =
            set_udp_sockopt(fd, UDP_SEGMENT, &(DEFAULT_GSO_SEGMENT_SIZE as libc::c_int)).is_ok();
        let gro = set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok();
        UdpOffloadCapabilities { gso, gro }
    }

    pub fn configure_udp_socket(
        socket: &socket2::Socket,
        config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        let caps = super::capabilities();
        let fd = socket.as_raw_fd();
        let mut applied = UdpOffloadCapabilities::default();

        if config.gso && caps.gso && config.gso_segment_size > 0 {
            let seg = config.gso_segment_size as libc::c_int;
            if set_udp_sockopt(fd, UDP_SEGMENT, &seg).is_ok() {
                applied.gso = true;
            }
        }
        if config.gro && caps.gro {
            if set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok() {
                applied.gro = true;
            }
        }
        applied
    }

    fn is_gso_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
        )
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        if segment_size == 0
            || payload.len() <= segment_size as usize
            || !super::capabilities().gso
            || GSO_DISABLED.load(Ordering::Relaxed)
        {
            return send_chunked_fallback(socket, dst, payload, segment_size);
        }

        let max_batch = (segment_size as usize).saturating_mul(MAX_GSO_SEGMENTS);
        let mut total_sent = 0usize;
        for batch in payload.chunks(max_batch) {
            if batch.len() <= segment_size as usize {
                total_sent += socket.send_to(batch, dst)?;
                continue;
            }
            if GSO_DISABLED.load(Ordering::Relaxed) {
                total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                continue;
            }
            match sendmsg_gso(socket.as_raw_fd(), dst, batch, segment_size) {
                Ok(n) => total_sent += n,
                Err(err) if is_gso_unsupported_err(&err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
                    ) {
                        GSO_DISABLED.store(true, Ordering::Relaxed);
                    }
                    total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_sent)
    }

    fn sendmsg_gso(
        fd: RawFd,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let addr_len = socket_addr_to_storage(dst, &mut storage);

        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };

        let cmsg_space = unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as u32) } as usize;
        if cmsg_space > 64 {
            return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        }
        let mut cmsg_buf = CmsgBuf::<64> { bytes: [0u8; 64] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = addr_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = cmsg_space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null() {
                (*cmsg).cmsg_level = SOL_UDP;
                (*cmsg).cmsg_type = UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
                ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
            }
        }

        loop {
            let ret = unsafe { libc::sendmsg(fd, &msg, 0) };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = CmsgBuf::<128> { bytes: [0u8; 128] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = 128 as _;

        let bytes = loop {
            let ret = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
            if ret >= 0 {
                break ret as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };

        let mut segment_size = 0u16;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_UDP && (*cmsg).cmsg_type == UDP_GRO {
                    segment_size = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>());
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        let peer = storage_to_socket_addr(&storage)?;
        Ok(RecvGroBatch {
            bytes,
            segment_size,
            peer,
        })
    }

    fn socket_addr_to_storage(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    ptr::write((storage as *mut libc::sockaddr_storage).cast(), sa);
                }
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    ptr::write((storage as *mut libc::sockaddr_storage).cast(), sa);
                }
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    fn storage_to_socket_addr(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                let mut sa: MaybeUninit<libc::sockaddr_in> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        (storage as *const libc::sockaddr_storage).cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sa.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let mut sa: MaybeUninit<libc::sockaddr_in6> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        (storage as *const libc::sockaddr_storage).cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in6>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let port = u16::from_be(sa.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socket address family in recvmsg",
            )),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};

    use super::{RecvGroBatch, UdpOffloadCapabilities, UdpOffloadConfig, send_chunked_fallback};

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn configure_udp_socket(
        _socket: &socket2::Socket,
        _config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        send_chunked_fallback(socket, dst, payload, segment_size)
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        let (bytes, peer) = socket.recv_from(buf)?;
        Ok(RecvGroBatch {
            bytes,
            segment_size: 0,
            peer,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, UdpSocket};

    use super::*;

    #[test]
    fn probe_and_configure_are_safe_on_all_platforms() {
        let caps = probe_capabilities();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!caps.gso);
            assert!(!caps.gro);
        }
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        let gso_only = UdpOffloadConfig::gso_only();
        assert!(gso_only.gso);
        assert!(!gso_only.gro);
        assert_eq!(gso_only.gso_segment_size, 0);
        let applied = configure_udp_socket(&sock, &gso_only);
        assert!(!applied.gro);
        assert!(!applied.gso);
    }

    #[test]
    fn gro_batch_segments_iterator_splits_correctly() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let buf = [1u8, 2, 3, 4, 5, 6, 7];

        let uncoalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 0,
            peer,
        };
        let parts: Vec<&[u8]> = uncoalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[..]]);

        let coalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 3,
            peer,
        };
        let parts: Vec<&[u8]> = coalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[0..3], &buf[3..6], &buf[6..7]]);
    }

    #[test]
    fn send_gso_batch_and_recv_gro_batch_roundtrip_loopback() -> io::Result<()> {
        let rx = UdpSocket::bind("127.0.0.1:0")?;
        let tx = UdpSocket::bind("127.0.0.1:0")?;
        let rx_addr = rx.local_addr()?;

        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let sent = send_gso_batch(&tx, rx_addr, &payload, 1000)?;
        assert_eq!(sent, payload.len());

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while received.len() < payload.len() {
            let batch = recv_gro_batch(&rx, &mut buf)?;
            for seg in batch.segments(&buf) {
                received.extend_from_slice(seg);
            }
        }
        assert_eq!(received, payload);
        Ok(())
    }
}
