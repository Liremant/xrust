//! Linux Kernel TLS (kTLS) offload (`SOL_TLS` / `TLS_TX` / `TLS_RX`).
//!
//! Provides Linux `<linux/tls.h>` ABI crypto-info structs for AES-128-GCM,
//! AES-256-GCM, and ChaCha20-Poly1305, runtime kernel capability probing
//! (`/proc/sys/net/ipv4/tcp_available_ulp` + `TCP_ULP` `setsockopt` probe),
//! socket installation helpers, and a zero-copy `splice(2)` relay path when
//! both TX and RX are offloaded — with automatic graceful fallback to
//! userspace TLS on non-Linux targets or unsupported kernels.

use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Linux `SOL_TLS` socket option level (`<linux/socket.h>`).
pub const SOL_TLS: i32 = 282;
/// Install TX crypto keys (`<linux/tls.h>`).
pub const TLS_TX: i32 = 1;
/// Install RX crypto keys (`<linux/tls.h>`).
pub const TLS_RX: i32 = 2;
/// Linux `TCP_ULP` socket option (`<netinet/tcp.h>`).
pub const TCP_ULP: i32 = 31;

/// TLS 1.2 wire version (`<linux/tls.h>`).
pub const TLS_1_2_VERSION: u16 = 0x0303;
/// TLS 1.3 wire version (`<linux/tls.h>`).
pub const TLS_1_3_VERSION: u16 = 0x0304;

/// `TLS_CIPHER_AES_GCM_128` (`<linux/tls.h>`).
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
/// `TLS_CIPHER_AES_GCM_256` (`<linux/tls.h>`).
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
/// `TLS_CIPHER_CHACHA20_POLY1305` (`<linux/tls.h>`).
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// Common header for Linux `struct tls_crypto_info`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

/// Linux `struct tls12_crypto_info_aes_gcm_128`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

/// Linux `struct tls12_crypto_info_aes_gcm_256`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

/// Linux `struct tls12_crypto_info_chacha20_poly1305`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls12CryptoInfoChacha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub salt: [u8; 0],
    pub rec_seq: [u8; 8],
}

/// Safe Rust representation of kTLS cipher parameters for a single direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtlsCryptoInfo {
    AesGcm128(Tls12CryptoInfoAesGcm128),
    AesGcm256(Tls12CryptoInfoAesGcm256),
    ChaCha20Poly1305(Tls12CryptoInfoChacha20Poly1305),
}

impl KtlsCryptoInfo {
    /// Constructs AES-128-GCM kTLS parameters.
    pub const fn aes_gcm_128(
        version: u16,
        key: [u8; 16],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_AES_GCM_128,
            },
            iv,
            key,
            salt,
            rec_seq,
        })
    }

    /// Constructs AES-256-GCM kTLS parameters.
    pub const fn aes_gcm_256(
        version: u16,
        key: [u8; 32],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_AES_GCM_256,
            },
            iv,
            key,
            salt,
            rec_seq,
        })
    }

    /// Constructs ChaCha20-Poly1305 kTLS parameters.
    pub const fn chacha20_poly1305(
        version: u16,
        key: [u8; 32],
        iv: [u8; 12],
        rec_seq: [u8; 8],
    ) -> Self {
        Self::ChaCha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
            info: TlsCryptoInfo {
                version,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
            },
            iv,
            key,
            salt: [],
            rec_seq,
        })
    }

    /// Returns the `TLS_CIPHER_*` constant for this key material.
    pub const fn cipher_type(&self) -> u16 {
        match self {
            Self::AesGcm128(_) => TLS_CIPHER_AES_GCM_128,
            Self::AesGcm256(_) => TLS_CIPHER_AES_GCM_256,
            Self::ChaCha20Poly1305(_) => TLS_CIPHER_CHACHA20_POLY1305,
        }
    }
}

/// Result of probing the host kernel for kTLS support.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KtlsProbeResult {
    /// Whether the kernel `tls` ULP can be attached to TCP sockets.
    pub supported: bool,
    /// Whether `"tls"` appeared in `/proc/sys/net/ipv4/tcp_available_ulp`.
    pub ulp_listed: bool,
}

/// Current kTLS offload state on a TCP socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KtlsState {
    /// kTLS is not active; use userspace TLS.
    #[default]
    Inactive,
    /// kTLS is active for the indicated directions.
    Active { tx: bool, rx: bool },
}

impl KtlsState {
    /// Returns `true` when both TX and RX are offloaded to the kernel,
    /// enabling zero-copy `splice(2)` between two sockets.
    pub const fn is_bidirectional(self) -> bool {
        matches!(self, Self::Active { tx: true, rx: true })
    }
}

/// Which data-plane path handled a [`copy_ktls_or_fallback`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPath {
    /// Kernel-to-kernel zero-copy `splice(2)` over kTLS sockets.
    KtlsSplice,
    /// Userspace fallback copy.
    UserspaceFallback,
}

/// Probes the host kernel for kTLS availability (uncached).
pub fn probe_kernel_support() -> KtlsProbeResult {
    imp::probe_kernel_support()
}

/// Returns `true` if the host kernel supports kTLS (cached).
pub fn kernel_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_kernel_support().supported)
}

/// Attempts to configure kTLS on `stream` with optional TX and RX keys.
///
/// Returns `Ok(KtlsState::Inactive)` when kTLS is unsupported on the current
/// OS/kernel or rejected by the socket, allowing callers to fall back cleanly
/// to userspace TLS without failing the connection.
pub fn configure_ktls(
    stream: &TcpStream,
    tx: Option<&KtlsCryptoInfo>,
    rx: Option<&KtlsCryptoInfo>,
) -> io::Result<KtlsState> {
    if tx.is_none() && rx.is_none() {
        return Ok(KtlsState::Inactive);
    }
    if !kernel_supported() {
        return Ok(KtlsState::Inactive);
    }
    imp::configure_ktls(stream, tx, rx)
}

/// Relays traffic bidirectionally between `a` and `b` using zero-copy
/// `splice(2)` when `ktls_state` is bidirectionally active and `splice` is
/// enabled; otherwise falls back to userspace copy.
pub async fn copy_ktls_or_fallback(
    a: &mut TcpStream,
    b: &mut TcpStream,
    ktls_state: KtlsState,
    idle: Duration,
) -> io::Result<RelayPath> {
    if ktls_state.is_bidirectional() && crate::splice::enabled() {
        crate::splice::copy_tcp(a, b, idle).await?;
        return Ok(RelayPath::KtlsSplice);
    }
    let _ = tokio::io::copy_bidirectional(a, b).await?;
    Ok(RelayPath::UserspaceFallback)
}

/// Generic userspace TLS fallback relay for arbitrary `AsyncRead + AsyncWrite`
/// streams.
pub async fn copy_userspace_fallback<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(a, b).await
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::mem;
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::net::TcpStream;

    use super::{
        KtlsCryptoInfo, KtlsProbeResult, KtlsState, SOL_TLS, TCP_ULP, TLS_RX, TLS_TX,
        Tls12CryptoInfoAesGcm128, Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChacha20Poly1305,
    };

    const ULP_SYSCTL_PATH: &str = "/proc/sys/net/ipv4/tcp_available_ulp";

    fn check_proc_ulp() -> bool {
        std::fs::read_to_string(ULP_SYSCTL_PATH)
            .map(|content| content.split_whitespace().any(|tok| tok == "tls"))
            .unwrap_or(false)
    }

    fn attach_tls_ulp(fd: RawFd) -> io::Result<()> {
        let ulp = b"tls\0";
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_ULP,
                ulp.as_ptr().cast::<libc::c_void>(),
                (ulp.len() - 1) as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_tls_crypto(fd: RawFd, direction: libc::c_int, info: &KtlsCryptoInfo) -> io::Result<()> {
        let (ptr, len) = match info {
            KtlsCryptoInfo::AesGcm128(c) => (
                (c as *const Tls12CryptoInfoAesGcm128).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoAesGcm128>(),
            ),
            KtlsCryptoInfo::AesGcm256(c) => (
                (c as *const Tls12CryptoInfoAesGcm256).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoAesGcm256>(),
            ),
            KtlsCryptoInfo::ChaCha20Poly1305(c) => (
                (c as *const Tls12CryptoInfoChacha20Poly1305).cast::<libc::c_void>(),
                mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
            ),
        };
        let ret = unsafe { libc::setsockopt(fd, SOL_TLS, direction, ptr, len as libc::socklen_t) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn is_ktls_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(
                libc::ENOENT
                    | libc::ENOPROTOOPT
                    | libc::EOPNOTSUPP
                    | libc::EINVAL
                    | libc::EPERM
                    | libc::EACCES
                    | libc::ENOTCONN
            )
        )
    }

    pub fn probe_kernel_support() -> KtlsProbeResult {
        let ulp_listed = check_proc_ulp();
        // Also verify via setsockopt on a fresh TCP socket when possible.
        // Note: unconnected TCP sockets may return ENOTCONN even when the
        // `tls` ULP module is loaded; ENOENT/ENOPROTOOPT means unavailable.
        let sock_supported = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map(|s| match attach_tls_ulp(s.as_raw_fd()) {
            Ok(()) => true,
            Err(err) => err.raw_os_error() == Some(libc::ENOTCONN),
        })
        .unwrap_or(false);

        KtlsProbeResult {
            supported: ulp_listed || sock_supported,
            ulp_listed,
        }
    }

    pub fn configure_ktls(
        stream: &TcpStream,
        tx: Option<&KtlsCryptoInfo>,
        rx: Option<&KtlsCryptoInfo>,
    ) -> io::Result<KtlsState> {
        let fd = stream.as_raw_fd();
        if let Err(err) = attach_tls_ulp(fd) {
            if is_ktls_unsupported_err(&err) {
                return Ok(KtlsState::Inactive);
            }
            return Err(err);
        }

        let mut tx_ok = false;
        if let Some(tx_info) = tx {
            match set_tls_crypto(fd, TLS_TX, tx_info) {
                Ok(()) => tx_ok = true,
                Err(err) if is_ktls_unsupported_err(&err) => return Ok(KtlsState::Inactive),
                Err(err) => return Err(err),
            }
        }

        let mut rx_ok = false;
        if let Some(rx_info) = rx {
            match set_tls_crypto(fd, TLS_RX, rx_info) {
                Ok(()) => rx_ok = true,
                Err(err) if is_ktls_unsupported_err(&err) => {
                    return Ok(if tx_ok {
                        KtlsState::Active {
                            tx: true,
                            rx: false,
                        }
                    } else {
                        KtlsState::Inactive
                    });
                }
                Err(err) => return Err(err),
            }
        }

        if tx_ok || rx_ok {
            Ok(KtlsState::Active {
                tx: tx_ok,
                rx: rx_ok,
            })
        } else {
            Ok(KtlsState::Inactive)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    use tokio::net::TcpStream;

    use super::{KtlsCryptoInfo, KtlsProbeResult, KtlsState};

    pub fn probe_kernel_support() -> KtlsProbeResult {
        KtlsProbeResult {
            supported: false,
            ulp_listed: false,
        }
    }

    pub fn configure_ktls(
        _stream: &TcpStream,
        _tx: Option<&KtlsCryptoInfo>,
        _rx: Option<&KtlsCryptoInfo>,
    ) -> io::Result<KtlsState> {
        Ok(KtlsState::Inactive)
    }
}

#[cfg(test)]
mod tests {
    use std::mem;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn crypto_info_abi_layouts_match_linux_headers() {
        assert_eq!(mem::size_of::<TlsCryptoInfo>(), 4);
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoAesGcm128>(),
            4 + 8 + 16 + 4 + 8
        );
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoAesGcm256>(),
            4 + 8 + 32 + 4 + 8
        );
        assert_eq!(
            mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
            4 + 12 + 32 + 8
        );

        let c128 = KtlsCryptoInfo::aes_gcm_128(TLS_1_3_VERSION, [1; 16], [2; 8], [3; 4], [4; 8]);
        assert_eq!(c128.cipher_type(), TLS_CIPHER_AES_GCM_128);

        let c256 = KtlsCryptoInfo::aes_gcm_256(TLS_1_3_VERSION, [5; 32], [6; 8], [7; 4], [8; 8]);
        assert_eq!(c256.cipher_type(), TLS_CIPHER_AES_GCM_256);

        let chacha = KtlsCryptoInfo::chacha20_poly1305(TLS_1_3_VERSION, [9; 32], [10; 12], [11; 8]);
        assert_eq!(chacha.cipher_type(), TLS_CIPHER_CHACHA20_POLY1305);
    }

    #[test]
    fn probe_completes_gracefully_on_current_platform() {
        let probe = probe_kernel_support();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!probe.supported);
            assert!(!probe.ulp_listed);
        }
        assert!(!KtlsState::Inactive.is_bidirectional());
        assert!(
            !KtlsState::Active {
                tx: true,
                rx: false
            }
            .is_bidirectional()
        );
        assert!(KtlsState::Active { tx: true, rx: true }.is_bidirectional());
    }

    #[tokio::test]
    async fn inactive_ktls_falls_back_to_userspace_relay() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let (mut client, (mut relay_a, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut relay_b, (mut origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

        let relay = tokio::spawn(async move {
            copy_ktls_or_fallback(
                &mut relay_a,
                &mut relay_b,
                KtlsState::Inactive,
                Duration::from_secs(5),
            )
            .await
        });

        let c_task = tokio::spawn(async move {
            client.write_all(b"hello ktls fallback").await?;
            client.shutdown().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"reply from origin");
            Ok::<_, io::Error>(())
        });
        let o_task = tokio::spawn(async move {
            origin.write_all(b"reply from origin").await?;
            origin.shutdown().await?;
            let mut buf = Vec::new();
            origin.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"hello ktls fallback");
            Ok::<_, io::Error>(())
        });

        let path = relay.await.unwrap()?;
        c_task.await.unwrap()?;
        o_task.await.unwrap()?;
        assert_eq!(path, RelayPath::UserspaceFallback);
        Ok(())
    }

    #[test]
    fn sockopt_ktls_toggle_defaults_false_and_parses_opt_in() {
        let default_opts: crate::config::SocketOptions = serde_json::from_str("{}").unwrap();
        assert!(!default_opts.ktls);

        let enabled_opts: crate::config::SocketOptions =
            serde_json::from_str(r#"{"ktls": true}"#).unwrap();
        assert!(enabled_opts.ktls);
    }
}
