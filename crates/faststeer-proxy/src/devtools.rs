//! The broker's side of the DevTools forwarder authentication (S2-02, S2-11: protocol FSDT2,
//! see [`faststeer_core::devtools`]). Every TCP connection the broker opens to a session pod
//! goes through [`connect_pod`]. When the pod UID of the address is known, it reads the
//! forwarder's challenge (`FSDT2 <nonce>\n`), writes the signature of the nonce and the UID with
//! the installation's signer, and only then hands the connection to the caller. It refuses to
//! dial [`CDP_PORT`] without a UID and a signer.
//!
//! The UIDs come from the sources registered with [`add_uid_source`] (`faststeer serve`
//! registers the Kubernetes backend, which maps the addresses of its live session pods); the
//! signer is the one registered with [`set_signer`] at the start of `serve`. Nonces and
//! signatures are never logged or put into an error.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use faststeer_core::devtools::{CHALLENGE_LEN, DevtoolsSigner};
use faststeer_core::model::{CDP_PORT, DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// Kernel receive buffer of a connection to a session pod. Left to itself the kernel lets it grow
/// to several MiB, which count against the broker's memory limit while a client does not read.
const POD_RECEIVE_BUFFER: u32 = 256 * 1024;

/// Kernel send buffer of a connection to a session pod, for a pod that does not read.
const POD_SEND_BUFFER: u32 = 256 * 1024;

/// Where the broker finds the pod UID of a session pod address.
pub trait PodUidSource: Send + Sync {
    /// The UID of the pod that answers at `addr`, if this source knows exactly one.
    fn pod_uid(&self, addr: SocketAddr) -> Option<String>;
}

static SOURCES: RwLock<Vec<Arc<dyn PodUidSource>>> = RwLock::new(Vec::new());
static SIGNER: RwLock<Option<Arc<DevtoolsSigner>>> = RwLock::new(None);

/// Adds a UID source for every later [`connect_pod`] of this process. Sources are asked in the
/// order they were added; the first answer wins.
pub fn add_uid_source(source: Arc<dyn PodUidSource>) {
    SOURCES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .push(source);
}

/// Sets the signer every later [`connect_pod`] of this process answers challenges with (the
/// installation's key, the same as the public key in the session pods).
pub fn set_signer(signer: Arc<DevtoolsSigner>) {
    *SIGNER.write().unwrap_or_else(|e| e.into_inner()) = Some(signer);
}

fn uid_for(addr: SocketAddr) -> Option<String> {
    let sources = SOURCES.read().unwrap_or_else(|e| e.into_inner()).clone();
    sources.iter().find_map(|s| s.pod_uid(addr))
}

fn signer() -> Option<Arc<DevtoolsSigner>> {
    SIGNER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Answers the forwarder's challenge on `s` for the pod `pod_uid`: reads exactly
/// [`CHALLENGE_LEN`] bytes, then writes the answer line. A malformed challenge is an
/// `InvalidData` error whose message does not contain it. No timeout: callers bound it.
pub async fn answer_challenge<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    signer: &DevtoolsSigner,
    pod_uid: &str,
) -> io::Result<()> {
    let mut challenge = [0u8; CHALLENGE_LEN];
    s.read_exact(&mut challenge).await?;
    let answer = signer.answer(pod_uid, &challenge).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the DevTools forwarder sent no valid challenge",
        )
    })?;
    s.write_all(&answer).await
}

/// Opens a TCP connection to a session pod: the only way this crate dials a pod. With a pod UID
/// for `addr` and a signer, the forwarder's challenge is answered first (within
/// [`DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS`]); [`CDP_PORT`] without both is refused before any
/// connection is made, so no code path reaches a forwarder unauthenticated.
pub async fn connect_pod(addr: SocketAddr) -> io::Result<TcpStream> {
    let auth = uid_for(addr).zip(signer());
    if auth.is_none() && addr.port() == CDP_PORT {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "this broker cannot authenticate to this session pod's DevTools forwarder",
        ));
    }
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    let _ = socket.set_recv_buffer_size(POD_RECEIVE_BUFFER);
    let _ = socket.set_send_buffer_size(POD_SEND_BUFFER);
    let mut tcp = socket.connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    if let Some((uid, signer)) = auth {
        tokio::time::timeout(
            Duration::from_secs(DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS),
            answer_challenge(&mut tcp, &signer, &uid),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "the DevTools forwarder sent no challenge in time",
            )
        })??;
    }
    Ok(tcp)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use faststeer_core::devtools::{Nonce, RESPONSE_LEN};
    use tokio::net::TcpListener;

    /// The signer of this crate's tests: every test registers the same one, so the process-wide
    /// signer is the same whatever order they run in.
    pub(crate) fn test_signer() -> Arc<DevtoolsSigner> {
        Arc::new(DevtoolsSigner::from_seed(&[0x5a; 32]))
    }

    pub(crate) struct One(pub SocketAddr, pub &'static str);

    impl PodUidSource for One {
        fn pod_uid(&self, addr: SocketAddr) -> Option<String> {
            (addr == self.0).then(|| self.1.to_string())
        }
    }

    const UID: &str = "7d0c7a52-4c1e-4f7e-9a51-1f6b2b7e3c10";

    #[tokio::test]
    async fn the_devtools_port_is_never_dialled_without_a_uid() {
        set_signer(test_signer());
        // A port no test listens on: the refusal comes before any connect.
        let addr: SocketAddr = format!("127.0.0.1:{CDP_PORT}").parse().unwrap();
        let e = connect_pod(addr).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    /// S2-11: the broker reads the challenge, answers with a signature that verifies for the
    /// pod's UID and that nonce, and only then writes the caller's bytes.
    #[tokio::test]
    async fn the_challenge_is_answered_before_anything_else() {
        let signer = test_signer();
        set_signer(signer.clone());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        add_uid_source(Arc::new(One(addr, UID)));
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let nonce = Nonce::generate().unwrap();
            s.write_all(&nonce.challenge()).await.unwrap();
            let mut answer = [0u8; RESPONSE_LEN];
            s.read_exact(&mut answer).await.unwrap();
            let mut rest = [0u8; 5];
            s.read_exact(&mut rest).await.unwrap();
            (nonce, answer, rest)
        });
        let mut c = connect_pod(addr).await.unwrap();
        c.write_all(b"GET /").await.unwrap();
        let (nonce, answer, rest) = server.await.unwrap();
        assert!(signer.public_key().verify(UID, &nonce, &answer));
        assert_eq!(&rest, b"GET /");

        // Other addresses get a plain connection.
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = connect_pod(l2.local_addr().unwrap()).await.unwrap();
        c.write_all(b"GET /").await.unwrap();
        let (mut s, _) = l2.accept().await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET /");
    }

    /// A peer that sends no challenge, or a malformed one, gets no answer and the connection
    /// fails; the error does not echo what the peer sent.
    #[tokio::test]
    async fn a_missing_or_malformed_challenge_fails_the_connection() {
        set_signer(test_signer());
        for bytes in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n0123456789abcdef0123456789abcdef0"
                .to_vec(),
            Vec::new(),
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            add_uid_source(Arc::new(One(addr, UID)));
            let silent = bytes.is_empty();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                s.write_all(&bytes).await.unwrap();
                let mut got = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_secs(DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS + 1),
                    s.read_to_end(&mut got),
                )
                .await;
                got
            });
            let e = connect_pod(addr).await.unwrap_err();
            if silent {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            } else {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData);
                assert!(!e.to_string().contains("0123"), "{e}");
            }
            assert!(server.await.unwrap().is_empty(), "nothing was written");
        }
    }

    /// Every TCP connection of this crate to a pod goes through [`connect_pod`].
    #[test]
    fn no_other_module_dials_a_pod() {
        for (name, src) in [
            ("cdp/mod.rs", include_str!("cdp/mod.rs")),
            ("cdp/ws.rs", include_str!("cdp/ws.rs")),
            ("cdp/json.rs", include_str!("cdp/json.rs")),
            ("cdp/inspect.rs", include_str!("cdp/inspect.rs")),
            ("pod_http.rs", include_str!("pod_http.rs")),
            ("playwright.rs", include_str!("playwright.rs")),
            ("screencast.rs", include_str!("screencast.rs")),
            ("tunnel.rs", include_str!("tunnel.rs")),
            ("upgrade.rs", include_str!("upgrade.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            assert!(!code.contains("TcpStream::connect"), "{name}");
            assert!(!code.contains("TcpSocket"), "{name}");
        }
    }
}
