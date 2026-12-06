//! The broker's side of the DevTools forwarder authentication (S2-02). Every TCP connection the
//! broker opens to a session pod goes through [`connect_pod`]: when a key is known for the
//! address it writes the preamble (`FSDT1 <key>\n`) before anything else, and it refuses to dial
//! [`CDP_PORT`] without one. The keys come from the sources registered with
//! [`add_key_source`]: `faststeer serve` registers the Kubernetes backend, which reads them from
//! the pod specs in its cache.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use faststeer_core::model::{CDP_PORT, DEVTOOLS_KEY_HEX_LEN, DEVTOOLS_PREAMBLE_PREFIX};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Bytes of a preamble: the prefix, the key and `\n`.
pub const PREAMBLE_LEN: usize = DEVTOOLS_PREAMBLE_PREFIX.len() + DEVTOOLS_KEY_HEX_LEN + 1;

/// A pod's DevTools key: [`DEVTOOLS_KEY_HEX_LEN`] lowercase hex characters. `Debug` does not show
/// it, and nothing in this crate logs it.
#[derive(Clone, PartialEq, Eq)]
pub struct DevtoolsKey(String);

impl DevtoolsKey {
    /// The key, if `s` is exactly [`DEVTOOLS_KEY_HEX_LEN`] lowercase hex characters.
    pub fn parse(s: &str) -> Option<Self> {
        is_key(s.as_bytes()).then(|| Self(s.to_string()))
    }

    /// The key's characters.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The preamble a connection to the forwarder starts with.
    pub fn preamble(&self) -> [u8; PREAMBLE_LEN] {
        let mut p = [0u8; PREAMBLE_LEN];
        let (prefix, rest) = p.split_at_mut(DEVTOOLS_PREAMBLE_PREFIX.len());
        prefix.copy_from_slice(DEVTOOLS_PREAMBLE_PREFIX);
        rest[..DEVTOOLS_KEY_HEX_LEN].copy_from_slice(self.0.as_bytes());
        rest[DEVTOOLS_KEY_HEX_LEN] = b'\n';
        p
    }
}

impl std::fmt::Debug for DevtoolsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DevtoolsKey(<redacted>)")
    }
}

/// Whether `b` is a well-formed key.
pub(crate) fn is_key(b: &[u8]) -> bool {
    b.len() == DEVTOOLS_KEY_HEX_LEN && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Where the broker finds the DevTools key of a session pod address.
pub trait DevtoolsKeySource: Send + Sync {
    /// The key of the pod that answers at `addr`, if this source knows one.
    fn devtools_key(&self, addr: SocketAddr) -> Option<DevtoolsKey>;
}

static SOURCES: RwLock<Vec<Arc<dyn DevtoolsKeySource>>> = RwLock::new(Vec::new());

/// Adds a key source for every later [`connect_pod`] of this process. Sources are asked in the
/// order they were added; the first key wins.
pub fn add_key_source(source: Arc<dyn DevtoolsKeySource>) {
    SOURCES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .push(source);
}

fn key_for(addr: SocketAddr) -> Option<DevtoolsKey> {
    let sources = SOURCES.read().unwrap_or_else(|e| e.into_inner()).clone();
    sources.iter().find_map(|s| s.devtools_key(addr))
}

/// Opens a TCP connection to a session pod: the only way this crate dials a pod. With a key for
/// `addr` the preamble is written first; [`CDP_PORT`] without a key is refused before any
/// connection is made, so no code path reaches a forwarder unauthenticated.
pub async fn connect_pod(addr: SocketAddr) -> io::Result<TcpStream> {
    let key = key_for(addr);
    if key.is_none() && addr.port() == CDP_PORT {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no DevTools key is known for this session pod",
        ));
    }
    let mut tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    if let Some(k) = key {
        tcp.write_all(&k.preamble()).await?;
    }
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct One(SocketAddr, DevtoolsKey);

    impl DevtoolsKeySource for One {
        fn devtools_key(&self, addr: SocketAddr) -> Option<DevtoolsKey> {
            (addr == self.0).then(|| self.1.clone())
        }
    }

    #[test]
    fn keys_are_64_lowercase_hex_and_never_debug_printed() {
        let k = DevtoolsKey::parse(KEY).unwrap();
        assert_eq!(k.expose(), KEY);
        assert!(!format!("{k:?}").contains("0123"));
        for bad in [
            "",
            &KEY[1..],
            &format!("{KEY}0"),
            &KEY.to_uppercase(),
            &KEY.replace('a', "g"),
            &format!(" {}", &KEY[1..]),
        ] {
            assert!(DevtoolsKey::parse(bad).is_none(), "{bad}");
        }
        let p = k.preamble();
        assert_eq!(p.len(), 71);
        assert_eq!(&p[..6], b"FSDT1 ");
        assert_eq!(&p[6..70], KEY.as_bytes());
        assert_eq!(p[70], b'\n');
    }

    #[tokio::test]
    async fn the_devtools_port_is_never_dialled_without_a_key() {
        // A port no test listens on: the refusal comes before any connect.
        let addr: SocketAddr = format!("127.0.0.1:{CDP_PORT}").parse().unwrap();
        let e = connect_pod(addr).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn the_preamble_goes_first_when_a_key_is_known() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        add_key_source(Arc::new(One(addr, DevtoolsKey::parse(KEY).unwrap())));
        let mut c = connect_pod(addr).await.unwrap();
        c.write_all(b"GET /").await.unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = vec![0u8; PREAMBLE_LEN + 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..PREAMBLE_LEN],
            &DevtoolsKey::parse(KEY).unwrap().preamble()
        );
        assert_eq!(&buf[PREAMBLE_LEN..], b"GET /");

        // Other addresses get a plain connection.
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = connect_pod(l2.local_addr().unwrap()).await.unwrap();
        c.write_all(b"GET /").await.unwrap();
        let (mut s, _) = l2.accept().await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET /");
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
