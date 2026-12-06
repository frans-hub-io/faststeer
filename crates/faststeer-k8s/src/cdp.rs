//! CDP readiness: a session pod of kind `cdp` is ready for clients once `GET /json/version`
//! answers through the pod address (the path the proxy uses), not just when the kubelet's probe
//! passes. The check authenticates to the pod's DevTools forwarder like the proxy does
//! (`faststeer_proxy::devtools::connect_pod`): the preamble with the pod's key comes first, and
//! the DevTools port is never dialled without a key (S2-02).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use faststeer_core::model::{CDP_PORT, DEVTOOLS_KEY_HEX_LEN, DEVTOOLS_PREAMBLE_PREFIX};

use crate::pod::CDP_VERSION_PATH;

/// Largest `/json/version` answer read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// The bytes a connection to the forwarder starts with: `FSDT1 <key>\n`. `None` for a key that
/// is not [`DEVTOOLS_KEY_HEX_LEN`] lowercase hex characters.
pub fn devtools_preamble(key: &str) -> Option<Vec<u8>> {
    if key.len() != DEVTOOLS_KEY_HEX_LEN
        || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut p = DEVTOOLS_PREAMBLE_PREFIX.to_vec();
    p.extend_from_slice(key.as_bytes());
    p.push(b'\n');
    Some(p)
}

/// Whether the DevTools endpoint at `addr` answers `GET /json/version` with 200 and a browser
/// WebSocket URL within `timeout`. The `Host` header is the address itself: Chrome refuses
/// names other than IP addresses and `localhost`. With `key` the preamble goes first; the
/// DevTools port ([`CDP_PORT`]) is not dialled without a well-formed key.
pub async fn json_version_answers(addr: SocketAddr, key: Option<&str>, timeout: Duration) -> bool {
    let preamble = match key.map(devtools_preamble) {
        Some(Some(p)) => Some(p),
        Some(None) => return false,
        None if addr.port() == CDP_PORT => return false,
        None => None,
    };
    tokio::time::timeout(timeout, fetch(addr, preamble))
        .await
        .ok()
        .flatten()
        .is_some_and(|(status, body)| status == 200 && body.contains("\"webSocketDebuggerUrl\""))
}

async fn fetch(addr: SocketAddr, preamble: Option<Vec<u8>>) -> Option<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let mut req = preamble.unwrap_or_default();
    req.extend_from_slice(format!(
        "GET {CDP_VERSION_PATH} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    ).as_bytes());
    s.write_all(&req).await.ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected: Option<usize> = None;
    loop {
        if let Some(total) = expected
            && buf.len() >= total
        {
            break;
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_ANSWER_BYTES {
            return None;
        }
        if expected.is_none()
            && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&buf[..end]);
            if let Some(len) = content_length(&head) {
                if len > MAX_ANSWER_BYTES {
                    return None;
                }
                expected = Some(end + 4 + len);
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

/// The `Content-Length` of a response head. Chrome keeps the connection open after answering
/// even when asked to close it, so the answer ends where the length says.
fn content_length(head: &str) -> Option<usize> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A one-endpoint DevTools stand-in answering every connection with `status` and `body`. A
    /// forwarder preamble before the request is skipped.
    pub(crate) async fn fake_devtools(status: u16, body: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let mut req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.starts_with("FSDT1 ")
                        && let Some((_, rest)) = req.split_once('\n')
                    {
                        req = rest.to_string();
                    }
                    let ok = req.starts_with("GET /json/version HTTP/1.1\r\n")
                        && req.contains(&format!("Host: {addr}\r\n"));
                    let status = if ok { status } else { 400 };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    // Like Chrome, keep the connection open after the answer.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        addr
    }

    pub(crate) const VERSION: &str = r#"{"Browser":"HeadlessChrome/159.0.8154.59","Protocol-Version":"1.3","webSocketDebuggerUrl":"ws://127.0.0.1:6000/devtools/browser/x"}"#;

    #[tokio::test]
    async fn answers() {
        let t = Duration::from_secs(2);
        assert!(json_version_answers(fake_devtools(200, VERSION).await, None, t).await);
        assert!(!json_version_answers(fake_devtools(500, VERSION).await, None, t).await);
        assert!(!json_version_answers(fake_devtools(200, "{}").await, None, t).await);
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        assert!(!json_version_answers(closed, None, t).await);
        // A listener that never answers runs into the timeout.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(
            !json_version_answers(
                silent.local_addr().unwrap(),
                None,
                Duration::from_millis(200)
            )
            .await
        );
    }

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// S2-02: the check sends the preamble before the request, and never dials the DevTools
    /// port without a well-formed key.
    #[tokio::test]
    async fn the_preamble_goes_first() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 71];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, format!("FSDT1 {KEY}\n").into_bytes());
            let mut req = [0u8; 24];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET /json/version HTTP/1");
            let body = VERSION;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        assert!(json_version_answers(addr, Some(KEY), Duration::from_secs(2)).await);
        server.abort();

        let devtools: SocketAddr = format!("127.0.0.1:{CDP_PORT}").parse().unwrap();
        let t = Duration::from_millis(200);
        assert!(!json_version_answers(devtools, None, t).await);
        assert!(!json_version_answers(addr, Some(&KEY[1..]), t).await);
        assert!(!json_version_answers(addr, Some(&KEY.to_uppercase()), t).await);
        assert_eq!(devtools_preamble(&KEY[1..]), None);
    }
}
