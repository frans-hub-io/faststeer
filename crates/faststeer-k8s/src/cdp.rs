//! CDP readiness: a session pod of kind `cdp` is ready for clients once `GET /json/version`
//! answers through the pod address (the path the proxy uses), not just when the kubelet's probe
//! passes.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::pod::CDP_VERSION_PATH;

/// Largest `/json/version` answer read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Whether the DevTools endpoint at `addr` answers `GET /json/version` with 200 and a browser
/// WebSocket URL within `timeout`. The `Host` header is the address itself: Chrome refuses
/// names other than IP addresses and `localhost`.
pub async fn json_version_answers(addr: SocketAddr, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, fetch(addr))
        .await
        .ok()
        .flatten()
        .is_some_and(|(status, body)| status == 200 && body.contains("\"webSocketDebuggerUrl\""))
}

async fn fetch(addr: SocketAddr) -> Option<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let req = format!(
        "GET {CDP_VERSION_PATH} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.ok()?;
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

    /// A one-endpoint DevTools stand-in answering every connection with `status` and `body`.
    pub(crate) async fn fake_devtools(status: u16, body: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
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
        assert!(json_version_answers(fake_devtools(200, VERSION).await, t).await);
        assert!(!json_version_answers(fake_devtools(500, VERSION).await, t).await);
        assert!(!json_version_answers(fake_devtools(200, "{}").await, t).await);
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        assert!(!json_version_answers(closed, t).await);
        // A listener that never answers runs into the timeout.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(
            !json_version_answers(silent.local_addr().unwrap(), Duration::from_millis(200)).await
        );
    }
}
