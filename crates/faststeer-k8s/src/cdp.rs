//! CDP readiness: a session pod of kind `cdp` is ready for clients once `GET /json/version`
//! answers through the pod address (the path the proxy uses), not just when the kubelet's probe
//! passes. The check authenticates to the pod's DevTools forwarder like the proxy does
//! (`faststeer_proxy::devtools::connect_pod`, protocol FSDT2 of [`faststeer_core::devtools`]):
//! it answers the forwarder's challenge with the installation's signer and the pod's UID before
//! the request, and the DevTools port is never dialled without them (S2-02, S2-11).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use faststeer_core::devtools::{CHALLENGE_LEN, DevtoolsSigner};
use faststeer_core::model::CDP_PORT;

use crate::pod::CDP_VERSION_PATH;

/// Largest `/json/version` answer read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Whether the DevTools endpoint at `addr` answers `GET /json/version` with 200 and a browser
/// WebSocket URL within `timeout`. The `Host` header is the address itself: Chrome refuses
/// names other than IP addresses and `localhost`. With `auth` (the signer and the pod's UID) the
/// forwarder's challenge is answered first; the DevTools port ([`CDP_PORT`]) is not dialled
/// without it.
pub async fn json_version_answers(
    addr: SocketAddr,
    auth: Option<(&DevtoolsSigner, &str)>,
    timeout: Duration,
) -> bool {
    if auth.is_none() && addr.port() == CDP_PORT {
        return false;
    }
    tokio::time::timeout(timeout, fetch(addr, auth))
        .await
        .ok()
        .flatten()
        .is_some_and(|(status, body)| status == 200 && body.contains("\"webSocketDebuggerUrl\""))
}

async fn fetch(addr: SocketAddr, auth: Option<(&DevtoolsSigner, &str)>) -> Option<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    if let Some((signer, uid)) = auth {
        let mut challenge = [0u8; CHALLENGE_LEN];
        s.read_exact(&mut challenge).await.ok()?;
        s.write_all(&signer.answer(uid, &challenge)?).await.ok()?;
    }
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
    use faststeer_core::devtools::{DevtoolsPublicKey, Nonce, RESPONSE_LEN};
    use tokio::net::TcpListener;

    /// A one-endpoint DevTools stand-in answering every connection with `status` and `body`.
    pub(crate) async fn fake_devtools(status: u16, body: &'static str) -> SocketAddr {
        fake_forwarder(status, body, None).await
    }

    /// The pod UID a [`fake_forwarder`] verifies with; it may be set after the forwarder started.
    pub(crate) type UidCell = std::sync::Arc<std::sync::Mutex<String>>;

    /// [`fake_devtools`] behind a forwarder stand-in: with `auth` (the public key and the pod's
    /// UID) every connection gets a challenge first and is closed without an answer unless the
    /// signature verifies.
    pub(crate) async fn fake_forwarder(
        status: u16,
        body: &'static str,
        auth: Option<(DevtoolsPublicKey, UidCell)>,
    ) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let auth = auth.clone();
                tokio::spawn(async move {
                    if let Some((key, uid)) = auth {
                        let nonce = Nonce::generate().unwrap();
                        let _ = s.write_all(&nonce.challenge()).await;
                        let mut answer = [0u8; RESPONSE_LEN];
                        let uid = uid.lock().unwrap().clone();
                        if s.read_exact(&mut answer).await.is_err()
                            || !key.verify(&uid, &nonce, &answer)
                        {
                            return;
                        }
                    }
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

    const UID: &str = "5f0e8c1a-3b2d-4e6f-8a9b-0c1d2e3f4a5b";

    /// S2-02, S2-11: the check answers the challenge for the pod's UID before the request, gets
    /// nothing with another key or UID, and never dials the DevTools port without a signer.
    #[tokio::test]
    async fn the_challenge_is_answered_first() {
        let signer = DevtoolsSigner::from_seed(&[3u8; 32]);
        let addr = fake_forwarder(
            200,
            VERSION,
            Some((
                signer.public_key().clone(),
                UidCell::new(UID.to_string().into()),
            )),
        )
        .await;
        let t = Duration::from_secs(2);
        assert!(json_version_answers(addr, Some((&signer, UID)), t).await);
        let other = DevtoolsSigner::from_seed(&[4u8; 32]);
        assert!(!json_version_answers(addr, Some((&other, UID)), t).await);
        let other_uid = "5f0e8c1a-3b2d-4e6f-8a9b-0c1d2e3f4a5c";
        assert!(!json_version_answers(addr, Some((&signer, other_uid)), t).await);
        assert!(!json_version_answers(addr, None, t).await);
        assert!(!json_version_answers(addr, Some((&signer, "not a uid")), t).await);

        let devtools: SocketAddr = format!("127.0.0.1:{CDP_PORT}").parse().unwrap();
        assert!(!json_version_answers(devtools, None, Duration::from_millis(200)).await);
    }
}
