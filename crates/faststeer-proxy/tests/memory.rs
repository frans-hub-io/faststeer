#![allow(missing_docs)]
//! What the broker holds while a browser or a client does not behave: a raw TCP browser that
//! keeps almost no memory itself answers, so the growth of this process is the broker's. One test,
//! because the measurements share the process.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::cdp::{cdp_front, cdp_front_with};
use faststeer_proxy::budget::{BudgetLimits, MessageBudget};
use faststeer_proxy::cdp::{CdpPolicy, CdpTarget, JsonEndpoint, browser_ready, proxy_json};
use faststeer_proxy::screencast::{self, LiveViewOptions};
use faststeer_proxy::{NoopHooks, ProxyError, ProxyLimits, Stop};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PAGE: &str = "2C102082BC053A72A8D6C000A42B9652";
const MIB: usize = 1024 * 1024;

fn status_mib(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap()
        / 1024
}

/// Resets the peak counter and returns the memory in use.
fn reset_peak() -> u64 {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    status_mib("VmRSS:")
}

fn peak_since(before: u64) -> u64 {
    status_mib("VmHWM:").saturating_sub(before)
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read_u8().await {
            Ok(b) => buf.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn ws_header(len: usize, mask: bool) -> Vec<u8> {
    let mut h = vec![0x81u8, if mask { 0xff } else { 127 }];
    h.extend_from_slice(&(len as u64).to_be_bytes());
    if mask {
        h.extend_from_slice(&[0; 4]);
    }
    h
}

async fn upgrade_request(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /cdp/devtools/browser HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 101"));
    s
}

async fn write_zeros(s: &mut TcpStream, fill: u8, mut left: usize) -> std::io::Result<()> {
    let chunk = [fill; 16 * 1024];
    while left > 0 {
        let n = left.min(chunk.len());
        s.write_all(&chunk[..n]).await?;
        left -= n;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Pod {
    /// One text message of this size right after the handshake.
    Answer(usize),
    /// Live-view frames of this size that are no JPEG.
    Frames(usize),
    /// Reads nothing after the handshake.
    Silent,
}

/// A browser that answers `/json/version` with `version` and every WebSocket as `pod` says.
/// The counter is how many bytes it could send on WebSockets.
async fn raw_browser(version: Arc<Vec<u8>>, pod: Pod) -> (SocketAddr, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let sent = Arc::new(AtomicU64::new(0));
    let out = sent.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (version, sent) = (version.clone(), sent.clone());
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                if !head.starts_with("GET /devtools/") {
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        version.len()
                    );
                    let _ = s.write_all(h.as_bytes()).await;
                    let _ = s.write_all(&version).await;
                    return;
                }
                let key = head
                    .lines()
                    .find_map(|l| l.strip_prefix("sec-websocket-key: "))
                    .unwrap();
                let accept = faststeer_proxy::accept_key(key.trim().as_bytes());
                let r = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    accept.to_str().unwrap()
                );
                s.write_all(r.as_bytes()).await.unwrap();
                match pod {
                    Pod::Silent => {}
                    Pod::Answer(n) => {
                        let _ = s.write_all(&ws_header(n, false)).await;
                        for _ in 0..n / (16 * 1024) {
                            if write_zeros(&mut s, b'x', 16 * 1024).await.is_err() {
                                return;
                            }
                            sent.fetch_add(16 * 1024, Ordering::Relaxed);
                        }
                    }
                    Pod::Frames(n) => {
                        let created = format!(
                            r#"{{"method":"Target.targetCreated","params":{{"targetInfo":{{"targetId":"{PAGE}","type":"page"}}}}}}"#
                        );
                        for m in [created.as_str(), r#"{"id":2,"result":{"sessionId":"S"}}"#] {
                            let _ = s
                                .write_all(&[&[0x81, m.len() as u8][..], m.as_bytes()].concat())
                                .await;
                        }
                        let start = r#"{"method":"Page.screencastFrame","sessionId":"S","params":{"sessionId":1,"data":""#;
                        let end = r#""}}"#;
                        for _ in 0..40 {
                            let _ = s
                                .write_all(&ws_header(start.len() + n + end.len(), false))
                                .await;
                            let _ = s.write_all(start.as_bytes()).await;
                            if write_zeros(&mut s, b'A', n).await.is_err() {
                                return;
                            }
                            let _ = s.write_all(end.as_bytes()).await;
                            sent.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(120)).await;
            });
        }
    });
    (addr, out)
}

fn version() -> Arc<Vec<u8>> {
    Arc::new(br#"{"webSocketDebuggerUrl":"ws://x/devtools/browser/b"}"#.to_vec())
}

fn target(addr: SocketAddr) -> CdpTarget {
    CdpTarget {
        addr,
        ws_base: "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz"
            .parse()
            .unwrap(),
        policy: Arc::new(CdpPolicy::default()),
        budget: MessageBudget::default(),
    }
}

async fn unread_answers() -> u64 {
    let (pod, sent) = raw_browser(version(), Pod::Answer(60 * MIB)).await;
    let f = cdp_front(
        pod,
        CdpPolicy::default(),
        ProxyLimits::default(),
        Stop::default(),
    )
    .await;
    let before = reset_peak();
    let mut conns = Vec::new();
    for _ in 0..4 {
        conns.push(upgrade_request(f.addr).await);
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let held = peak_since(before);
    let passed = sent.load(Ordering::Relaxed) as usize / MIB;
    println!(
        "4 connections with an unread 60 MiB answer each: +{held} MiB, {passed} MiB left the browsers"
    );
    // A client that reads gets all of it.
    for s in &mut conns {
        let mut left = 60 * MIB + 10;
        let mut buf = vec![0; 64 * 1024];
        while left > 0 {
            let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "cut off with {left} bytes missing");
            left -= n.min(left);
        }
    }
    peak_since(before).max(held)
}

/// Clients of one team send the largest message to browsers that do not read.
async fn unread_commands() -> u64 {
    let (pod, _) = raw_browser(version(), Pod::Silent).await;
    let budget = MessageBudget::new(BudgetLimits {
        wait: Duration::from_secs(60),
        ..BudgetLimits::default()
    });
    let front = cdp_front_with(
        pod,
        CdpPolicy::default(),
        ProxyLimits::default(),
        Stop::default(),
        budget.clone(),
    )
    .await;
    let before = reset_peak();
    let mut conns = Vec::new();
    for _ in 0..40 {
        let addr = front.addr;
        conns.push(tokio::spawn(async move {
            let mut s = upgrade_request(addr).await;
            let n = 15 * MIB;
            let start = br#"{"id":1,"method":"Runtime.evaluate","params":{"expression":""#;
            let end = br#""}}"#;
            let _ = s
                .write_all(&ws_header(start.len() + n + end.len(), true))
                .await;
            let _ = s.write_all(start).await;
            let _ = write_zeros(&mut s, b'x', n).await;
            let _ = s.write_all(end).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }));
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let held = peak_since(before);
    let reserved = budget.reserved() / MIB;
    println!(
        "40 clients with a 15 MiB command for a browser that does not read: +{held} MiB, {reserved} MiB reserved"
    );
    conns.iter().for_each(|c| c.abort());
    assert!(budget.reserved() <= budget.limits().total);
    held
}

async fn many_keys() -> u64 {
    let (pod, _) = raw_browser(version(), Pod::Silent).await;
    let f = cdp_front(
        pod,
        CdpPolicy::default(),
        ProxyLimits::default(),
        Stop::default(),
    )
    .await;
    let mut text = String::from(r#"{"id":1,"method":"DOM.setFileInputFiles","params":{"x":{"#);
    for i in 0..700_000 {
        text.push_str(&format!("\"{i}\":0,"));
    }
    text.push_str(r#""end":0},"files":["#);
    text.push_str(&"0,".repeat(2_000_000));
    text.push_str("0]}}");
    let mut s = upgrade_request(f.addr).await;
    let before = reset_peak();
    s.write_all(&ws_header(text.len(), true)).await.unwrap();
    s.write_all(text.as_bytes()).await.unwrap();
    let mut reply = vec![0; 200];
    let n = s.read(&mut reply).await.unwrap();
    assert!(String::from_utf8_lossy(&reply[..n]).contains("only files under /tmp/"));
    let peak = peak_since(before);
    println!(
        "a command of {} MiB with 700 000 keys and 2 000 001 list entries: +{peak} MiB",
        text.len() / MIB
    );
    peak
}

async fn json_answers() -> u64 {
    let mut body = br#"{"webSocketDebuggerUrl":"ws://x/devtools/browser/b","a":["#.to_vec();
    body.extend_from_slice("0,".repeat(2 * MIB - 100).as_bytes());
    body.extend_from_slice(b"0]}");
    let (pod, _) = raw_browser(Arc::new(body), Pod::Silent).await;
    let before = reset_peak();
    let e = browser_ready(pod, Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(matches!(e, ProxyError::TooLarge(_)), "{e:?}");
    let c = common::conn_info();
    for e in [JsonEndpoint::Version, JsonEndpoint::List] {
        let r = proxy_json(e, &target(pod), &c, &NoopHooks).await;
        assert_eq!(r.status(), 502);
    }
    let peak = peak_since(before);
    println!("/json answers of 4 MiB: +{peak} MiB");
    peak
}

async fn frames(size: usize) -> u64 {
    let (pod, sent) = raw_browser(version(), Pod::Frames(size)).await;
    let before = reset_peak();
    let (mut sc, ctl) = screencast::start(
        pod,
        LiveViewOptions::default(),
        &MessageBudget::default(),
        common::budget_key(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let peak = peak_since(before);
    println!(
        "live-view frames of {} MiB that are no JPEG: +{peak} MiB, {} read",
        size / MIB,
        sent.load(Ordering::Relaxed) as usize / size
    );
    assert!(
        sc.frames.try_recv().is_err(),
        "a frame that is no JPEG reached the viewers"
    );
    ctl.stop().await;
    peak
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_memory_of_the_broker_is_bounded() {
    let small = frames(3 * MIB).await;
    let large = frames(32 * MIB).await;
    let json = json_answers().await;
    let keys = many_keys().await;
    let answers = unread_answers().await;
    let commands = unread_commands().await;
    assert!(answers < 16, "{answers} MiB");
    assert!(keys < 80, "{keys} MiB");
    assert!(json < 16, "{json} MiB");
    assert!(small < 24 && large < 24, "{small} MiB, {large} MiB");
    // One team: its share is half of the default 192 MiB.
    assert!(commands < 112, "{commands} MiB");
}
