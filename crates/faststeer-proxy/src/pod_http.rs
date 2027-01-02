//! Plain HTTP/1.1 requests to the DevTools endpoint of a session pod (`/json/*`). `Host` is the
//! pod address (Chrome refuses other hosts), no `Origin` is sent, bodies are size-limited.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{HOST, HeaderValue};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;

use crate::ProxyError;
use crate::upgrade::{AbortOnDrop, io_reason};

/// An answer of the pod.
#[derive(Debug)]
pub(crate) struct PodResponse {
    pub(crate) status: StatusCode,
    pub(crate) body: Bytes,
}

/// An HTTP/1.1 client connection with a small read buffer.
pub(crate) fn client() -> hyper::client::conn::http1::Builder {
    let mut b = hyper::client::conn::http1::Builder::new();
    b.max_buf_size(64 * 1024);
    b
}

/// Sends one request and reads at most `max_body` bytes of the answer, all within `timeout`.
pub(crate) async fn request(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    max_body: usize,
    timeout: Duration,
) -> Result<PodResponse, ProxyError> {
    tokio::time::timeout(timeout, exchange(addr, method, path_and_query, max_body))
        .await
        .map_err(|_| ProxyError::Timeout(timeout.as_secs().max(1)))?
}

async fn exchange(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    max_body: usize,
) -> Result<PodResponse, ProxyError> {
    let mut req = Request::new(Empty::<Bytes>::new());
    *req.method_mut() = method;
    *req.uri_mut() = path_and_query
        .parse()
        .map_err(|_| ProxyError::BadResponse("request path"))?;
    req.headers_mut().insert(
        HOST,
        HeaderValue::try_from(addr.to_string()).map_err(|_| ProxyError::BadResponse("host"))?,
    );
    let tcp = crate::devtools::connect_pod(addr)
        .await
        .map_err(|e| ProxyError::Connect(io_reason(&e)))?;
    let (mut sender, conn) = client()
        .handshake(TokioIo::new(tcp))
        .await
        .map_err(|_| ProxyError::Connect("HTTP handshake failed".into()))?;
    let _conn = AbortOnDrop(tokio::spawn(conn));
    let resp = sender
        .send_request(req)
        .await
        .map_err(|_| ProxyError::Connect("the connection closed during the request".into()))?;
    let status = resp.status();
    let mut body = resp.into_body();
    let mut buf = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ProxyError::Connect("the answer was cut off".into()))?;
        if let Ok(d) = frame.into_data() {
            if buf.len() + d.len() > max_body {
                return Err(ProxyError::TooLarge(max_body));
            }
            buf.extend_from_slice(&d);
        }
    }
    Ok(PodResponse {
        status,
        body: buf.freeze(),
    })
}
