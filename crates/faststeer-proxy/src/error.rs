//! Errors of calls the broker makes to a session pod on its own (readiness, discovery, the
//! live-view connection). Messages never carry pod addresses, CDP payloads or tokens.

/// A failed call to the browser in a session pod.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    /// TCP connect or the HTTP exchange failed.
    #[error("could not connect to the browser: {0}")]
    Connect(String),
    /// No answer in time.
    #[error("the browser did not answer within {0} seconds")]
    Timeout(u64),
    /// The browser answered with an unexpected HTTP status.
    #[error("the browser answered HTTP {0}")]
    Status(u16),
    /// The browser's answer does not have the expected shape.
    #[error("the browser's answer is not valid: {0}")]
    BadResponse(&'static str),
    /// The browser's answer is over the size limit.
    #[error("the browser's answer is larger than {0} bytes")]
    TooLarge(usize),
    /// The WebSocket to the browser closed.
    #[error("the browser closed the connection")]
    Closed,
    /// The WebSocket to the browser failed.
    #[error("the WebSocket to the browser failed: {0}")]
    WebSocket(String),
}
