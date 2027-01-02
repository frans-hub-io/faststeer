//! WebSocket frames read and written one at a time, so that the broker knows the size of a
//! message before it takes memory for it, and can pass a message on without holding it.

use std::io::Cursor;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Utf8Bytes;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::FrameHeader;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Control, Data, OpCode};

use crate::budget::{BudgetKey, Busy, MessageBudget, Reservation};

/// Read buffer of a connection, per direction.
const BUF: usize = 32 * 1024;
/// Room kept in front of a received message for the header it is sent on with.
const HEADROOM: usize = 14;
/// How much of an announced message is taken from the allocator at a time.
const STEP: usize = 64 * 1024;

/// Time for a message of `bytes` to arrive or to be written: 30 s plus 1 s for every 256 KiB.
pub(crate) fn transfer_time(bytes: u64) -> Duration {
    Duration::from_secs(30 + bytes / (256 * 1024))
}

/// Which side of the connection the peer is; only clients mask their frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Peer {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameError {
    /// The peer closed or reset the connection.
    Gone,
    /// Not a valid WebSocket frame here.
    Protocol,
    /// The message is over the size limit.
    TooLarge,
    /// The message did not arrive in time.
    Slow,
    /// No room for the message in the budget.
    Busy,
}

impl From<Busy> for FrameError {
    fn from(_: Busy) -> Self {
        FrameError::Busy
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Head {
    pub(crate) fin: bool,
    pub(crate) op: OpCode,
    pub(crate) len: u64,
    mask: Option<[u8; 4]>,
    header: usize,
}

impl Head {
    pub(crate) fn is_control(&self) -> bool {
        matches!(self.op, OpCode::Control(_))
    }
}

fn parse(buf: &[u8], peer: Peer) -> Result<Option<Head>, FrameError> {
    let mut c = Cursor::new(buf);
    let Some((h, len)) = FrameHeader::parse(&mut c).map_err(|_| FrameError::Protocol)? else {
        return Ok(None);
    };
    let header = c.position() as usize;
    let control = matches!(h.opcode, OpCode::Control(_));
    if h.rsv1
        || h.rsv2
        || h.rsv3
        || h.mask.is_some() != (peer == Peer::Client)
        || header != h.len(len)
        || (control && (!h.is_final || len > 125))
    {
        return Err(FrameError::Protocol);
    }
    Ok(Some(Head {
        fin: h.is_final,
        op: h.opcode,
        len,
        mask: h.mask,
        header,
    }))
}

/// Xors `data`, which starts `offset` bytes into the payload, with the mask.
fn apply_mask(data: &mut [u8], mask: [u8; 4], offset: usize) {
    let m: [u8; 8] = std::array::from_fn(|i| mask[(offset + i) & 3]);
    let wide = u64::from_ne_bytes(m);
    let (words, rest) = data.as_chunks_mut::<8>();
    for w in words {
        *w = (u64::from_ne_bytes(*w) ^ wide).to_ne_bytes();
    }
    for (b, m) in rest.iter_mut().zip(m) {
        *b ^= m;
    }
}

/// A whole frame to write; its bytes start at `off`.
pub(crate) struct Frame {
    data: Vec<u8>,
    off: usize,
}

/// A frame of our own. `to` decides about the mask.
pub(crate) fn frame(op: OpCode, payload: &[u8], to: Peer) -> Frame {
    let mut out = Vec::with_capacity(HEADROOM + payload.len());
    out.resize(HEADROOM, 0);
    out.extend_from_slice(payload);
    finish(out, op, to)
}

/// Turns `[HEADROOM | payload]` into a frame in place.
fn finish(mut data: Vec<u8>, op: OpCode, to: Peer) -> Frame {
    let mask = (to == Peer::Server).then(rand::random::<[u8; 4]>);
    let h = FrameHeader {
        opcode: op,
        mask,
        ..FrameHeader::default()
    };
    let len = (data.len() - HEADROOM) as u64;
    let mut head = Vec::with_capacity(HEADROOM);
    let _ = h.format(len, &mut head);
    if let Some(m) = mask {
        apply_mask(&mut data[HEADROOM..], m, 0);
    }
    let off = HEADROOM - head.len();
    data[off..HEADROOM].copy_from_slice(&head);
    Frame { data, off }
}

pub(crate) fn text_frame(text: &str, to: Peer) -> Frame {
    frame(OpCode::Data(Data::Text), text.as_bytes(), to)
}

pub(crate) fn close_message(f: Option<&CloseFrame>, to: Peer) -> Frame {
    let mut p = Vec::new();
    if let Some(f) = f {
        p.extend_from_slice(&u16::from(f.code).to_be_bytes());
        p.extend_from_slice(f.reason.as_bytes());
    }
    frame(OpCode::Control(Control::Close), &p, to)
}

fn parse_close(p: &[u8]) -> Result<Option<CloseFrame>, FrameError> {
    match p {
        [] => Ok(None),
        [_] => Err(FrameError::Protocol),
        [a, b, reason @ ..] => Ok(Some(CloseFrame {
            code: u16::from_be_bytes([*a, *b]).into(),
            reason: Utf8Bytes::from(
                std::str::from_utf8(reason)
                    .map_err(|_| FrameError::Protocol)?
                    .to_string(),
            ),
        })),
    }
}

/// The reading half. Every method can be cancelled and called again without losing bytes.
pub(crate) struct FrameReader<R> {
    io: R,
    peer: Peer,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    /// Bytes of the current frame not taken yet, its header included.
    left: u64,
    /// The current frame was passed on in part.
    passing: bool,
}

pub(crate) enum CopyError {
    Read(FrameError),
    Write,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub(crate) fn new(io: R, peer: Peer) -> Self {
        Self {
            io,
            peer,
            buf: vec![0; BUF].into_boxed_slice(),
            start: 0,
            end: 0,
            left: 0,
            passing: false,
        }
    }

    async fn fill(&mut self) -> Result<(), FrameError> {
        if self.start == self.end {
            (self.start, self.end) = (0, 0);
        } else if self.end == self.buf.len() {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        match self.io.read(&mut self.buf[self.end..]).await {
            Ok(0) | Err(_) => Err(FrameError::Gone),
            Ok(n) => {
                self.end += n;
                Ok(())
            }
        }
    }

    /// The header of the next frame. The frame itself is then taken with [`Self::payload`],
    /// [`Self::copy_to`] or [`Self::skip`].
    pub(crate) async fn head(&mut self) -> Result<Head, FrameError> {
        loop {
            if let Some(h) = parse(&self.buf[self.start..self.end], self.peer)? {
                self.left = h.len.saturating_add(h.header as u64);
                self.passing = false;
                return Ok(h);
            }
            self.fill().await?;
        }
    }

    fn take(&mut self, n: usize) {
        self.start += n;
        self.left -= n as u64;
    }

    /// Whether the current frame was passed on only in part.
    pub(crate) fn mid_frame(&self) -> bool {
        self.passing && self.left > 0
    }

    /// Appends the unmasked payload of frame `h` to `out`.
    async fn payload(&mut self, h: &Head, out: &mut Vec<u8>) -> Result<(), FrameError> {
        self.take(h.header);
        let base = out.len();
        while self.left > 0 {
            let left = usize::try_from(self.left).map_err(|_| FrameError::TooLarge)?;
            let at = out.len();
            if self.start < self.end {
                let n = left.min(self.end - self.start);
                out.extend_from_slice(&self.buf[self.start..self.start + n]);
                self.take(n);
            } else {
                out.resize(at + left.min(STEP), 0);
                let n = match self.io.read(&mut out[at..]).await {
                    Ok(0) | Err(_) => return Err(FrameError::Gone),
                    Ok(n) => n,
                };
                out.truncate(at + n);
                self.left -= n as u64;
            }
            if let Some(m) = h.mask {
                apply_mask(&mut out[at..], m, at - base);
            }
        }
        Ok(())
    }

    /// Reads past the current frame.
    pub(crate) async fn skip(&mut self) -> Result<(), FrameError> {
        while self.left > 0 {
            if self.start == self.end {
                self.fill().await?;
            }
            let n = self.left.min((self.end - self.start) as u64) as usize;
            self.take(n);
        }
        Ok(())
    }

    /// Passes the current frame on unchanged, header included, through the read buffer.
    pub(crate) async fn copy_to<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut FrameWriter<W>,
    ) -> Result<(), CopyError> {
        w.flush().await.map_err(|_| CopyError::Write)?;
        while self.left > 0 {
            if self.start == self.end {
                self.fill().await.map_err(CopyError::Read)?;
            }
            let n = self.left.min((self.end - self.start) as u64) as usize;
            match w.io.write(&self.buf[self.start..self.start + n]).await {
                Ok(0) | Err(_) => return Err(CopyError::Write),
                Ok(n) => {
                    self.take(n);
                    self.passing = true;
                }
            }
            if self.start == self.end || self.left == 0 {
                w.io.flush().await.map_err(|_| CopyError::Write)?;
            }
        }
        Ok(())
    }

    /// The payload of control frame `h`.
    pub(crate) async fn control(&mut self, h: &Head) -> Result<Vec<u8>, FrameError> {
        let mut p = Vec::with_capacity(125);
        self.payload(h, &mut p).await?;
        Ok(p)
    }

    pub(crate) async fn close(&mut self, h: &Head) -> Result<Option<CloseFrame>, FrameError> {
        parse_close(&self.control(h).await?)
    }

    /// Reads and drops everything up to the peer's close frame.
    pub(crate) async fn until_close(&mut self) {
        while self.skip().await.is_ok() {
            match self.head().await {
                Ok(h) if h.op == OpCode::Control(Control::Close) => {
                    let _ = self.skip().await;
                    return;
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}

/// The writing half: whole frames, or frames copied by [`FrameReader::copy_to`]. A frame whose
/// write was cancelled is finished by the next write.
pub(crate) struct FrameWriter<W> {
    io: W,
    out: Frame,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    pub(crate) fn new(io: W) -> Self {
        Self {
            io,
            out: Frame {
                data: Vec::new(),
                off: 0,
            },
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        if self.out.data.is_empty() {
            return Ok(());
        }
        while self.out.off < self.out.data.len() {
            match self.io.write(&self.out.data[self.out.off..]).await? {
                0 => return Err(std::io::ErrorKind::WriteZero.into()),
                n => self.out.off += n,
            }
        }
        self.io.flush().await?;
        self.out.data = Vec::new();
        Ok(())
    }

    pub(crate) async fn send(&mut self, frame: Frame) -> std::io::Result<()> {
        self.flush().await?;
        self.out = frame;
        self.flush().await
    }

    pub(crate) async fn shutdown(&mut self) {
        let _ = self.io.shutdown().await;
    }
}

/// A received text message and the memory reserved for it.
pub(crate) struct TextMessage {
    data: Vec<u8>,
    pub(crate) reserved: Reservation,
}

impl TextMessage {
    /// `None` when it is not UTF-8.
    pub(crate) fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.data[HEADROOM..]).ok()
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len() - HEADROOM
    }

    /// The same message as a frame, in the same memory.
    pub(crate) fn into_frame(self, to: Peer) -> (Frame, Reservation) {
        (
            finish(self.data, OpCode::Data(Data::Text), to),
            self.reserved,
        )
    }
}

pub(crate) enum Event {
    Text(TextMessage),
    Binary,
    Ping(Vec<u8>),
    Close(Option<CloseFrame>),
    /// A message over the limit was read and dropped (only with `skip_large`).
    Skipped,
}

/// What a [`MessageReader`] accepts.
pub(crate) struct MessageLimits {
    /// Largest message in bytes.
    pub(crate) max: usize,
    /// Bytes to reserve for a message of a size.
    pub(crate) charge: fn(usize) -> usize,
    /// Drop larger messages instead of failing.
    pub(crate) skip_large: bool,
}

struct Partial {
    data: Vec<u8>,
    reserved: Reservation,
    deadline: Instant,
}

/// Reads whole messages, each within the budget.
pub(crate) struct MessageReader<R> {
    pub(crate) frames: FrameReader<R>,
    budget: MessageBudget,
    key: BudgetKey,
    limits: MessageLimits,
    partial: Option<Partial>,
}

impl<R: AsyncRead + Unpin> MessageReader<R> {
    pub(crate) fn new(
        io: R,
        peer: Peer,
        budget: MessageBudget,
        key: BudgetKey,
        limits: MessageLimits,
    ) -> Self {
        Self {
            frames: FrameReader::new(io, peer),
            budget,
            key,
            limits,
            partial: None,
        }
    }

    /// The next message or control frame.
    pub(crate) async fn next(&mut self) -> Result<Event, FrameError> {
        loop {
            let h = match &self.partial {
                None => self.frames.head().await?,
                Some(p) => tokio::time::timeout_at(p.deadline, self.frames.head())
                    .await
                    .map_err(|_| FrameError::Slow)??,
            };
            match h.op {
                OpCode::Control(Control::Ping) => {
                    return Ok(Event::Ping(self.frames.control(&h).await?));
                }
                OpCode::Control(Control::Close) => {
                    return Ok(Event::Close(self.frames.close(&h).await?));
                }
                OpCode::Control(_) => {
                    self.frames.skip().await?;
                    continue;
                }
                OpCode::Data(d) => {
                    if (d == Data::Continue) != self.partial.is_some() {
                        return Err(FrameError::Protocol);
                    }
                    if d == Data::Binary {
                        return Ok(Event::Binary);
                    }
                }
            }
            if let Some(e) = self.data(&h).await? {
                return Ok(e);
            }
        }
    }

    async fn data(&mut self, h: &Head) -> Result<Option<Event>, FrameError> {
        let have = self.partial.as_ref().map_or(0, |p| p.data.len() - HEADROOM);
        let max = self.limits.max;
        if h.len > (max - have) as u64 {
            if !self.limits.skip_large {
                return Err(FrameError::TooLarge);
            }
            self.partial = None;
            self.skip_message(h.fin).await?;
            return Ok(Some(Event::Skipped));
        }
        let len = h.len as usize;
        if self.partial.is_none() {
            // The full size of a message in several frames is not known yet.
            let whole = if h.fin { len } else { max };
            let reserved = self
                .budget
                .reserve(&self.key, (self.limits.charge)(whole))
                .await?;
            self.partial = Some(Partial {
                data: vec![0; HEADROOM],
                reserved,
                deadline: Instant::now() + transfer_time(whole as u64),
            });
        }
        let Some(p) = &mut self.partial else {
            return Ok(None);
        };
        p.data.reserve_exact(len);
        tokio::time::timeout_at(p.deadline, self.frames.payload(h, &mut p.data))
            .await
            .map_err(|_| FrameError::Slow)??;
        if !h.fin {
            return Ok(None);
        }
        Ok(self.partial.take().map(|p| {
            Event::Text(TextMessage {
                data: p.data,
                reserved: p.reserved,
            })
        }))
    }

    async fn skip_message(&mut self, mut fin: bool) -> Result<(), FrameError> {
        self.frames.skip().await?;
        while !fin {
            let h = self.frames.head().await?;
            if !h.is_control() {
                fin = h.fin;
            }
            self.frames.skip().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faststeer_core::ids::{SessionId, TeamName};

    fn frame(op: OpCode, payload: &[u8], to: Peer) -> Vec<u8> {
        let f = super::frame(op, payload, to);
        f.data[f.off..].to_vec()
    }

    fn text_frame(text: &str, to: Peer) -> Vec<u8> {
        frame(OpCode::Data(Data::Text), text.as_bytes(), to)
    }

    fn whole(data: Vec<u8>) -> Frame {
        Frame { data, off: 0 }
    }

    fn reader(bytes: Vec<u8>, peer: Peer, skip_large: bool) -> MessageReader<Cursor<Vec<u8>>> {
        MessageReader::new(
            Cursor::new(bytes),
            peer,
            MessageBudget::default(),
            BudgetKey {
                session: SessionId::generate(),
                team: TeamName::parse("web").unwrap(),
            },
            MessageLimits {
                max: 200_000,
                charge: |n| n,
                skip_large,
            },
        )
    }

    fn fragment(mut f: Vec<u8>, op: u8, fin: bool) -> Vec<u8> {
        f[0] = op | if fin { 0x80 } else { 0 };
        f
    }

    async fn text(r: &mut MessageReader<Cursor<Vec<u8>>>) -> String {
        match r.next().await {
            Ok(Event::Text(t)) => t.text().unwrap().to_string(),
            Ok(_) => panic!("not a text"),
            Err(e) => panic!("{e:?}"),
        }
    }

    #[tokio::test]
    async fn round_trip_of_every_length_form() {
        for peer in [Peer::Client, Peer::Server] {
            let to = match peer {
                Peer::Client => Peer::Server,
                Peer::Server => Peer::Client,
            };
            let sizes = [0, 1, 7, 125, 126, 65_535, 65_536, 200_000];
            let mut all = Vec::new();
            for n in sizes {
                all.extend(text_frame(&"é~".repeat(n / 3), to));
            }
            let mut r = reader(all, peer, false);
            for n in sizes {
                assert_eq!(text(&mut r).await, "é~".repeat(n / 3));
            }
            assert!(matches!(r.next().await, Err(FrameError::Gone)));
        }
    }

    #[tokio::test]
    async fn fragments_with_a_ping_between() {
        let mut all = fragment(text_frame("ab", Peer::Server), 1, false);
        all.extend(frame(OpCode::Control(Control::Ping), b"p", Peer::Server));
        all.extend(fragment(text_frame("cd", Peer::Server), 0, true));
        let mut r = reader(all, Peer::Client, false);
        assert!(matches!(r.next().await, Ok(Event::Ping(p)) if p == b"p"));
        assert_eq!(text(&mut r).await, "abcd");
    }

    #[tokio::test]
    async fn broken_frames_are_refused() {
        let ok = text_frame("x", Peer::Server);
        let mut rsv = ok.clone();
        rsv[0] |= 0x40;
        let long_form = vec![0x81, 0xfe, 0, 1, 0, 0, 0, 0, b'x'];
        let split_ping = fragment(ok.clone(), 9, false);
        let lone_rest = fragment(ok.clone(), 0, true);
        for b in [
            rsv,
            long_form,
            split_ping,
            lone_rest,
            text_frame("unmasked", Peer::Client),
        ] {
            let mut r = reader(b, Peer::Client, false);
            assert!(matches!(r.next().await, Err(FrameError::Protocol)));
        }
        let mut two = fragment(ok.clone(), 1, false);
        two.extend(ok);
        let mut r = reader(two, Peer::Client, false);
        assert!(matches!(r.next().await, Err(FrameError::Protocol)));
    }

    #[tokio::test]
    async fn the_size_is_known_before_the_payload() {
        let mut huge = vec![0x81, 127];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        let mut r = reader(huge, Peer::Server, false);
        assert!(matches!(r.next().await, Err(FrameError::TooLarge)));

        let part = "x".repeat(150_000);
        let mut all = fragment(text_frame(&part, Peer::Client), 1, false);
        all.extend(fragment(text_frame(&part, Peer::Client), 0, false));
        all.extend(fragment(text_frame("end", Peer::Client), 0, true));
        all.extend(text_frame("next", Peer::Client));
        let mut r = reader(all.clone(), Peer::Server, false);
        assert!(matches!(r.next().await, Err(FrameError::TooLarge)));
        let mut r = reader(all, Peer::Server, true);
        assert!(matches!(r.next().await, Ok(Event::Skipped)));
        assert_eq!(text(&mut r).await, "next");
    }

    #[tokio::test]
    async fn a_reset_writer_finishes_its_frame() {
        let (a, mut b) = tokio::io::duplex(8);
        let mut w = FrameWriter::new(a);
        let first = text_frame("first message", Peer::Client);
        let cut =
            tokio::time::timeout(Duration::from_millis(20), w.send(whole(first.clone()))).await;
        assert!(cut.is_err());
        let second = text_frame("second", Peer::Client);
        let want = [first, second.clone()].concat();
        let mut got = vec![0; want.len()];
        let (sent, read) = tokio::join!(w.send(whole(second)), b.read_exact(&mut got));
        sent.unwrap();
        read.unwrap();
        assert_eq!(got, want);
    }
}
