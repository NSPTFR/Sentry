//! The message size limit, applied to gzip-compressed messages too.
//!
//! tonic 0.12 checks the limit of a service against the length of a message
//! on the wire, then inflates a compressed one whole: a few hundred KiB of
//! zeros become any amount of memory. It offers no hook in between, so
//! [`LimitInflated`] wraps the service and reads the gRPC messages of a
//! gzip request itself: a compressed one only reaches tonic once it is
//! known to inflate to no more than the limit.

use prost::bytes::BytesMut;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio_stream::Stream;
use tonic::body::BoxBody;
use tonic::codegen::{http, Body, Bytes};
use tonic::server::NamedService;
use tonic::service::AxumBody;
use tonic::Status;

/// A gRPC message starts with a byte telling whether it is compressed and
/// its length on the wire (big endian).
const HEADER: usize = 5;

/// A gRPC service whose compressed (gzip) request messages may not inflate
/// to more than `limit` bytes: the request fails with OutOfRange, as tonic
/// does for a message that is too long as it is.
#[derive(Clone)]
pub(crate) struct LimitInflated<S> {
    inner: S,
    limit: usize,
}

impl<S> LimitInflated<S> {
    pub(crate) fn new(inner: S, limit: usize) -> Self {
        LimitInflated { inner, limit }
    }
}

impl<S: NamedService> NamedService for LimitInflated<S> {
    const NAME: &'static str = S::NAME;
}

impl<S> tonic::codegen::Service<http::Request<BoxBody>> for LimitInflated<S>
where
    S: tonic::codegen::Service<http::Request<BoxBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        // gzip is the only compression the server accepts; without this
        // header tonic refuses a compressed message.
        let gzip = req
            .headers()
            .get("grpc-encoding")
            .is_some_and(|v| v.as_bytes() == b"gzip");
        if !gzip {
            return self.inner.call(req);
        }
        let limit = self.limit;
        // (the stream carries data only: requests have no trailers)
        let checked = |body| tonic::body::boxed(AxumBody::from_stream(Checked::new(body, limit)));
        self.inner.call(req.map(checked))
    }
}

/// The data of a request body, as it came, each compressed message held
/// back until it is checked.
struct Checked {
    body: BoxBody,
    limit: usize,
    /// Received and not passed on yet.
    buf: BytesMut,
    /// How much of `buf` (and of what follows it) is a message that needs
    /// no check, or passed it.
    passing: usize,
    ended: bool,
}

impl Checked {
    fn new(body: BoxBody, limit: usize) -> Checked {
        Checked {
            body,
            limit,
            buf: BytesMut::new(),
            passing: 0,
            ended: false,
        }
    }

    /// The next bytes that can be passed on, if any: an uncompressed
    /// message as it comes, a compressed one whole, once it is checked.
    fn checked(&mut self) -> Result<Option<Bytes>, TooLarge> {
        if self.passing == 0 {
            if self.buf.len() < HEADER {
                return Ok(None);
            }
            let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            let message = HEADER + len;
            // A compressed message longer than the limit as it is needs no
            // look: tonic refuses it on its length.
            if self.buf[0] == 1 && len <= self.limit {
                if self.buf.len() < message {
                    return Ok(None);
                }
                if !inflates_within(&self.buf[HEADER..message], self.limit) {
                    return Err(TooLarge);
                }
            }
            self.passing = message;
        }
        let n = self.passing.min(self.buf.len());
        self.passing -= n;
        Ok((n > 0).then(|| self.buf.split_to(n).freeze()))
    }
}

/// A compressed message inflates to more than the limit.
struct TooLarge;

/// Whether `gzip` inflates to `limit` bytes at most, inflating no further
/// than that and keeping nothing. Data that is not gzip passes: it is
/// tonic's to report.
fn inflates_within(gzip: &[u8], limit: usize) -> bool {
    use std::io::Read;
    // the decoder tonic reads the message with: the same bytes count
    let mut inflated = flate2::read::GzDecoder::new(gzip).take(limit as u64 + 1);
    !matches!(std::io::copy(&mut inflated, &mut std::io::sink()), Ok(n) if n > limit as u64)
}

impl Stream for Checked {
    type Item = Result<Bytes, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();
        loop {
            match me.checked() {
                Ok(Some(data)) => return Poll::Ready(Some(Ok(data))),
                Ok(None) => {}
                Err(TooLarge) => {
                    me.ended = true;
                    me.buf.clear();
                    // (worded like tonic's own refusal of a long message)
                    return Poll::Ready(Some(Err(Status::out_of_range(format!(
                        "Error, decompressed message length too large: the limit is: {} bytes",
                        me.limit
                    )))));
                }
            }
            if me.ended {
                // What is left is a message cut short: tonic reports it.
                let rest = me.buf.split().freeze();
                return Poll::Ready((!rest.is_empty()).then_some(Ok(rest)));
            }
            match ready!(Pin::new(&mut me.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        me.buf.extend_from_slice(&data);
                    }
                }
                Some(Err(status)) => {
                    me.ended = true;
                    me.buf.clear();
                    return Poll::Ready(Some(Err(status)));
                }
                None => me.ended = true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    const LIMIT: usize = 64 << 10;

    fn message(compressed: bool, data: &[u8]) -> Vec<u8> {
        let mut m = vec![u8::from(compressed)];
        m.extend_from_slice(&(data.len() as u32).to_be_bytes());
        m.extend_from_slice(data);
        m
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// What `wire`, received in pieces of `piece` bytes, gives the service:
    /// the bytes passed on, and the error that ended them.
    #[allow(clippy::result_large_err)] // tonic::Status is the error type of the stream under test
    async fn pass(wire: &[u8], piece: usize) -> (Vec<u8>, Option<Status>) {
        let pieces: Vec<Result<Bytes, Status>> = wire.chunks(piece).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        let body = tonic::body::boxed(AxumBody::from_stream(tokio_stream::iter(pieces)));
        let mut checked = Checked::new(body, LIMIT);
        let mut out = Vec::new();
        while let Some(part) = checked.next().await {
            match part {
                Ok(data) => out.extend_from_slice(&data),
                Err(status) => return (out, Some(status)),
            }
        }
        (out, None)
    }

    /// Messages within the limit pass unchanged, however they are cut; a
    /// compressed one that inflates to more ends the request, and nothing
    /// of it is passed on.
    #[tokio::test]
    async fn compressed_messages_are_checked_inflated() {
        let plain = message(false, &[7; 1000]);
        let at_limit = message(true, &gzip(&vec![b' '; LIMIT]));
        // longer than the limit without compression: tonic's to refuse
        let long = message(false, &vec![1; LIMIT + 1]);
        let fine = [plain.clone(), at_limit, message(true, &gzip(b"")), long].concat();
        for piece in [1, 3, 4096, fine.len()] {
            let (out, error) = pass(&fine, piece).await;
            assert!(error.is_none(), "{piece}: {error:?}");
            assert!(out == fine, "{piece}");
        }

        let bomb = message(true, &gzip(&vec![b' '; LIMIT + 1]));
        assert!(bomb.len() < 1024, "{}", bomb.len());
        let wire = [plain.clone(), bomb, plain.clone()].concat();
        for piece in [1, 7, wire.len()] {
            let (out, error) = pass(&wire, piece).await;
            let status = error.expect("refused");
            assert_eq!(status.code(), tonic::Code::OutOfRange, "{piece}");
            assert!(out == plain, "{piece}");
        }

        // not gzip, or cut short: passed on as they are, for tonic to report
        let junk = message(true, b"not gzip at all");
        assert_eq!(pass(&junk, 4).await.0, junk);
        let cut = &plain[..500];
        assert_eq!(pass(cut, 64).await.0, cut);
        let cut = &message(true, &gzip(b"hello"))[..12];
        assert_eq!(pass(cut, 5).await.0, cut);
    }
}
