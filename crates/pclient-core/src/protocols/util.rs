use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Object-safe async byte stream used for a tunneled connection.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

/// A stream with bytes that were already read from the inner stream.
///
/// HTTP `CONNECT` parsing may read past the end of the response headers. Those bytes are
/// the first bytes of the tunnel (for example the start of a TLS ClientHello) and must not
/// be discarded.
pub struct PrefixedStream {
    prefix: Vec<u8>,
    position: usize,
    inner: BoxStream,
}

impl PrefixedStream {
    pub fn new(inner: BoxStream, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            position: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.position < this.prefix.len() {
            let remaining = this.prefix.len() - this.position;
            let count = remaining.min(buf.remaining());
            let start = this.position;
            buf.put_slice(&this.prefix[start..start + count]);
            this.position += count;

            if this.position == this.prefix.len() {
                this.prefix.clear();
                this.prefix.shrink_to_fit();
            }
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
