//! A growable read buffer that is reused for every request on a connection.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Bytes `data[..end]` are filled. `data` stays fully initialized so reads go
/// straight into it; it grows on demand and never shrinks.
pub(crate) struct Buf {
    pub data: Vec<u8>,
    pub end: usize,
    /// How many of the first filled bytes came as TLS early data.
    pub early: usize,
}

impl Buf {
    pub const fn new() -> Self {
        Self {
            data: Vec::new(),
            end: 0,
            early: 0,
        }
    }

    /// Marks everything the buffer will hold as early data, or nothing: an
    /// HTTP/2 or QUIC stream opened before the handshake ended.
    pub fn set_all_early(&mut self, early: bool) {
        self.early = if early { usize::MAX } else { 0 };
    }

    /// A buffer that starts with `early`, the TLS early data read with the
    /// handshake.
    pub fn with_early(early: Vec<u8>) -> Self {
        Self {
            end: early.len(),
            early: early.len(),
            data: early,
        }
    }

    pub fn filled(&self) -> &[u8] {
        &self.data[..self.end]
    }

    /// Drops the first `n` filled bytes.
    pub fn consume(&mut self, n: usize) {
        self.data.copy_within(n..self.end, 0);
        self.end -= n;
        self.early = self.early.saturating_sub(n);
    }

    /// Reads once into the free space, doubling the buffer from `initial` up
    /// to `max` when it is full. Returns 0 at end of stream.
    pub async fn fill<S: AsyncRead + Unpin>(
        &mut self,
        s: &mut S,
        initial: usize,
        max: usize,
    ) -> io::Result<usize> {
        if self.end == self.data.len() {
            let grown = if self.data.is_empty() {
                initial
            } else {
                self.data.len() * 2
            };
            self.data.resize(grown.min(max).max(self.end + 1), 0);
        }
        let n = s.read(&mut self.data[self.end..]).await?;
        self.end += n;
        Ok(n)
    }
}
