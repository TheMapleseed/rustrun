//! Portable ring buffer for fd↔fd copying (C `ring_buffer.c` parity).
//!
//! One reserved byte distinguishes full vs empty. `read`/`write` pull from /
//! push to file descriptors via `readv`/`writev`.

use std::io::{IoSlice, IoSliceMut};
use std::os::fd::AsFd;

use libcrun_sys::rustix::io::{Errno, readv, writev};

/// Ring buffer used by the terminal proxy channel.
#[derive(Debug)]
pub struct RingBuffer {
    buffer: Vec<u8>,
    head: usize,
    tail: usize,
}

impl RingBuffer {
    /// Create a buffer that can hold up to `size` bytes of data.
    pub fn new(size: usize) -> Self {
        // Extra byte distinguishes full vs empty (C parity).
        Self {
            buffer: vec![0; size.saturating_add(1).max(2)],
            head: 0,
            tail: 0,
        }
    }

    /// Usable capacity (excludes the reserved byte).
    pub fn size(&self) -> usize {
        self.buffer.len() - 1
    }

    pub fn data_available(&self) -> usize {
        if self.head <= self.tail {
            self.tail - self.head
        } else {
            self.buffer.len() - self.head + self.tail
        }
    }

    pub fn space_available(&self) -> usize {
        self.size() - self.data_available()
    }

    fn advance_head(&mut self, amount: usize) {
        self.head = (self.head + amount) % self.buffer.len();
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
        }
    }

    fn advance_tail(&mut self, amount: usize) {
        self.tail = (self.tail + amount) % self.buffer.len();
    }

    /// Read from `fd` into free space. Returns `(bytes, is_eagain)`.
    pub fn read_from<Fd: AsFd>(&mut self, fd: Fd) -> Result<(usize, bool), Errno> {
        let buflen = self.buffer.len();
        if (self.tail + 1) % buflen == self.head {
            return Ok((0, true));
        }

        let head = self.head;
        let tail = self.tail;
        let result = if head > tail + 1 {
            let slice = &mut self.buffer[tail..head - 1];
            let mut bufs = [IoSliceMut::new(slice)];
            readv(&fd, &mut bufs)
        } else {
            let (left, right) = self.buffer.split_at_mut(tail);
            let first_len = if head == 0 {
                right.len().saturating_sub(1)
            } else {
                right.len()
            };
            let first = &mut right[..first_len];
            if head > 1 {
                let second = &mut left[..head - 1];
                let mut bufs = [IoSliceMut::new(first), IoSliceMut::new(second)];
                readv(&fd, &mut bufs)
            } else {
                let mut bufs = [IoSliceMut::new(first)];
                readv(&fd, &mut bufs)
            }
        };

        match result {
            Ok(0) => Ok((0, true)),
            Ok(n) => {
                self.advance_tail(n);
                Ok((n, false))
            }
            Err(e) if e == Errno::AGAIN || e == Errno::WOULDBLOCK || e == Errno::IO => {
                Ok((0, true))
            }
            Err(e) => Err(e),
        }
    }

    /// Write buffered data to `fd`. Returns `(bytes, is_eagain)`.
    pub fn write_to<Fd: AsFd>(&mut self, fd: Fd) -> Result<(usize, bool), Errno> {
        if self.head == self.tail {
            return Ok((0, true));
        }

        let result = if self.tail > self.head {
            let bufs = [IoSlice::new(&self.buffer[self.head..self.tail])];
            writev(&fd, &bufs)
        } else if self.tail > 0 {
            let bufs = [
                IoSlice::new(&self.buffer[self.head..]),
                IoSlice::new(&self.buffer[..self.tail]),
            ];
            writev(&fd, &bufs)
        } else {
            let bufs = [IoSlice::new(&self.buffer[self.head..])];
            writev(&fd, &bufs)
        };

        match result {
            Ok(0) => Ok((0, true)),
            Ok(n) => {
                self.advance_head(n);
                Ok((n, false))
            }
            Err(e) if e == Errno::AGAIN || e == Errno::WOULDBLOCK || e == Errno::IO => {
                Ok((0, true))
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_full_accounting() {
        let mut rb = RingBuffer::new(4);
        assert_eq!(rb.size(), 4);
        assert_eq!(rb.data_available(), 0);
        assert_eq!(rb.space_available(), 4);

        rb.buffer[0] = b'a';
        rb.buffer[1] = b'b';
        rb.tail = 2;
        assert_eq!(rb.data_available(), 2);
        assert_eq!(rb.space_available(), 2);

        rb.head = 2;
        rb.tail = 1;
        assert_eq!(rb.data_available(), 4);
        assert_eq!(rb.space_available(), 0);
    }

    #[test]
    fn reset_on_drain() {
        let mut rb = RingBuffer::new(8);
        rb.tail = 3;
        rb.head = 1;
        rb.advance_head(2);
        assert_eq!(rb.head, 0);
        assert_eq!(rb.tail, 0);
    }
}
