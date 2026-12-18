//! Strings panel: finds runs of readable text in binary data, like the
//! classic `strings` tool. GPUI-free so it can be unit tested on its own.

pub struct Found {
    pub offset: u64,
    pub text: String,
}

/// Feed the file through `feed` one chunk at a time; a string that crosses a
/// chunk boundary is still found whole. Call `finish` at the end.
pub struct Scanner {
    min_len: usize,
    limit: usize,
    start: u64,
    current: Vec<u8>,
    next_offset: u64, // for feed_next
    pub found: Vec<Found>,
}

const MAX_KEPT: usize = 200; // longer strings are cut off in the list

impl Scanner {
    pub fn new(min_len: usize, limit: usize) -> Self {
        Self {
            min_len,
            limit,
            start: 0,
            current: Vec::new(),
            next_offset: 0,
            found: Vec::new(),
        }
    }

    pub fn is_full(&self) -> bool {
        self.found.len() >= self.limit
    }

    pub fn feed(&mut self, chunk: &[u8], base: u64) {
        for (i, &b) in chunk.iter().enumerate() {
            if is_text(b) {
                if self.current.is_empty() {
                    self.start = base + i as u64;
                }
                if self.current.len() < MAX_KEPT {
                    self.current.push(b);
                } else if self.current.len() == MAX_KEPT {
                    self.current.extend_from_slice("…".as_bytes()); // mark as cut off
                }
            } else {
                self.end_string();
            }
        }
    }

    /// Feed the next chunk, continuing straight on from the previous one.
    pub fn feed_next(&mut self, chunk: &[u8]) {
        self.feed(chunk, self.next_offset);
        self.next_offset += chunk.len() as u64;
    }

    pub fn finish(&mut self) {
        self.end_string();
    }

    fn end_string(&mut self) {
        if self.current.len() >= self.min_len && !self.is_full() {
            self.found.push(Found {
                offset: self.start,
                text: String::from_utf8_lossy(&self.current).into_owned(),
            });
        }
        self.current.clear();
    }
}

/// Printable ASCII plus tab.
fn is_text(b: u8) -> bool {
    (0x20..0x7F).contains(&b) || b == b'\t'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_strings() {
        let mut s = Scanner::new(4, 100);
        s.feed_next(b"\0\0hello\0ab\0wor");
        s.feed_next(b"ld!\x01libSce"); // "world!" crosses the chunk boundary
        s.finish();
        let got: Vec<(u64, &str)> = s
            .found
            .iter()
            .map(|f| (f.offset, f.text.as_str()))
            .collect();
        assert_eq!(got, vec![(2, "hello"), (11, "world!"), (18, "libSce")]);
    }

    #[test]
    fn limits() {
        let mut s = Scanner::new(1, 2);
        s.feed(b"a\0b\0c\0", 0);
        s.finish();
        assert_eq!(s.found.len(), 2);
        assert!(s.is_full());

        let mut long = Scanner::new(4, 10);
        long.feed(&[b'x'; 500], 0);
        long.finish();
        assert!(long.found[0].text.ends_with('…'));
    }
}
