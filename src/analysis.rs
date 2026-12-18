//! Analysis helpers: byte statistics, CRC32 and simple sums.
//! GPUI-free so it can be unit tested on its own. (MD5 and SHA come from
//! crates and are wired up in main.rs.)

/// Byte statistics, built up chunk by chunk with `add`.
pub struct Stats {
    pub counts: [u64; 256],
    pub total: u64,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            counts: [0; 256],
            total: 0,
        }
    }

    pub fn add(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.counts[b as usize] += 1;
        }
        self.total += bytes.len() as u64;
    }

    /// Shannon entropy in bits per byte: 0 = all the same byte,
    /// 8 = perfectly random (typical of compressed or encrypted data).
    pub fn entropy(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let n = self.total as f64;
        self.counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / n;
                -p * p.log2()
            })
            .sum()
    }

    /// Percentage of bytes matching `pred`.
    pub fn percent(&self, pred: impl Fn(u8) -> bool) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let hits: u64 = (0..=255u8)
            .filter(|&b| pred(b))
            .map(|b| self.counts[b as usize])
            .sum();
        hits as f64 * 100.0 / self.total as f64
    }

    /// The `n` most common byte values, most common first.
    pub fn top(&self, n: usize) -> Vec<(u8, u64)> {
        let mut v: Vec<(u8, u64)> = (0..=255u8)
            .map(|b| (b, self.counts[b as usize]))
            .filter(|&(_, c)| c > 0)
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    /// Plain-language guess at what the data is, from its entropy.
    pub fn describe(&self) -> &'static str {
        match self.entropy() {
            e if e < 1.0 => "mostly one repeated value (padding or empty space)",
            e if e < 5.0 => "structured data or text",
            e if e < 7.2 => "code or mixed data",
            _ => "looks random: probably compressed or encrypted",
        }
    }
}

/// What a block of the file mostly contains, for the minimap.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum BlockKind {
    Empty,  // all (or nearly all) one byte value, e.g. zero padding
    Text,   // mostly readable characters
    Data,   // structured data or code
    Random, // looks random: compressed or encrypted
}

pub fn classify_block(bytes: &[u8]) -> BlockKind {
    let mut stats = Stats::new();
    stats.add(bytes);
    let entropy = stats.entropy();
    let text = stats.percent(|b| (0x20..0x7F).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'));
    if entropy < 0.5 {
        BlockKind::Empty
    } else if text > 85.0 {
        BlockKind::Text
    } else if entropy > 7.2 {
        BlockKind::Random
    } else {
        BlockKind::Data
    }
}

/// CRC-32 (the zlib / PNG / ZIP variant), fed in chunks.
pub struct Crc32 {
    table: [u32; 256],
    value: u32,
}

impl Crc32 {
    pub fn new() -> Self {
        let mut table = [0u32; 256];
        for (i, entry) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *entry = c;
        }
        Self {
            table,
            value: 0xFFFF_FFFF,
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.value = self.table[((self.value ^ b as u32) & 0xFF) as usize] ^ (self.value >> 8);
        }
    }

    pub fn finish(&self) -> u32 {
        self.value ^ 0xFFFF_FFFF
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_value() {
        let mut c = Crc32::new();
        c.update(b"1234");
        c.update(b"56789"); // in two chunks on purpose
        assert_eq!(c.finish(), 0xCBF4_3926);
    }

    #[test]
    fn block_kinds() {
        assert_eq!(classify_block(&[0u8; 4096]), BlockKind::Empty);
        assert_eq!(
            classify_block(&b"The quick brown fox jumps. ".repeat(100)),
            BlockKind::Text
        );
        let random: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        assert_eq!(classify_block(&random), BlockKind::Random);
        let code: Vec<u8> = (0..4096u32)
            .map(|i| [0x38, 0x60, 0x00, (i % 16) as u8][i as usize % 4])
            .collect();
        assert_eq!(classify_block(&code), BlockKind::Data);
    }

    #[test]
    fn stats() {
        let mut s = Stats::new();
        s.add(&[0, 0, 0, 0]);
        assert_eq!(s.entropy(), 0.0);
        s.add(&[1, 2, 3, 4]);
        assert_eq!(s.total, 8);
        assert!((s.percent(|b| b == 0) - 50.0).abs() < 1e-9);
        assert_eq!(s.top(2), vec![(0, 4), (1, 1)]);

        let mut all = Stats::new();
        all.add(&(0..=255u8).collect::<Vec<_>>());
        assert!((all.entropy() - 8.0).abs() < 1e-9);
        assert!(all.describe().contains("random"));
    }
}
