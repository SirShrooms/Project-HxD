//! Value search: find every place a number appears, e.g. Int32 = 100 or a
//! float near 1.5. GPUI-free so it can be unit tested on its own.

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

impl ValueType {
    pub const ALL: [ValueType; 10] = [
        Self::I8,
        Self::U8,
        Self::I16,
        Self::U16,
        Self::I32,
        Self::U32,
        Self::I64,
        Self::U64,
        Self::F32,
        Self::F64,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::I8 => "Int8",
            Self::U8 => "UInt8",
            Self::I16 => "Int16",
            Self::U16 => "UInt16",
            Self::I32 => "Int32",
            Self::U32 => "UInt32",
            Self::I64 => "Int64",
            Self::U64 => "UInt64",
            Self::F32 => "Float",
            Self::F64 => "Double",
        }
    }

    pub fn size(self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 8,
        }
    }

    fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    fn is_signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64)
    }
}

/// What to look for, ready for fast matching.
pub enum Needle {
    /// Integers: the exact bytes to match.
    Bytes(Vec<u8>),
    /// Floats: anything in [low, high).
    FloatRange(f64, f64),
}

/// Turn the user's text into a needle. Integers may be negative (signed types)
/// or hex ("0x64"). Floats match "near" the value: "1.5" finds anything that
/// rounds to 1.5, i.e. 1.45 up to (not including) 1.55.
pub fn parse_needle(ty: ValueType, text: &str, big_endian: bool) -> Result<Needle, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Enter a value to search for".into());
    }
    if ty.is_float() {
        let v: f64 = text
            .parse()
            .map_err(|_| format!("'{text}' isn't a number"))?;
        let decimals = text.split_once('.').map_or(0, |(_, frac)| frac.len()) as i32;
        let half_step = 0.5 * 10f64.powi(-decimals);
        return Ok(Needle::FloatRange(v - half_step, v + half_step));
    }

    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let magnitude: u128 = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => u128::from_str_radix(hex, 16),
        None => digits.parse(),
    }
    .map_err(|_| format!("'{text}' isn't a whole number"))?;

    let bits = ty.size() as u32 * 8;
    let value: i128 = if negative {
        -(magnitude as i128)
    } else {
        magnitude as i128
    };
    let (min, max): (i128, i128) = if ty.is_signed() {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    } else {
        (0, (1i128 << bits) - 1)
    };
    if value < min || value > max {
        return Err(format!("{} holds {min} to {max}", ty.name()));
    }
    // Two's complement: the low `bits` bits of the value.
    let raw = (value as u128 & ((1u128 << bits) - 1)) as u64;
    let le = raw.to_le_bytes();
    let mut bytes = le[..ty.size()].to_vec();
    if big_endian {
        bytes.reverse();
    }
    Ok(Needle::Bytes(bytes))
}

/// The exact bytes for a value typed into the data inspector, e.g. "100" as
/// Int32 or "1.5" as Float.
pub fn encode(ty: ValueType, text: &str, big_endian: bool) -> Result<Vec<u8>, String> {
    if !ty.is_float() {
        return match parse_needle(ty, text, big_endian)? {
            Needle::Bytes(b) => Ok(b),
            Needle::FloatRange(..) => unreachable!(),
        };
    }
    let v: f64 = text
        .trim()
        .parse()
        .map_err(|_| format!("'{}' isn't a number", text.trim()))?;
    let mut bytes = if ty == ValueType::F32 {
        (v as f32).to_le_bytes().to_vec()
    } else {
        v.to_le_bytes().to_vec()
    };
    if big_endian {
        bytes.reverse();
    }
    Ok(bytes)
}

/// Decode a value of type `ty` from the start of `b` for display.
pub fn decode(ty: ValueType, b: &[u8], big_endian: bool) -> Option<String> {
    let b = b.get(..ty.size())?;
    let mut buf = [0u8; 8];
    if big_endian {
        buf[8 - b.len()..].copy_from_slice(b);
        buf.reverse(); // now little-endian in the low bytes
    } else {
        buf[..b.len()].copy_from_slice(b);
    }
    let u = u64::from_le_bytes(buf);
    Some(match ty {
        ValueType::I8 => (u as i8).to_string(),
        ValueType::U8 => (u as u8).to_string(),
        ValueType::I16 => (u as i16).to_string(),
        ValueType::U16 => (u as u16).to_string(),
        ValueType::I32 => (u as i32).to_string(),
        ValueType::U32 => (u as u32).to_string(),
        ValueType::I64 => (u as i64).to_string(),
        ValueType::U64 => u.to_string(),
        ValueType::F32 => f32::from_bits(u as u32).to_string(),
        ValueType::F64 => f64::from_bits(u).to_string(),
    })
}

/// Search one chunk of data. `base` is the chunk's offset in the file.
/// Only offsets that are multiples of the type's size are checked when
/// `aligned` is set (game data is almost always aligned, and it cuts out
/// a lot of false matches). Matches go into `out`, up to `limit` in total.
#[allow(clippy::too_many_arguments)]
pub fn scan_chunk(
    chunk: &[u8],
    base: u64,
    ty: ValueType,
    needle: &Needle,
    big_endian: bool,
    aligned: bool,
    out: &mut Vec<u64>,
    limit: usize,
) {
    let size = ty.size();
    if chunk.len() < size {
        return;
    }
    let step = if aligned { size } else { 1 };
    // First position whose file offset is a multiple of `step`.
    let mut i = ((step as u64 - base % step as u64) % step as u64) as usize;
    while i + size <= chunk.len() {
        if out.len() >= limit {
            return;
        }
        let window = &chunk[i..i + size];
        let hit = match needle {
            Needle::Bytes(bytes) => window == bytes.as_slice(),
            Needle::FloatRange(low, high) => {
                let v = if ty == ValueType::F32 {
                    let a: [u8; 4] = window.try_into().unwrap();
                    (if big_endian {
                        f32::from_be_bytes(a)
                    } else {
                        f32::from_le_bytes(a)
                    }) as f64
                } else {
                    let a: [u8; 8] = window.try_into().unwrap();
                    if big_endian {
                        f64::from_be_bytes(a)
                    } else {
                        f64::from_le_bytes(a)
                    }
                };
                v >= *low && v < *high // NaN never matches
            }
        };
        if hit {
            out.push(base + i as u64);
        }
        i += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(n: Needle) -> Vec<u8> {
        match n {
            Needle::Bytes(b) => b,
            _ => panic!("expected bytes"),
        }
    }

    #[test]
    fn integer_needles() {
        assert_eq!(
            bytes(parse_needle(ValueType::I32, "100", true).unwrap()),
            vec![0, 0, 0, 100]
        );
        assert_eq!(
            bytes(parse_needle(ValueType::I32, "100", false).unwrap()),
            vec![100, 0, 0, 0]
        );
        assert_eq!(
            bytes(parse_needle(ValueType::I16, "-1", true).unwrap()),
            vec![0xFF, 0xFF]
        );
        assert_eq!(
            bytes(parse_needle(ValueType::U16, "0x1234", true).unwrap()),
            vec![0x12, 0x34]
        );
        assert!(parse_needle(ValueType::U8, "256", true).is_err());
        assert!(parse_needle(ValueType::U8, "-1", true).is_err());
        assert!(parse_needle(ValueType::I8, "-128", true).is_ok());
        assert!(parse_needle(ValueType::I32, "abc", true).is_err());
    }

    #[test]
    fn float_range() {
        match parse_needle(ValueType::F32, "1.5", true).unwrap() {
            Needle::FloatRange(lo, hi) => {
                assert!((lo - 1.45).abs() < 1e-9 && (hi - 1.55).abs() < 1e-9)
            }
            _ => panic!(),
        }
    }

    #[test]
    fn scanning() {
        // 100 as big-endian Int32 at offsets 4 and 9 (9 is unaligned)
        let mut data = vec![0u8; 16];
        data[4..8].copy_from_slice(&100i32.to_be_bytes());
        data[9..13].copy_from_slice(&100i32.to_be_bytes());
        let needle = parse_needle(ValueType::I32, "100", true).unwrap();
        let mut out = vec![];
        scan_chunk(&data, 0, ValueType::I32, &needle, true, true, &mut out, 100);
        assert_eq!(out, vec![4]);
        out.clear();
        scan_chunk(
            &data,
            0,
            ValueType::I32,
            &needle,
            true,
            false,
            &mut out,
            100,
        );
        assert_eq!(out, vec![4, 9]);

        // Alignment is relative to the file, not the chunk.
        out.clear();
        scan_chunk(
            &data[2..],
            2,
            ValueType::I32,
            &needle,
            true,
            true,
            &mut out,
            100,
        );
        assert_eq!(out, vec![4]);

        // Floats near 1.5
        let mut f = vec![0u8; 8];
        f[0..4].copy_from_slice(&1.52f32.to_le_bytes());
        f[4..8].copy_from_slice(&1.6f32.to_le_bytes());
        let needle = parse_needle(ValueType::F32, "1.5", false).unwrap();
        out.clear();
        scan_chunk(&f, 0, ValueType::F32, &needle, false, true, &mut out, 100);
        assert_eq!(out, vec![0]);
    }

    #[test]
    fn encoding() {
        assert_eq!(
            encode(ValueType::I32, "-2", true).unwrap(),
            vec![0xFF, 0xFF, 0xFF, 0xFE]
        );
        assert_eq!(
            encode(ValueType::F32, "1.5", true).unwrap(),
            1.5f32.to_be_bytes().to_vec()
        );
        assert_eq!(
            encode(ValueType::F64, "0.25", false).unwrap(),
            0.25f64.to_le_bytes().to_vec()
        );
        assert!(encode(ValueType::F32, "x", true).is_err());
    }

    #[test]
    fn decoding() {
        assert_eq!(
            decode(ValueType::I32, &[0xFF, 0xFF, 0xFF, 0xFE], true).unwrap(),
            "-2"
        );
        assert_eq!(
            decode(ValueType::U16, &[0x34, 0x12], false).unwrap(),
            "4660"
        );
        assert_eq!(
            decode(ValueType::F32, &1.5f32.to_be_bytes(), true).unwrap(),
            "1.5"
        );
        assert!(decode(ValueType::I64, &[1, 2], true).is_none());
    }
}
