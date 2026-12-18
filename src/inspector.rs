//! Data inspector: interprets the bytes at the cursor as numbers, characters
//! and timestamps. GPUI-free so it can be unit tested on its own.

pub struct Row {
    pub name: &'static str,
    /// `None` means "Invalid" (not enough bytes, or not a valid value).
    pub value: Option<String>,
    /// For integer rows: the value as an offset to jump to with "go to".
    pub goto: Option<u64>,
}

/// `bytes` = the bytes starting at the cursor (up to 16 are used).
pub fn inspect(bytes: &[u8], big_endian: bool, hex: bool) -> Vec<Row> {
    let mut rows = Vec::new();

    rows.push(row(
        "Binary (8 bit)",
        bytes.first().map(|b| format!("{b:08b}")),
    ));

    // Fixed-size integers: (name, size in bytes, signed)
    let ints: [(&'static str, usize, bool); 10] = [
        ("Int8", 1, true),
        ("UInt8", 1, false),
        ("Int16", 2, true),
        ("UInt16", 2, false),
        ("Int24", 3, true),
        ("UInt24", 3, false),
        ("Int32", 4, true),
        ("UInt32", 4, false),
        ("Int64", 8, true),
        ("UInt64", 8, false),
    ];
    for (name, size, signed) in ints {
        let raw = read_uint(bytes, size, big_endian);
        let (value, goto) = match raw {
            None => (None, None),
            Some(u) if signed => {
                let v = sign_extend(u, size * 8);
                (Some(fmt_signed(v, hex)), (v >= 0).then_some(v as u64))
            }
            Some(u) => (Some(fmt_unsigned(u, hex)), Some(u)),
        };
        rows.push(Row { name, value, goto });
    }

    // LEB128 (variable length, byte order doesn't apply)
    let sleb = read_sleb128(bytes);
    rows.push(Row {
        name: "LEB128",
        value: sleb.map(|v| fmt_signed(v, hex)),
        goto: sleb.filter(|v| *v >= 0).map(|v| v as u64),
    });
    let uleb = read_uleb128(bytes);
    rows.push(Row {
        name: "ULEB128",
        value: uleb.map(|v| fmt_unsigned(v, hex)),
        goto: uleb,
    });

    // Characters
    rows.push(row(
        "AnsiChar / char8_t",
        bytes.first().map(|&b| describe_char(b as char)), // Latin-1
    ));
    rows.push(row(
        "WideChar / char16_t",
        read_uint(bytes, 2, big_endian)
            .and_then(|u| char::from_u32(u as u32))
            .map(describe_char),
    ));
    rows.push(row("UTF-8 code point", read_utf8(bytes).map(describe_char)));

    // Floats
    rows.push(row(
        "Single (float32)",
        read_uint(bytes, 4, big_endian).map(|u| fmt_float(f32::from_bits(u as u32) as f64)),
    ));
    rows.push(row(
        "Double (float64)",
        read_uint(bytes, 8, big_endian).map(|u| fmt_float(f64::from_bits(u))),
    ));

    // Timestamps
    rows.push(row(
        "time_t (32 bit)",
        read_uint(bytes, 4, big_endian).and_then(|u| fmt_unix(sign_extend(u, 32))),
    ));
    rows.push(row(
        "time_t (64 bit)",
        read_uint(bytes, 8, big_endian).and_then(|u| fmt_unix(u as i64)),
    ));
    rows.push(row(
        "FILETIME",
        // 100-nanosecond ticks since 1601-01-01
        read_uint(bytes, 8, big_endian)
            .and_then(|u| fmt_unix((u / 10_000_000) as i64 - 11_644_473_600)),
    ));

    rows
}

fn row(name: &'static str, value: Option<String>) -> Row {
    Row {
        name,
        value,
        goto: None,
    }
}

/// Read `size` bytes (1..=8) as an unsigned integer in the given byte order.
pub fn read_uint(bytes: &[u8], size: usize, big_endian: bool) -> Option<u64> {
    let b = bytes.get(..size)?;
    let fold = |acc: u64, &x: &u8| (acc << 8) | x as u64;
    Some(if big_endian {
        b.iter().fold(0, fold)
    } else {
        b.iter().rev().fold(0, fold)
    })
}

/// Treat the low `bits` bits of `u` as a two's-complement signed number.
fn sign_extend(u: u64, bits: usize) -> i64 {
    let shift = 64 - bits;
    ((u << shift) as i64) >> shift
}

fn read_uleb128(bytes: &[u8]) -> Option<u64> {
    let mut result: u64 = 0;
    for (i, &b) in bytes.iter().enumerate().take(10) {
        result |= ((b & 0x7F) as u64).checked_shl(7 * i as u32)?;
        if b & 0x80 == 0 {
            return Some(result);
        }
    }
    None // no terminating byte found
}

fn read_sleb128(bytes: &[u8]) -> Option<i64> {
    let mut result: i64 = 0;
    for (i, &b) in bytes.iter().enumerate().take(10) {
        let shift = 7 * i as u32;
        result |= ((b & 0x7F) as i64).checked_shl(shift)?;
        if b & 0x80 == 0 {
            let used = shift + 7;
            if used < 64 && b & 0x40 != 0 {
                result |= -1i64 << used; // negative: fill the high bits with 1s
            }
            return Some(result);
        }
    }
    None
}

fn read_utf8(bytes: &[u8]) -> Option<char> {
    let len = match *bytes.first()? {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    std::str::from_utf8(bytes.get(..len)?).ok()?.chars().next()
}

fn describe_char(c: char) -> String {
    if c.is_control() {
        format!("U+{:04X}", c as u32)
    } else {
        format!("'{c}'  U+{:04X}", c as u32)
    }
}

fn fmt_unsigned(v: u64, hex: bool) -> String {
    if hex { format!("{v:X}") } else { v.to_string() }
}

fn fmt_signed(v: i64, hex: bool) -> String {
    match (hex, v < 0) {
        (false, _) => v.to_string(),
        (true, false) => format!("{v:X}"),
        (true, true) => format!("-{:X}", v.unsigned_abs()),
    }
}

fn fmt_float(v: f64) -> String {
    let a = v.abs();
    if v.is_finite() && a != 0.0 && !(1e-6..1e16).contains(&a) {
        format!("{v:e}")
    } else {
        format!("{v}")
    }
}

/// Seconds since 1970-01-01 UTC -> "YYYY-MM-DD HH:MM:SS". None if outside years 1..=9999.
fn fmt_unix(secs: i64) -> Option<String> {
    const MIN: i64 = -62_135_596_800; // 0001-01-01
    const MAX: i64 = 253_402_300_799; // 9999-12-31 23:59:59
    if !(MIN..=MAX).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    ))
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(rows: &[Row], name: &str) -> Option<String> {
        rows.iter().find(|r| r.name == name).unwrap().value.clone()
    }

    #[test]
    fn integers_and_endianness() {
        let b = [0xFF, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x80];
        let le = inspect(&b, false, false);
        let be = inspect(&b, true, false);
        assert_eq!(get(&le, "Int8").unwrap(), "-1");
        assert_eq!(get(&le, "UInt8").unwrap(), "255");
        assert_eq!(get(&le, "UInt16").unwrap(), "511"); // 0x01FF
        assert_eq!(get(&be, "UInt16").unwrap(), "65281"); // 0xFF01
        assert_eq!(get(&be, "Int16").unwrap(), "-255");
        assert_eq!(get(&le, "UInt24").unwrap(), (0x0201FFu32).to_string());
        assert_eq!(
            get(&le, "Int64").unwrap(),
            (0x8000000003_0201FFu64 as i64).to_string()
        );
        assert_eq!(get(&be, "UInt32").unwrap(), (0xFF010203u32).to_string());
        let hex = inspect(&b, true, true);
        assert_eq!(get(&hex, "UInt32").unwrap(), "FF010203");
        assert_eq!(get(&hex, "Int8").unwrap(), "-1");
    }

    #[test]
    fn short_input_is_invalid() {
        let rows = inspect(&[0x41, 0x42], false, false);
        assert_eq!(get(&rows, "UInt16").unwrap(), "16961");
        assert!(get(&rows, "UInt32").is_none());
        assert!(get(&rows, "Double (float64)").is_none());
        assert!(inspect(&[], false, false).iter().all(|r| r.value.is_none()));
    }

    #[test]
    fn leb128() {
        // Examples from the DWARF spec
        assert_eq!(read_uleb128(&[0xE5, 0x8E, 0x26]), Some(624_485));
        assert_eq!(read_sleb128(&[0xC0, 0xBB, 0x78]), Some(-123_456));
        assert_eq!(read_sleb128(&[0x7F]), Some(-1));
        assert_eq!(read_uleb128(&[0x80, 0x80]), None);
    }

    #[test]
    fn chars_and_floats() {
        let rows = inspect(&[0xE2, 0x82, 0xAC, 0x00], false, false);
        assert!(get(&rows, "UTF-8 code point").unwrap().contains("U+20AC")); // €
        let one = 1.0f32.to_be_bytes();
        let rows = inspect(&one, true, false);
        assert_eq!(get(&rows, "Single (float32)").unwrap(), "1");
    }

    #[test]
    fn timestamps() {
        assert_eq!(fmt_unix(0).unwrap(), "1970-01-01 00:00:00");
        assert_eq!(fmt_unix(951_782_400).unwrap(), "2000-02-29 00:00:00");
        assert_eq!(fmt_unix(-1).unwrap(), "1969-12-31 23:59:59");
        assert!(fmt_unix(i64::MAX).is_none());
        // FILETIME for 1970-01-01
        let ft = 116_444_736_000_000_000u64.to_le_bytes();
        assert_eq!(
            get(&inspect(&ft, false, false), "FILETIME").unwrap(),
            "1970-01-01 00:00:00"
        );
    }
}
