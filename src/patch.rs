//! Patches: a list of changed bytes that can be saved, shared and applied,
//! instead of a whole modified file. GPUI-free so it can be unit tested.
//!
//! Formats:
//! - Text:  one change per line, easy to read and edit:
//!          `001F0: 00 01 -> 60 00`   (offset: old bytes -> new bytes)
//! - IPS:   the classic binary patch format used by ROM hackers.
//! - RPCS3: a `patch.yml` entry for the PS3 emulator (export only).

/// One run of changed bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub offset: u64,
    pub old: Vec<u8>, // empty when unknown (IPS doesn't store old bytes)
    pub new: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Format {
    Text,
    Ips,
    Rpcs3,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Text => "Text",
            Format::Ips => "IPS",
            Format::Rpcs3 => "RPCS3 patch.yml",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Text => "patch.txt",
            Format::Ips => "ips",
            Format::Rpcs3 => "yml",
        }
    }
}

/// Group differing bytes into runs. `old` and `new` are the same region of
/// the original and the modified file; `base` is its offset. Bytes past the
/// end of `old` count as changed (the file grew).
pub fn diff_chunk(old: &[u8], new: &[u8], base: u64, out: &mut Vec<Change>) {
    let mut i = 0;
    while i < new.len() {
        if old.get(i) == Some(&new[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < new.len() && old.get(i) != Some(&new[i]) {
            i += 1;
        }
        let change = Change {
            offset: base + start as u64,
            old: old[start.min(old.len())..i.min(old.len())].to_vec(),
            new: new[start..i].to_vec(),
        };
        // Join with the previous run if they touch (e.g. across a chunk boundary).
        match out.last_mut() {
            Some(prev) if prev.offset + prev.new.len() as u64 == change.offset => {
                prev.old.extend(change.old);
                prev.new.extend(change.new);
            }
            _ => out.push(change),
        }
    }
}

// ---- Text ----

pub fn to_text(changes: &[Change], file_name: &str) -> String {
    let hex = |b: &[u8]| {
        b.iter()
            .map(|x| format!("{x:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut s = format!(
        "# Project HxD patch for {file_name}\n# {} change(s). Format: offset: old bytes -> new bytes\n",
        changes.len()
    );
    for c in changes {
        s += &format!("{:08X}: {} -> {}\n", c.offset, hex(&c.old), hex(&c.new));
    }
    s
}

pub fn parse_text(text: &str) -> Result<Vec<Change>, String> {
    let bytes = |s: &str, line: usize| -> Result<Vec<u8>, String> {
        s.split_whitespace()
            .map(|b| {
                u8::from_str_radix(b, 16)
                    .map_err(|_| format!("Line {line}: '{b}' isn't a hex byte"))
            })
            .collect()
    };
    let mut changes = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = n + 1;
        let (offset, rest) = line
            .split_once(':')
            .ok_or(format!("Line {n}: expected 'offset: old -> new'"))?;
        let (old, new) = rest
            .split_once("->")
            .ok_or(format!("Line {n}: missing '->'"))?;
        let offset =
            u64::from_str_radix(offset.trim(), 16).map_err(|_| format!("Line {n}: bad offset"))?;
        let (old, new) = (bytes(old, n)?, bytes(new, n)?);
        if new.is_empty() {
            return Err(format!("Line {n}: no new bytes"));
        }
        if !old.is_empty() && old.len() != new.len() {
            return Err(format!("Line {n}: old and new must be the same length"));
        }
        changes.push(Change { offset, old, new });
    }
    if changes.is_empty() {
        return Err("No changes found in the patch".into());
    }
    Ok(changes)
}

// ---- IPS ----
// "PATCH", then records of: 3-byte offset, 2-byte length, data; then "EOF".
// Offsets are limited to 16 MiB and records to 65535 bytes.

pub fn to_ips(changes: &[Change]) -> Result<Vec<u8>, String> {
    let mut out = b"PATCH".to_vec();
    for c in changes {
        let mut offset = c.offset;
        let mut data: &[u8] = &c.new;
        while !data.is_empty() {
            // A record at offset 0x454F46 would read as the "EOF" marker.
            if offset == 0x45_4F46 {
                return Err("A change starts at offset 454F46, which IPS can't store".into());
            }
            let n = data.len().min(0xFFFF);
            if offset + n as u64 > 0xFF_FFFF {
                return Err(
                    "IPS can only patch the first 16 MiB of a file; use the Text format".into(),
                );
            }
            out.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&data[..n]);
            offset += n as u64;
            data = &data[n..];
        }
    }
    out.extend_from_slice(b"EOF");
    Ok(out)
}

pub fn parse_ips(data: &[u8]) -> Result<Vec<Change>, String> {
    if !data.starts_with(b"PATCH") {
        return Err("Not an IPS file (doesn't start with PATCH)".into());
    }
    let mut i = 5;
    let mut changes = Vec::new();
    let take = |i: &mut usize, n: usize| -> Result<&[u8], String> {
        let s = data.get(*i..*i + n).ok_or("IPS file ends early")?;
        *i += n;
        Ok(s)
    };
    loop {
        let head = take(&mut i, 3)?;
        if head == b"EOF" {
            break;
        }
        let offset = u32::from_be_bytes([0, head[0], head[1], head[2]]) as u64;
        let size = u16::from_be_bytes(take(&mut i, 2)?.try_into().unwrap()) as usize;
        let new = if size == 0 {
            // RLE record: 2-byte count, then the byte to repeat.
            let count = u16::from_be_bytes(take(&mut i, 2)?.try_into().unwrap()) as usize;
            vec![take(&mut i, 1)?[0]; count]
        } else {
            take(&mut i, size)?.to_vec()
        };
        changes.push(Change {
            offset,
            old: vec![],
            new,
        });
    }
    Ok(changes)
}

// ---- RPCS3 ----

/// A program header's mapping from file offsets to memory addresses.
pub struct Segment {
    pub file_offset: u64,
    pub file_size: u64,
    pub vaddr: u64,
}

/// RPCS3 patches name memory addresses, not file offsets. Each changed run is
/// written as 4-byte `be32` entries where aligned, and single `byte` entries
/// otherwise. The PPU hash identifies the exact executable: RPCS3 shows it in
/// its log and patch manager, so the user pastes it in.
pub fn to_rpcs3(
    changes: &[Change],
    segments: &[Segment],
    file_name: &str,
) -> Result<String, String> {
    to_rpcs3_set(&[("Project HxD patch", changes)], segments, file_name)
}

/// Several named patches in one patch.yml; RPCS3 lists each one separately
/// so they can be switched on and off in its patch manager.
pub fn to_rpcs3_set(
    patches: &[(&str, &[Change])],
    segments: &[Segment],
    file_name: &str,
) -> Result<String, String> {
    let to_addr = |off: u64| {
        segments
            .iter()
            .find(|s| off >= s.file_offset && off < s.file_offset + s.file_size)
            .map(|s| s.vaddr + (off - s.file_offset))
    };
    let mut out = String::from(
        "Version: 1.2\n\n\
         # Replace PPU-0000000000000000000000000000000000000000 with this game's PPU hash\n\
         # (RPCS3 shows it in its log when the game boots, and in Manage Game Patches).\n\
         PPU-0000000000000000000000000000000000000000:\n",
    );
    for (name, changes) in patches {
        let mut lines = Vec::new();
        for c in changes.iter() {
            let mut i = 0;
            while i < c.new.len() {
                let off = c.offset + i as u64;
                let addr = to_addr(off).ok_or(format!(
                    "{name}: offset {off:X} isn't inside a loaded segment, so it has no memory address"
                ))?;
                if addr % 4 == 0 && i + 4 <= c.new.len() {
                    let word = u32::from_be_bytes(c.new[i..i + 4].try_into().unwrap());
                    lines.push(format!("      - [ be32, 0x{addr:08X}, 0x{word:08X} ]"));
                    i += 4;
                } else {
                    lines.push(format!(
                        "      - [ byte, 0x{addr:08X}, 0x{:02X} ]",
                        c.new[i]
                    ));
                    i += 1;
                }
            }
        }
        let name = name.replace('"', "'");
        out += &format!(
            "  \"{name}\":\n    \
               Games:\n      \
                 \"{file_name}\":\n        \
                   All: [ All ]\n    \
               Author: \"\"\n    \
               Notes: \"Exported from Project HxD\"\n    \
               Patch Version: 1.0\n    \
               Patch:\n{}\n",
            lines.join("\n")
        );
    }
    Ok(out)
}

// ---- Patch manager: named patches kept next to the file ----

/// A patch you can switch on and off.
#[derive(Clone, Debug, PartialEq)]
pub struct NamedPatch {
    pub name: String,
    pub changes: Vec<Change>,
}

/// Whether a patch is currently applied to the data.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    On,
    Off,
    Mixed, // some changes applied, or the bytes are something else entirely
}

/// Compare a patch with the bytes currently at its offsets.
/// `read(offset, len)` returns the current bytes.
pub fn state(p: &NamedPatch, read: &mut dyn FnMut(u64, usize) -> Vec<u8>) -> State {
    let (mut on, mut off) = (true, true);
    for c in &p.changes {
        let now = read(c.offset, c.new.len());
        on &= now == c.new;
        off &= !c.old.is_empty() && now == c.old;
    }
    match (on, off) {
        (true, _) => State::On,
        (_, true) => State::Off,
        _ => State::Mixed,
    }
}

/// Only the parts of `changes` inside start..end.
pub fn clip(changes: &[Change], start: u64, end: u64) -> Vec<Change> {
    changes
        .iter()
        .filter_map(|c| {
            let c_end = c.offset + c.new.len() as u64;
            let (s, e) = (c.offset.max(start), c_end.min(end));
            if s >= e {
                return None;
            }
            let (a, b) = ((s - c.offset) as usize, (e - c.offset) as usize);
            Some(Change {
                offset: s,
                old: c
                    .old
                    .get(a..b.min(c.old.len()))
                    .unwrap_or_default()
                    .to_vec(),
                new: c.new[a..b].to_vec(),
            })
        })
        .collect()
}

/// The `.patches` file: `[name]` lines, each followed by its changes in the
/// text format (`offset: old -> new`).
pub fn set_to_text(patches: &[NamedPatch]) -> String {
    let mut s = String::from(
        "# Project HxD patch list. Each [name] is followed by its changes:\n\
         # offset: old bytes -> new bytes\n",
    );
    for p in patches {
        s += &format!("\n[{}]\n", p.name.replace(['[', ']', '\n'], " "));
        for line in to_text(&p.changes, "")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            s += line;
            s += "\n";
        }
    }
    s
}

pub fn set_from_text(text: &str) -> Result<Vec<NamedPatch>, String> {
    let mut out: Vec<NamedPatch> = Vec::new();
    let mut body = String::new();
    let mut name: Option<String> = None;
    let finish = |name: Option<String>, body: &mut String, out: &mut Vec<NamedPatch>| {
        if let Some(name) = name {
            let changes = parse_text(body).map_err(|e| format!("[{name}]: {e}"))?;
            out.push(NamedPatch { name, changes });
        }
        body.clear();
        Ok::<(), String>(())
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(n) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            finish(name.take(), &mut body, &mut out)?;
            name = Some(n.trim().to_string());
        } else {
            body += line;
            body.push('\n');
        }
    }
    finish(name, &mut body, &mut out)?;
    Ok(out)
}

/// `<file>.patches` next to the file.
pub fn set_path(file: &std::path::Path) -> std::path::PathBuf {
    let mut p = file.as_os_str().to_owned();
    p.push(".patches");
    p.into()
}

pub fn load_set(file: &std::path::Path) -> Vec<NamedPatch> {
    std::fs::read_to_string(set_path(file))
        .ok()
        .and_then(|t| set_from_text(&t).ok())
        .unwrap_or_default()
}

pub fn save_set(file: &std::path::Path, patches: &[NamedPatch]) -> std::io::Result<()> {
    let path = set_path(file);
    if patches.is_empty() {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        return Ok(());
    }
    std::fs::write(path, set_to_text(patches))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Change> {
        vec![
            Change {
                offset: 0x10,
                old: vec![0, 1],
                new: vec![0x60, 0],
            },
            Change {
                offset: 0x20,
                old: vec![0xAA],
                new: vec![0xBB],
            },
        ]
    }

    #[test]
    fn diffing() {
        let mut out = vec![];
        diff_chunk(b"abcdefgh", b"aXXdefYh", 100, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0],
            Change {
                offset: 101,
                old: b"bc".to_vec(),
                new: b"XX".to_vec()
            }
        );
        // A run continuing into the next chunk joins up.
        diff_chunk(b"zz", b"Q!", 108, &mut out);
        assert_eq!(out.len(), 3);
        let mut out2 = vec![];
        diff_chunk(b"ab", b"aZ", 0, &mut out2);
        diff_chunk(b"cd", b"Yd", 2, &mut out2);
        assert_eq!(
            out2,
            vec![Change {
                offset: 1,
                old: b"bc".to_vec(),
                new: b"ZY".to_vec()
            }]
        );
        // The file grew: extra bytes are changes with no old value.
        let mut out3 = vec![];
        diff_chunk(b"ab", b"abcd", 0, &mut out3);
        assert_eq!(
            out3[0],
            Change {
                offset: 2,
                old: vec![],
                new: b"cd".to_vec()
            }
        );
    }

    #[test]
    fn text_round_trip() {
        let text = to_text(&sample(), "game.bin");
        assert!(text.contains("00000010: 00 01 -> 60 00"));
        assert_eq!(parse_text(&text).unwrap(), sample());
        assert!(parse_text("10: 00 -> zz").is_err());
        assert!(parse_text("10: 00 01 -> 02").is_err());
        assert!(parse_text("# only comments").is_err());
    }

    #[test]
    fn ips_round_trip() {
        let ips = to_ips(&sample()).unwrap();
        assert!(ips.starts_with(b"PATCH") && ips.ends_with(b"EOF"));
        let back = parse_ips(&ips).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].offset, 0x10);
        assert_eq!(back[0].new, vec![0x60, 0]);
        // RLE record: offset 5, size 0, count 3, byte 0xFF
        let rle = [b"PATCH".as_slice(), &[0, 0, 5, 0, 0, 0, 3, 0xFF], b"EOF"].concat();
        assert_eq!(parse_ips(&rle).unwrap()[0].new, vec![0xFF; 3]);
        assert!(
            to_ips(&[Change {
                offset: 0x0100_0000,
                old: vec![],
                new: vec![1]
            }])
            .is_err()
        );
    }

    #[test]
    fn rpcs3_addresses() {
        let segs = [Segment {
            file_offset: 0x100,
            file_size: 0x100,
            vaddr: 0x10000,
        }];
        let changes = vec![Change {
            offset: 0x104,
            old: vec![],
            new: vec![0x60, 0, 0, 0, 0x4E],
        }];
        let yml = to_rpcs3(&changes, &segs, "EBOOT.BIN").unwrap();
        assert!(yml.contains("- [ be32, 0x00010004, 0x60000000 ]"));
        assert!(yml.contains("- [ byte, 0x00010008, 0x4E ]"));
        let outside = vec![Change {
            offset: 0x10,
            old: vec![],
            new: vec![1],
        }];
        assert!(to_rpcs3(&outside, &segs, "x").is_err());
    }

    #[test]
    fn named_patches() {
        let set = vec![
            NamedPatch {
                name: "No recoil".into(),
                changes: sample(),
            },
            NamedPatch {
                name: "God mode".into(),
                changes: vec![Change {
                    offset: 0x100,
                    old: vec![1, 2, 3, 4],
                    new: vec![0x60, 0, 0, 0],
                }],
            },
        ];
        let text = set_to_text(&set);
        assert_eq!(set_from_text(&text).unwrap(), set);
        assert!(set_from_text("[x]\nnonsense").is_err());

        // State: compare with the current bytes.
        let mut data = vec![0u8; 0x200];
        let p = &set[1];
        let read = |d: &Vec<u8>| {
            let d = d.clone();
            move |o: u64, n: usize| d[o as usize..o as usize + n].to_vec()
        };
        assert_eq!(state(p, &mut read(&data)), State::Mixed);
        data[0x100..0x104].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(state(p, &mut read(&data)), State::Off);
        data[0x100..0x104].copy_from_slice(&[0x60, 0, 0, 0]);
        assert_eq!(state(p, &mut read(&data)), State::On);

        // Clip to a range.
        let c = clip(&sample(), 0x11, 0x21);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].offset, 0x11);
        assert_eq!(c[0].new, vec![0]);

        // Several patches in one RPCS3 file.
        let seg = [Segment {
            file_offset: 0,
            file_size: 0x1000,
            vaddr: 0x10000,
        }];
        let refs: Vec<(&str, &[Change])> = set
            .iter()
            .map(|p| (p.name.as_str(), p.changes.as_slice()))
            .collect();
        let yml = to_rpcs3_set(&refs, &seg, "EBOOT.BIN").unwrap();
        assert!(yml.contains("\"No recoil\":"));
        assert!(yml.contains("\"God mode\":"));
        assert!(yml.contains("[ be32, 0x00010100, 0x60000000 ]"));
    }
}
