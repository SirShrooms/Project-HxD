//! File templates: decode a file's headers into a tree of named fields.
//! Built-in: ELF, PS3 SELF/SPRX, PNG, ZIP and Windows EXE/DLL (PE).
//! Plus your own templates written in a small C-like language (see
//! `parse_definition`). GPUI-free so it can be unit tested.

use std::collections::HashMap;

use crate::elf;

/// One row in the Structure tree. Rows with children are headings.
pub struct Node {
    pub name: String,
    pub value: String,
    pub offset: u64,
    pub size: u64,
    pub children: Vec<Node>,
    /// The bytes this entry describes (segment contents, chunk data, ...).
    pub data: Option<(u64, u64)>,
}

impl Node {
    pub fn group(name: impl Into<String>, offset: u64, size: u64) -> Node {
        Node {
            name: name.into(),
            value: String::new(),
            offset,
            size,
            children: Vec::new(),
            data: None,
        }
    }

    pub fn field(
        name: impl Into<String>,
        offset: u64,
        size: u64,
        value: impl Into<String>,
    ) -> Node {
        Node {
            value: value.into(),
            ..Node::group(name, offset, size)
        }
    }

    fn with_data(mut self, data: Option<(u64, u64)>) -> Node {
        self.data = data.filter(|d| d.1 > 0);
        self
    }

    fn with_children(mut self, children: Vec<Node>) -> Node {
        self.children = children;
        self
    }

    /// Number of rows in this subtree.
    #[allow(dead_code)]
    pub fn count(&self) -> usize {
        1 + self.children.iter().map(Node::count).sum::<usize>()
    }
}

/// A decoded file: what it is, a one-line summary, and the tree.
pub struct Parsed {
    #[allow(dead_code)]
    pub format: String,
    pub summary: String,
    pub nodes: Vec<Node>,
}

pub type Read<'a> = &'a mut dyn FnMut(u64, usize) -> Vec<u8>;

const MAX_ENTRIES: u64 = 5000; // list at most this many chunks/entries

/// Try every built-in template.
pub fn detect(read: Read, len: u64) -> Option<Parsed> {
    let magic = read(0, 8);
    if magic.starts_with(b"\x7FELF") {
        return elf::parse(read, len).map(from_elf);
    }
    if magic.starts_with(b"SCE\0") {
        return parse_self(read, len);
    }
    if magic.starts_with(b"\x89PNG\r\n\x1A\n") {
        return parse_png(read, len);
    }
    if magic.starts_with(b"MZ") {
        if let Some(p) = parse_pe(read, len) {
            return Some(p);
        }
    }
    if magic.starts_with(b"PK") || len >= 22 {
        if let Some(p) = parse_zip(read, len) {
            return Some(p);
        }
    }
    None
}

// ---- Helpers ---------------------------------------------------------------

/// Reads fields out of one record (a header, a table entry...).
struct Rec {
    buf: Vec<u8>,
    base: u64,
    be: bool,
    fields: Vec<Node>,
}

impl Rec {
    fn new(read: Read, base: u64, size: usize, be: bool) -> Rec {
        Rec {
            buf: read(base, size),
            base,
            be,
            fields: Vec::new(),
        }
    }

    fn len(&self) -> u64 {
        self.buf.len() as u64
    }

    fn get(&self, off: u64, size: u64) -> Option<u64> {
        let b = self.buf.get(off as usize..(off + size) as usize)?;
        let fold = |acc: u64, &x: &u8| (acc << 8) | x as u64;
        Some(if self.be {
            b.iter().fold(0, fold)
        } else {
            b.iter().rev().fold(0, fold)
        })
    }

    /// Add a number field formatted by `fmt`; returns the value (0 if missing).
    fn num(&mut self, name: &str, off: u64, size: u64, fmt: impl Fn(u64) -> String) -> u64 {
        let v = self.get(off, size);
        if let Some(v) = v {
            self.fields
                .push(Node::field(name, self.base + off, size, fmt(v)));
        }
        v.unwrap_or(0)
    }

    fn hex(&mut self, name: &str, off: u64, size: u64) -> u64 {
        self.num(name, off, size, hex)
    }

    fn dec(&mut self, name: &str, off: u64, size: u64) -> u64 {
        self.num(name, off, size, |v| v.to_string())
    }

    fn size(&mut self, name: &str, off: u64, size: u64) -> u64 {
        self.num(name, off, size, hex_dec)
    }

    fn text(&mut self, name: &str, off: u64, size: u64) -> String {
        let Some(b) = self.buf.get(off as usize..(off + size) as usize) else {
            return String::new();
        };
        let s = text_of(b);
        self.fields
            .push(Node::field(name, self.base + off, size, format!("\"{s}\"")));
        s
    }

    fn bytes(&mut self, name: &str, off: u64, size: u64) {
        if let Some(b) = self.buf.get(off as usize..(off + size) as usize) {
            self.fields
                .push(Node::field(name, self.base + off, size, hex_bytes(b)));
        }
    }

    /// Turn the collected fields into a heading.
    fn into_group(self, name: impl Into<String>) -> Node {
        let size = self.len();
        Node::group(name, self.base, size).with_children(self.fields)
    }
}

fn hex(v: u64) -> String {
    format!("0x{v:X}")
}

fn hex_dec(v: u64) -> String {
    format!("0x{v:X} ({v})")
}

fn named_hex(v: u64, names: &[(u64, &str)]) -> String {
    match names.iter().find(|(n, _)| *n == v) {
        Some((_, name)) => format!("0x{v:X} ({name})"),
        None => format!("0x{v:X}"),
    }
}

fn named(v: u64, names: &[(u64, &str)]) -> String {
    match names.iter().find(|(n, _)| *n == v) {
        Some((_, name)) => format!("{v} ({name})"),
        None => format!("{v} (0x{v:X})"),
    }
}

/// Printable text up to the first NUL.
fn text_of(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b[..end]
        .iter()
        .map(|&c| {
            if (0x20..0x7F).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s: String = b.iter().take(24).map(|x| format!("{x:02X} ")).collect();
    s.pop();
    if b.len() > 24 {
        s.push_str(" …");
    }
    s
}

/// Seconds since 1970 as "YYYY-MM-DD HH:MM:SS UTC".
pub fn unix_time(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

// ---- ELF -------------------------------------------------------------------

fn from_elf(e: elf::Elf) -> Parsed {
    let fields = |fs: Vec<elf::Field>| -> Vec<Node> {
        fs.into_iter()
            .map(|f| Node::field(f.name, f.offset, f.size, f.value))
            .collect()
    };
    let entries = |gs: Vec<elf::Group>| -> Vec<Node> {
        gs.into_iter()
            .map(|g| {
                Node::group(g.title, g.offset, g.size)
                    .with_data(g.data)
                    .with_children(fields(g.fields))
            })
            .collect()
    };
    let (ph_n, sh_n) = (e.program_headers.len(), e.sections.len());
    let header = Node::group(e.header.title, e.header.offset, e.header.size)
        .with_children(fields(e.header.fields));
    Parsed {
        format: "ELF".into(),
        summary: e.summary,
        nodes: vec![
            header,
            Node::group(
                format!("Program headers ({ph_n})"),
                e.ph_table.0,
                e.ph_table.1,
            )
            .with_children(entries(e.program_headers)),
            Node::group(
                format!("Section headers ({sh_n})"),
                e.sh_table.0,
                e.sh_table.1,
            )
            .with_children(entries(e.sections)),
        ],
    }
}

// ---- PS3 SELF / SPRX -------------------------------------------------------

const SELF_TYPES: &[(u64, &str)] = &[
    (1, "LV0"),
    (2, "LV1"),
    (3, "LV2"),
    (4, "Application (EBOOT / SPRX)"),
    (5, "Isolated SPU module"),
    (6, "Secure loader"),
    (8, "NPDRM application"),
];

fn parse_self(read: Read, len: u64) -> Option<Parsed> {
    let mut nodes = Vec::new();

    let mut sce = Rec::new(read, 0, 0x20, true);
    if sce.len() < 0x20 {
        return None;
    }
    sce.num("Magic", 0, 4, |_| "53 43 45 00 (SCE)".into());
    sce.dec("Version", 4, 4);
    sce.num("Key revision", 8, 2, |v| {
        if v == 0x8000 {
            "0x8000 (debug)".into()
        } else {
            hex(v)
        }
    });
    let header_type = sce.num("Header type", 0xA, 2, |v| {
        named(
            v,
            &[(1, "SELF"), (2, "Revoke list"), (3, "Package"), (4, "Spp")],
        )
    });
    let meta_off = sce.hex("Metadata offset", 0xC, 4);
    let header_len = sce.size("Header length", 0x10, 8);
    sce.size("Data length", 0x18, 8);
    nodes.push(sce.into_group("SCE header"));

    if header_type != 1 {
        return Some(Parsed {
            format: "SCE".into(),
            summary: "PS3 SCE file (not a SELF)".into(),
            nodes,
        });
    }

    let mut ext = Rec::new(read, 0x20, 0x50, true);
    ext.dec("Header type", 0, 8);
    let app_off = ext.hex("App info offset", 8, 8);
    let elf_off = ext.hex("ELF offset", 0x10, 8);
    let ph_off = ext.hex("Program headers offset", 0x18, 8);
    ext.hex("Section headers offset", 0x20, 8);
    let si_off = ext.hex("Section info offset", 0x28, 8);
    let ver_off = ext.hex("SCE version offset", 0x30, 8);
    let ci_off = ext.hex("Control info offset", 0x38, 8);
    let ci_size = ext.size("Control info size", 0x40, 8);
    nodes.push(ext.into_group("Extended header"));

    let mut app = Rec::new(read, app_off, 0x20, true);
    app.hex("Auth ID", 0, 8);
    app.hex("Vendor ID", 8, 4);
    let self_type = app.num("Type", 0xC, 4, |v| named(v, SELF_TYPES));
    app.num("Version", 0x10, 8, |v| {
        format!("{:X}.{:02X} (0x{v:X})", v >> 48, (v >> 32) & 0xFFFF)
    });
    nodes.push(app.into_group("App info"));

    // The ELF header and program headers are stored unencrypted.
    let mut elf_type = 0;
    let mut phnum = 0;
    if let Some(e) = elf::parse(
        &mut |o, n| read(elf_off + o, n),
        len.saturating_sub(elf_off),
    ) {
        elf_type = e
            .header
            .fields
            .iter()
            .find(|f| f.name == "Type")
            .and_then(|f| f.value.split_whitespace().next()?.parse().ok())
            .unwrap_or(0);
        phnum = e.program_headers.len() as u64;
        let header = Node::group("ELF header (embedded)", elf_off, e.header.size).with_children(
            e.header
                .fields
                .into_iter()
                .map(|f| Node::field(f.name, elf_off + f.offset, f.size, f.value))
                .collect(),
        );
        nodes.push(header);
        let phs: Vec<Node> = e
            .program_headers
            .into_iter()
            .map(|g| {
                // In a SELF the table sits at `ph_off`, not elf_off + e_phoff.
                let shift = |o: u64| ph_off + (o - e.ph_table.0);
                Node::group(g.title, shift(g.offset), g.size).with_children(
                    g.fields
                        .into_iter()
                        .map(|f| Node::field(f.name, shift(f.offset), f.size, f.value))
                        .collect(),
                )
            })
            .collect();
        nodes.push(
            Node::group(format!("Program headers ({phnum})"), ph_off, e.ph_table.1)
                .with_children(phs),
        );
    }

    // Section info: where each segment's (encrypted) data is.
    if si_off > 0 && phnum > 0 {
        let mut entries = Vec::new();
        for i in 0..phnum.min(MAX_ENTRIES) {
            let mut r = Rec::new(read, si_off + i * 0x20, 0x20, true);
            let off = r.hex("Offset", 0, 8);
            let size = r.size("Size", 8, 8);
            let comp = r.num("Compressed", 0x10, 4, |v| {
                named(v, &[(1, "no"), (2, "yes (zlib)")])
            });
            r.hex("Unknown", 0x14, 4);
            r.hex("Unknown 2", 0x18, 4);
            let enc = r.num("Encrypted", 0x1C, 4, |v| named(v, &[(1, "yes"), (2, "no")]));
            let tags = format!(
                "[{i}] 0x{off:X}{}{}",
                if comp == 2 { "  compressed" } else { "" },
                if enc == 1 { "  encrypted" } else { "" }
            );
            entries.push(r.into_group(tags).with_data(Some((off, size))));
        }
        nodes.push(
            Node::group(
                format!("Section info ({})", entries.len()),
                si_off,
                phnum * 0x20,
            )
            .with_children(entries),
        );
    }

    if ver_off > 0 {
        let mut r = Rec::new(read, ver_off, 0x10, true);
        r.hex("Subheader type", 0, 4);
        r.num("Present", 4, 4, |v| named(v, &[(1, "no"), (2, "yes")]));
        r.size("Size", 8, 4);
        r.hex("Unknown", 0xC, 4);
        nodes.push(r.into_group("SCE version info"));
    }

    // Control info: a chain of blocks (flags, digests, NPDRM).
    let mut content_id = None;
    if ci_off > 0 && ci_size > 0 {
        let mut blocks = Vec::new();
        let mut at = ci_off;
        while at + 0x10 <= ci_off + ci_size && blocks.len() < 32 {
            let mut r = Rec::new(read, at, 0x10, true);
            let ty = r.num("Type", 0, 4, |v| {
                named(
                    v,
                    &[(1, "control flags"), (2, "file digest"), (3, "NPDRM info")],
                )
            });
            let size = r.size("Size", 4, 4);
            r.num("More follow", 8, 8, |v| named(v, &[(0, "no"), (1, "yes")]));
            if size < 0x10 {
                break;
            }
            let mut block = Rec::new(read, at, size as usize, true);
            block.fields = std::mem::take(&mut r.fields);
            let title = match ty {
                1 => {
                    block.bytes("Flags", 0x10, size - 0x10);
                    "Control flags"
                }
                2 => {
                    block.bytes("Digest", 0x10, size - 0x10);
                    "File digest"
                }
                3 => {
                    block.text("Magic", 0x10, 4);
                    block.dec("Version", 0x14, 4);
                    block.num("License", 0x18, 4, |v| {
                        named(v, &[(1, "network"), (2, "local"), (3, "free")])
                    });
                    block.num("App type", 0x1C, 4, |v| {
                        named(
                            v,
                            &[
                                (0, "module"),
                                (1, "executable"),
                                (0x20, "update module"),
                                (0x21, "update executable"),
                            ],
                        )
                    });
                    content_id = Some(block.text("Content ID", 0x20, 0x30));
                    block.bytes("Digest", 0x50, 0x10);
                    "NPDRM info"
                }
                _ => "Unknown block",
            };
            blocks.push(block.into_group(title));
            at += size;
        }
        nodes.push(Node::group("Control info", ci_off, ci_size).with_children(blocks));
    }

    let meta_start = 0x20 + meta_off;
    if meta_off > 0 && header_len > meta_start {
        nodes.push(Node::field(
            "Metadata (encrypted keys)",
            meta_start,
            header_len - meta_start,
            format!("{} bytes", header_len - meta_start),
        ));
    }

    let what = if elf_type == 0xFFA4 {
        "SPRX module"
    } else if self_type == 8 {
        "NPDRM SELF"
    } else {
        "SELF executable"
    };
    let mut summary =
        format!("PS3 {what}, encrypted. Decrypt it (e.g. with RPCS3) to see the code.");
    if let Some(id) = content_id.filter(|s| !s.is_empty()) {
        summary = format!("{summary} Content ID {id}");
    }
    Some(Parsed {
        format: "SELF".into(),
        summary,
        nodes,
    })
}

// ---- PNG -------------------------------------------------------------------

fn parse_png(read: Read, len: u64) -> Option<Parsed> {
    let mut nodes = vec![Node::field("Signature", 0, 8, "89 50 4E 47 0D 0A 1A 0A")];
    let mut at = 8;
    let mut summary = "PNG image".to_string();
    let mut count = 0;
    while at + 12 <= len && count < MAX_ENTRIES {
        count += 1;
        let mut r = Rec::new(read, at, 8, true);
        let data_len = r.size("Length", 0, 4);
        let ty = r.text("Type", 4, 4);
        let data_at = at + 8;
        let total = 12 + data_len;
        let mut chunk = Rec::new(read, at, (8 + data_len.min(0x100)) as usize, true);
        chunk.fields = std::mem::take(&mut r.fields);
        match ty.as_str() {
            "IHDR" => {
                let w = chunk.dec("Width", 8, 4);
                let h = chunk.dec("Height", 12, 4);
                let depth = chunk.dec("Bit depth", 16, 1);
                let colour = chunk.num("Colour type", 17, 1, |v| {
                    named(
                        v,
                        &[
                            (0, "grey"),
                            (2, "RGB"),
                            (3, "palette"),
                            (4, "grey + alpha"),
                            (6, "RGBA"),
                        ],
                    )
                });
                chunk.dec("Compression", 18, 1);
                chunk.dec("Filter", 19, 1);
                chunk.num("Interlace", 20, 1, |v| {
                    named(v, &[(0, "none"), (1, "Adam7")])
                });
                let kind = match colour {
                    0 => "grey",
                    2 => "RGB",
                    3 => "palette",
                    4 => "grey + alpha",
                    6 => "RGBA",
                    _ => "?",
                };
                summary = format!("PNG image, {w} × {h}, {kind}, {depth}-bit");
            }
            "tEXt" | "iTXt" => {
                let n = data_len.min(0xF8);
                chunk.text("Keyword", 8, n);
            }
            "PLTE" => {
                chunk.fields.push(Node::field(
                    "Colours",
                    data_at,
                    data_len,
                    (data_len / 3).to_string(),
                ));
            }
            _ => {}
        }
        let mut crc = Rec::new(read, data_at + data_len, 4, true);
        crc.hex("CRC", 0, 4);
        chunk.fields.extend(crc.fields);
        let node = Node::group(format!("{ty}  ({data_len} bytes)"), at, total)
            .with_children(chunk.fields)
            .with_data(Some((data_at, data_len)));
        nodes.push(node);
        at += total;
        if ty == "IEND" {
            break;
        }
    }
    Some(Parsed {
        format: "PNG".into(),
        summary,
        nodes,
    })
}

// ---- ZIP -------------------------------------------------------------------

const ZIP_METHODS: &[(u64, &str)] = &[
    (0, "stored"),
    (8, "deflate"),
    (9, "deflate64"),
    (12, "bzip2"),
    (14, "LZMA"),
    (93, "Zstandard"),
    (95, "XZ"),
    (99, "AES encrypted"),
];

fn dos_date_time(date: u64, time: u64) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        1980 + (date >> 9),
        (date >> 5) & 15,
        date & 31,
        time >> 11,
        (time >> 5) & 63,
        (time & 31) * 2
    )
}

fn parse_zip(read: Read, len: u64) -> Option<Parsed> {
    // The "end of central directory" record is in the last 64 KiB.
    let tail_len = len.min(0xFFFF + 22);
    let tail = read(len - tail_len, tail_len as usize);
    let pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let eocd_at = len - tail_len + pos as u64;

    let mut e = Rec::new(read, eocd_at, 22, false);
    e.num("Signature", 0, 4, |_| "PK 05 06".into());
    e.dec("Disk number", 4, 2);
    e.dec("Central directory disk", 6, 2);
    e.dec("Entries on this disk", 8, 2);
    let total = e.dec("Total entries", 10, 2);
    let cd_size = e.size("Central directory size", 12, 4);
    let cd_off = e.hex("Central directory offset", 16, 4);
    let comment_len = e.dec("Comment length", 20, 2);
    if comment_len > 0 {
        let mut c = Rec::new(read, eocd_at + 22, comment_len as usize, false);
        c.text("Comment", 0, comment_len);
        e.fields.extend(c.fields);
    }
    let zip64 = cd_off == 0xFFFF_FFFF || total == 0xFFFF;
    if cd_off + cd_size > len {
        return None; // the signature was a coincidence, or the file is cut short
    }

    let mut entries = Vec::new();
    let mut at = cd_off;
    let mut files = 0;
    while at + 46 <= cd_off + cd_size && (entries.len() as u64) < MAX_ENTRIES {
        let mut r = Rec::new(read, at, 46, false);
        if r.get(0, 4) != Some(0x0201_4B50) {
            break;
        }
        r.num("Signature", 0, 4, |_| "PK 01 02".into());
        r.num("Made by version", 4, 2, |v| {
            format!("{}.{}", (v & 0xFF) / 10, (v & 0xFF) % 10)
        });
        r.num("Needs version", 6, 2, |v| format!("{}.{}", v / 10, v % 10));
        r.num("Flags", 8, 2, |v| {
            let mut s = hex(v);
            if v & 1 != 0 {
                s.push_str(" encrypted");
            }
            if v & 0x800 != 0 {
                s.push_str(" UTF-8");
            }
            s
        });
        let method = r.num("Method", 10, 2, |v| named(v, ZIP_METHODS));
        let time = r.get(12, 2).unwrap_or(0);
        let date = r.get(14, 2).unwrap_or(0);
        r.fields.push(Node::field(
            "Modified",
            at + 12,
            4,
            dos_date_time(date, time),
        ));
        r.hex("CRC-32", 16, 4);
        let comp = r.size("Compressed size", 20, 4);
        let size = r.size("Uncompressed size", 24, 4);
        let n = r.dec("Name length", 28, 2);
        let x = r.dec("Extra length", 30, 2);
        let k = r.dec("Comment length", 32, 2);
        r.hex("External attributes", 38, 4);
        let local = r.hex("Local header offset", 42, 4);
        let mut name_rec = Rec::new(read, at + 46, n as usize, false);
        let name = name_rec.text("Name", 0, n);
        r.fields.extend(name_rec.fields);

        // The local header repeats the name, then the data follows.
        let mut lh = Rec::new(read, local, 30, false);
        let mut local_node = None;
        let mut data = None;
        if lh.get(0, 4) == Some(0x0403_4B50) {
            lh.num("Signature", 0, 4, |_| "PK 03 04".into());
            let ln = lh.dec("Name length", 26, 2);
            let lx = lh.dec("Extra length", 28, 2);
            let start = local + 30 + ln + lx;
            data = Some((start, comp));
            let mut g = lh.into_group("Local header");
            g.size = 30 + ln + lx;
            local_node = Some(g);
        }
        let mut children = r.fields;
        children.extend(local_node);
        let dir = name.ends_with('/');
        if !dir {
            files += 1;
        }
        let label = if dir {
            name.clone()
        } else {
            format!(
                "{name}  ({size} bytes, {})",
                match method {
                    0 => "stored",
                    8 => "deflate",
                    _ => "compressed",
                }
            )
        };
        entries.push(
            Node::group(label, at, 46 + n + x + k)
                .with_children(children)
                .with_data(data),
        );
        at += 46 + n + x + k;
    }

    let shown = entries.len();
    Some(Parsed {
        format: "ZIP".into(),
        summary: format!(
            "ZIP archive, {files} file(s){}",
            if zip64 {
                " (ZIP64: sizes may be in the extra fields)"
            } else {
                ""
            }
        ),
        nodes: vec![
            Node::group(format!("Files ({shown})"), cd_off, cd_size).with_children(entries),
            e.into_group("End of central directory"),
        ],
    })
}

// ---- Windows EXE / DLL (PE) ------------------------------------------------

const PE_MACHINES: &[(u64, &str)] = &[
    (0x14C, "x86"),
    (0x8664, "x64"),
    (0xAA64, "ARM64"),
    (0x1C0, "ARM"),
    (0x1C4, "ARM Thumb-2"),
    (0x200, "Itanium"),
];

const SUBSYSTEMS: &[(u64, &str)] = &[
    (1, "native"),
    (2, "Windows GUI"),
    (3, "Windows console"),
    (9, "Windows CE"),
    (10, "EFI application"),
    (14, "Xbox"),
];

const DATA_DIRECTORIES: [&str; 16] = [
    "Export table",
    "Import table",
    "Resources",
    "Exceptions",
    "Certificates",
    "Relocations",
    "Debug",
    "Architecture",
    "Global pointer",
    "TLS",
    "Load config",
    "Bound imports",
    "Import address table",
    "Delay imports",
    ".NET header",
    "Reserved",
];

fn parse_pe(read: Read, len: u64) -> Option<Parsed> {
    let mut dos = Rec::new(read, 0, 64, false);
    if dos.len() < 64 {
        return None;
    }
    dos.num("Magic", 0, 2, |_| "4D 5A (MZ)".into());
    dos.dec("Bytes on last page", 2, 2);
    dos.dec("Pages", 4, 2);
    let pe_off = dos.hex("PE header offset", 0x3C, 4);
    if pe_off + 24 > len {
        return None;
    }
    let mut coff = Rec::new(read, pe_off, 24, false);
    if coff.get(0, 4) != Some(0x0000_4550) {
        return None; // plain DOS program
    }
    coff.num("Signature", 0, 4, |_| "50 45 00 00 (PE)".into());
    let machine = coff.num("Machine", 4, 2, |v| named_hex(v, PE_MACHINES));
    let nsec = coff.dec("Section count", 6, 2);
    coff.num("Time stamp", 8, 4, |v| {
        format!("{} (0x{v:X})", unix_time(v))
    });
    coff.hex("Symbol table", 12, 4);
    coff.dec("Symbol count", 16, 4);
    let opt_size = coff.dec("Optional header size", 20, 2);
    let chars = coff.num("Characteristics", 22, 2, |v| {
        let mut s = hex(v);
        for (bit, name) in [
            (0x2, " executable"),
            (0x20, " large-address-aware"),
            (0x2000, " DLL"),
        ] {
            if v & bit != 0 {
                s.push_str(name);
            }
        }
        s
    });

    let opt_at = pe_off + 24;
    let mut opt = Rec::new(read, opt_at, opt_size as usize, false);
    let magic = opt.num("Magic", 0, 2, |v| {
        named_hex(
            v,
            &[(0x10B, "PE32"), (0x20B, "PE32+ (64-bit)"), (0x107, "ROM")],
        )
    });
    let plus = magic == 0x20B;
    opt.num("Linker version", 2, 2, |v| {
        format!("{}.{}", v & 0xFF, v >> 8)
    });
    opt.size("Code size", 4, 4);
    opt.size("Initialised data size", 8, 4);
    opt.size("Uninitialised data size", 12, 4);
    opt.hex("Entry point (RVA)", 16, 4);
    opt.hex("Code base (RVA)", 20, 4);
    let image_base = if plus {
        opt.hex("Image base", 24, 8)
    } else {
        opt.hex("Data base (RVA)", 24, 4);
        opt.hex("Image base", 28, 4)
    };
    opt.hex("Section alignment", 32, 4);
    opt.hex("File alignment", 36, 4);
    opt.num("OS version", 40, 4, |v| {
        format!("{}.{}", v & 0xFFFF, v >> 16)
    });
    opt.num("Image version", 44, 4, |v| {
        format!("{}.{}", v & 0xFFFF, v >> 16)
    });
    opt.num("Subsystem version", 48, 4, |v| {
        format!("{}.{}", v & 0xFFFF, v >> 16)
    });
    opt.size("Image size", 56, 4);
    opt.size("Headers size", 60, 4);
    opt.hex("Checksum", 64, 4);
    let subsystem = opt.num("Subsystem", 68, 2, |v| named(v, SUBSYSTEMS));
    opt.num("DLL characteristics", 70, 2, |v| {
        let mut s = hex(v);
        for (bit, name) in [(0x40, " ASLR"), (0x100, " DEP"), (0x4000, " CFG")] {
            if v & bit != 0 {
                s.push_str(name);
            }
        }
        s
    });
    let dd_at = if plus { 112 } else { 96 };
    let ndirs = opt.dec("Data directory count", dd_at - 4, 4).min(16);
    let mut dirs = Vec::new();
    for i in 0..ndirs {
        let o = dd_at + i * 8;
        let (Some(rva), Some(size)) = (opt.get(o, 4), opt.get(o + 4, 4)) else {
            break;
        };
        let value = if rva == 0 && size == 0 {
            "none".to_string()
        } else {
            format!("RVA 0x{rva:X}, {size} bytes")
        };
        dirs.push(Node::field(
            DATA_DIRECTORIES[i as usize],
            opt_at + o,
            8,
            value,
        ));
    }
    let mut opt_node = opt.into_group("Optional header");
    opt_node.children.push(
        Node::group(
            format!("Data directories ({ndirs})"),
            opt_at + dd_at,
            ndirs * 8,
        )
        .with_children(dirs),
    );

    let sec_at = opt_at + opt_size;
    let mut sections = Vec::new();
    for i in 0..nsec.min(96) {
        let mut s = Rec::new(read, sec_at + i * 40, 40, false);
        let name = s.text("Name", 0, 8);
        s.size("Virtual size", 8, 4);
        let va = s.hex("Virtual address (RVA)", 12, 4);
        let raw_size = s.size("Size in file", 16, 4);
        let raw_at = s.hex("Offset in file", 20, 4);
        s.hex("Relocations", 24, 4);
        s.dec("Relocation count", 32, 2);
        let flags = s.num("Characteristics", 36, 4, |v| {
            let mut s = hex(v);
            for (bit, name) in [
                (0x2000_0000, " execute"),
                (0x4000_0000, " read"),
                (0x8000_0000, " write"),
            ] {
                if v & bit != 0 {
                    s.push_str(name);
                }
            }
            s
        });
        let rwx = format!(
            "{}{}{}",
            if flags & 0x4000_0000 != 0 { "R" } else { "-" },
            if flags & 0x8000_0000 != 0 { "W" } else { "-" },
            if flags & 0x2000_0000 != 0 { "X" } else { "-" }
        );
        sections.push(
            s.into_group(format!("[{i}] {name}  {rwx}  at 0x{:X}", image_base + va))
                .with_data(Some((raw_at, raw_size))),
        );
    }
    let n = sections.len() as u64;

    let kind = if chars & 0x2000 != 0 { "DLL" } else { "EXE" };
    let cpu = PE_MACHINES
        .iter()
        .find(|(m, _)| *m == machine)
        .map_or("unknown CPU", |(_, s)| *s);
    let sub = SUBSYSTEMS
        .iter()
        .find(|(m, _)| *m == subsystem)
        .map_or("", |(_, s)| *s);
    Some(Parsed {
        format: "PE".into(),
        summary: format!("Windows {kind}, {cpu}, {sub}")
            .trim_end_matches(", ")
            .to_string(),
        nodes: vec![
            dos.into_group("DOS header"),
            coff.into_group("PE header"),
            opt_node,
            Node::group(format!("Section headers ({n})"), sec_at, n * 40).with_children(sections),
        ],
    })
}

// ---- Your own templates ----------------------------------------------------
//
// A template is a text file of C-like structs. The first struct is the one
// applied (at the cursor). Example:
//
//     big;                      // or little; (the default)
//     struct Header {
//         char  magic[4];
//         u32   version;
//         u16   count;
//         u16le flags;          // "le"/"be" overrides the default
//         Entry entries[count]; // array length from an earlier field
//         string title;         // NUL-terminated text
//     }
//     struct Entry {
//         u32 offset;
//         u32 size;
//         u8  hash[20];         // u8 arrays show as hex bytes
//     }
//
// Types: u8 u16 u24 u32 u64, i8 i16 i24 i32 i64, f32 f64, bool, char (text),
// string (NUL-terminated), hex8/hex16/hex32/hex64 (shown in hex), and any
// struct name. Comments: // and #.

#[derive(Clone, Debug, PartialEq)]
enum Count {
    One,
    Fixed(u64),
    Field(String),
}

#[derive(Clone, Debug)]
struct FieldDef {
    ty: String,
    big: Option<bool>,
    name: String,
    count: Count,
}

#[derive(Clone, Debug)]
pub struct StructDef {
    pub name: String,
    fields: Vec<FieldDef>,
}

pub struct Definition {
    pub structs: Vec<StructDef>,
    big: bool,
}

const MAX_NODES: usize = 20_000;

/// Parse a template's text. Errors mention the line number.
pub fn parse_definition(text: &str) -> Result<Definition, String> {
    // Tokenise, remembering line numbers.
    let mut tokens: Vec<(String, usize)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split("//").next().unwrap_or("");
        let line = line.split('#').next().unwrap_or("");
        let mut word = String::new();
        for c in line.chars() {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
            } else {
                if !word.is_empty() {
                    tokens.push((std::mem::take(&mut word), n + 1));
                }
                if !c.is_whitespace() {
                    tokens.push((c.to_string(), n + 1));
                }
            }
        }
        if !word.is_empty() {
            tokens.push((word, n + 1));
        }
    }

    let mut def = Definition {
        structs: Vec::new(),
        big: false,
    };
    let mut i = 0;
    let err = |t: Option<&(String, usize)>, what: &str| -> String {
        match t {
            Some((tok, line)) => format!("line {line}: {what} (found \"{tok}\")"),
            None => format!("{what} (the file ended)"),
        }
    };
    let ident = |s: &str| {
        s.chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
    };
    while i < tokens.len() {
        match tokens[i].0.as_str() {
            "big" | "little" => {
                def.big = tokens[i].0 == "big";
                i += 1;
                if tokens.get(i).is_some_and(|t| t.0 == ";") {
                    i += 1;
                }
            }
            "struct" => {
                let name = tokens
                    .get(i + 1)
                    .filter(|t| ident(&t.0))
                    .ok_or_else(|| err(tokens.get(i + 1), "expected a struct name"))?;
                if tokens.get(i + 2).map(|t| t.0.as_str()) != Some("{") {
                    return Err(err(tokens.get(i + 2), "expected {"));
                }
                let mut s = StructDef {
                    name: name.0.clone(),
                    fields: Vec::new(),
                };
                i += 3;
                loop {
                    let Some(t) = tokens.get(i) else {
                        return Err(err(
                            None,
                            &format!("struct {} is missing its closing }}", s.name),
                        ));
                    };
                    if t.0 == "}" {
                        i += 1;
                        if tokens.get(i).is_some_and(|t| t.0 == ";") {
                            i += 1;
                        }
                        break;
                    }
                    // type name [count] ;
                    if !ident(&t.0) {
                        return Err(err(Some(t), "expected a type"));
                    }
                    let (ty, big) = split_endian(&t.0);
                    let name = tokens
                        .get(i + 1)
                        .filter(|t| ident(&t.0))
                        .ok_or_else(|| err(tokens.get(i + 1), "expected a field name"))?;
                    i += 2;
                    let mut count = Count::One;
                    if tokens.get(i).is_some_and(|t| t.0 == "[") {
                        let c = tokens
                            .get(i + 1)
                            .ok_or_else(|| err(None, "expected an array length"))?;
                        count = match parse_number(&c.0) {
                            Some(n) => Count::Fixed(n),
                            None if ident(&c.0) => Count::Field(c.0.clone()),
                            None => return Err(err(Some(c), "expected a number or field name")),
                        };
                        if tokens.get(i + 2).map(|t| t.0.as_str()) != Some("]") {
                            return Err(err(tokens.get(i + 2), "expected ]"));
                        }
                        i += 3;
                    }
                    if tokens.get(i).map(|t| t.0.as_str()) != Some(";") {
                        return Err(err(tokens.get(i), "expected ; after the field"));
                    }
                    i += 1;
                    s.fields.push(FieldDef {
                        ty,
                        big,
                        name: name.0.clone(),
                        count,
                    });
                }
                def.structs.push(s);
            }
            _ => return Err(err(tokens.get(i), "expected struct, big; or little;")),
        }
    }
    if def.structs.is_empty() {
        return Err("the template has no struct in it".into());
    }
    // Check every type exists.
    for s in &def.structs {
        for f in &s.fields {
            if prim_size(&f.ty).is_none()
                && !matches!(f.ty.as_str(), "char" | "string")
                && !def.structs.iter().any(|d| d.name == f.ty)
            {
                return Err(format!("struct {}: unknown type \"{}\"", s.name, f.ty));
            }
        }
    }
    Ok(def)
}

/// "u32be" -> ("u32", Some(true)).
fn split_endian(t: &str) -> (String, Option<bool>) {
    let known = |s: &str| prim_size(s).is_some();
    if let Some(base) = t.strip_suffix("be").filter(|b| known(b)) {
        return (base.into(), Some(true));
    }
    if let Some(base) = t.strip_suffix("le").filter(|b| known(b)) {
        return (base.into(), Some(false));
    }
    (t.into(), None)
}

fn parse_number(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn prim_size(t: &str) -> Option<u64> {
    Some(match t {
        "u8" | "i8" | "bool" | "hex8" => 1,
        "u16" | "i16" | "hex16" => 2,
        "u24" | "i24" => 3,
        "u32" | "i32" | "f32" | "hex32" => 4,
        "u64" | "i64" | "f64" | "hex64" => 8,
        _ => return None,
    })
}

fn fmt_prim(ty: &str, v: u64) -> String {
    let size = prim_size(ty).unwrap_or(8);
    let signed = |v: u64| {
        let bits = size * 8;
        ((v << (64 - bits)) as i64) >> (64 - bits)
    };
    match ty {
        "f32" => format!("{}", f32::from_bits(v as u32)),
        "f64" => format!("{}", f64::from_bits(v)),
        "bool" => (if v != 0 { "true" } else { "false" }).into(),
        t if t.starts_with("hex") => format!("0x{v:0w$X}", w = size as usize * 2),
        t if t.starts_with('i') => {
            let s = signed(v);
            if s < 0 {
                s.to_string()
            } else {
                format!("{s} (0x{s:X})")
            }
        }
        _ if v < 10 => v.to_string(),
        _ => format!("{v} (0x{v:X})"),
    }
}

struct Applier<'a, 'r> {
    def: &'a Definition,
    read: Read<'r>,
    len: u64,
    nodes: usize,
}

impl Applier<'_, '_> {
    /// Lay out struct `s` at `at`. `scopes` holds field values of the
    /// enclosing structs, for array lengths.
    fn apply_struct(
        &mut self,
        s: &StructDef,
        title: String,
        at: u64,
        scopes: &mut Vec<HashMap<String, u64>>,
        depth: usize,
    ) -> Result<Node, String> {
        if depth > 16 {
            return Err(format!(
                "struct {} nests too deeply (is it inside itself?)",
                s.name
            ));
        }
        scopes.push(HashMap::new());
        let mut pos = at;
        let mut children = Vec::new();
        for f in &s.fields {
            if self.nodes > MAX_NODES {
                children.push(Node::field("…", pos, 0, "stopped: too many fields"));
                break;
            }
            let count = match &f.count {
                Count::One => None,
                Count::Fixed(n) => Some(*n),
                Count::Field(name) => Some(
                    scopes
                        .iter()
                        .rev()
                        .find_map(|sc| sc.get(name).copied())
                        .ok_or_else(|| {
                            format!("{}.{}: no earlier field called \"{name}\"", s.name, f.name)
                        })?,
                ),
            };
            let big = f.big.unwrap_or(self.def.big);
            let node = self.apply_field(f, count, big, pos, scopes, depth)?;
            if let (None, Some(size)) = (count, prim_size(&f.ty)) {
                // Remember single numbers for later array lengths.
                let b = (self.read)(pos, size as usize);
                if b.len() == size as usize {
                    scopes
                        .last_mut()
                        .unwrap()
                        .insert(f.name.clone(), uint(&b, big));
                }
            }
            pos += node.size;
            children.push(node);
            if pos > self.len {
                children.push(Node::field(
                    "…",
                    self.len,
                    0,
                    "the end of the file was reached",
                ));
                break;
            }
        }
        scopes.pop();
        self.nodes += 1;
        Ok(Node::group(title, at, pos - at).with_children(children))
    }

    fn apply_field(
        &mut self,
        f: &FieldDef,
        count: Option<u64>,
        big: bool,
        at: u64,
        scopes: &mut Vec<HashMap<String, u64>>,
        depth: usize,
    ) -> Result<Node, String> {
        self.nodes += 1;
        let name = &f.name;
        match (f.ty.as_str(), count) {
            ("char", n) => {
                let n = n.unwrap_or(1).min(self.len.saturating_sub(at));
                let b = (self.read)(at, n.min(4096) as usize);
                Ok(Node::field(name, at, n, format!("\"{}\"", text_of(&b))))
            }
            ("string", _) => {
                let b = (self.read)(at, 256);
                let end = b.iter().position(|&c| c == 0).map_or(b.len(), |p| p + 1);
                Ok(Node::field(
                    name,
                    at,
                    end as u64,
                    format!("\"{}\"", text_of(&b[..end])),
                ))
            }
            ("u8" | "hex8", Some(n)) => {
                let n = n.min(self.len.saturating_sub(at));
                let b = (self.read)(at, n.min(64) as usize);
                let mut v = hex_bytes(&b);
                if n > 24 {
                    v = format!("{v}  ({n} bytes)");
                }
                Ok(Node::field(name, at, n, v))
            }
            (ty, None) if prim_size(ty).is_some() => {
                let size = prim_size(ty).unwrap();
                let b = (self.read)(at, size as usize);
                let value = if b.len() == size as usize {
                    fmt_prim(ty, uint(&b, big))
                } else {
                    "(past the end)".into()
                };
                Ok(Node::field(name, at, size, value))
            }
            (ty, Some(n)) => {
                // An array: a heading with one row per element.
                let mut items = Vec::new();
                let mut pos = at;
                let shown = n.min(10_000);
                for i in 0..shown {
                    if pos >= self.len || self.nodes > MAX_NODES {
                        items.push(Node::field(
                            "…",
                            pos,
                            0,
                            format!("{} more not shown", n - i),
                        ));
                        break;
                    }
                    let one = FieldDef {
                        name: format!("[{i}]"),
                        count: Count::One,
                        ..f.clone()
                    };
                    let node = self.apply_field(&one, None, big, pos, scopes, depth)?;
                    pos += node.size;
                    items.push(node);
                }
                Ok(Node::group(format!("{name}  {ty}[{n}]"), at, pos - at).with_children(items))
            }
            (ty, None) => {
                let s = self
                    .def
                    .structs
                    .iter()
                    .find(|s| s.name == ty)
                    .expect("checked when parsed");
                self.apply_struct(s, format!("{name}  ({ty})"), at, scopes, depth + 1)
            }
        }
    }
}

fn uint(b: &[u8], big: bool) -> u64 {
    let fold = |acc: u64, &x: &u8| (acc << 8) | x as u64;
    if big {
        b.iter().fold(0, fold)
    } else {
        b.iter().rev().fold(0, fold)
    }
}

/// Apply a template's first struct at file offset `at`.
pub fn apply(
    def: &Definition,
    name: &str,
    read: Read,
    len: u64,
    at: u64,
) -> Result<Parsed, String> {
    let root = &def.structs[0];
    let mut a = Applier {
        def,
        read,
        len,
        nodes: 0,
    };
    let node = a.apply_struct(
        root,
        format!("{} at 0x{at:X}", root.name),
        at,
        &mut Vec::new(),
        0,
    )?;
    Ok(Parsed {
        format: name.to_string(),
        summary: format!(
            "Template \"{name}\": struct {} at 0x{at:X}, {} bytes",
            root.name, node.size
        ),
        nodes: vec![node],
    })
}

/// Written to the templates folder the first time, as a starting point.
pub const EXAMPLE_TEMPLATE: &str = "\
// Project HxD template. The first struct is applied at the cursor.
// Types: u8 u16 u24 u32 u64 i8 i16 i24 i32 i64 f32 f64 bool char string
//        hex8 hex16 hex32 hex64, or another struct's name.
// Add be or le to a number type to override the byte order (u32le).
// Arrays: type name[10];  or  type name[count];  (count = an earlier field)

big;   // PS3 data is big-endian. Use little; for PC files.

struct Header {
    char   magic[4];
    u32    version;
    u32    count;
    Entry  entries[count];
}

struct Entry {
    hex32  id;
    u32    offset;
    u32    size;
    f32    scale;
}
";

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(data: &[u8]) -> impl FnMut(u64, usize) -> Vec<u8> + '_ {
        move |o, n| {
            let s = (o as usize).min(data.len());
            data[s..(s + n).min(data.len())].to_vec()
        }
    }

    fn find<'a>(nodes: &'a [Node], name: &str) -> Option<&'a Node> {
        nodes.iter().find_map(|n| {
            if n.name == name || n.name.starts_with(&format!("{name} (")) {
                Some(n)
            } else {
                find(&n.children, name)
            }
        })
    }

    #[test]
    fn png() {
        let mut f = b"\x89PNG\r\n\x1A\n".to_vec();
        let mut chunk = |ty: &[u8], data: &[u8]| {
            f.extend((data.len() as u32).to_be_bytes());
            f.extend(ty);
            f.extend(data);
            f.extend([0xAA, 0xBB, 0xCC, 0xDD]);
        };
        let mut ihdr = Vec::new();
        ihdr.extend(640u32.to_be_bytes());
        ihdr.extend(480u32.to_be_bytes());
        ihdr.extend([8, 6, 0, 0, 0]);
        chunk(b"IHDR", &ihdr);
        chunk(b"IDAT", &[1, 2, 3]);
        chunk(b"IEND", &[]);
        let p = detect(&mut reader(&f), f.len() as u64).unwrap();
        assert_eq!(p.format, "PNG");
        assert_eq!(p.summary, "PNG image, 640 × 480, RGBA, 8-bit");
        assert_eq!(p.nodes.len(), 4);
        let idat = &p.nodes[2];
        assert!(idat.name.starts_with("IDAT"));
        assert_eq!(idat.data, Some((8 + 25 + 8, 3)));
        assert_eq!(find(&p.nodes, "Width").unwrap().value, "640");
    }

    /// A ZIP with one stored file "hi.txt" containing "hello".
    fn zip() -> Vec<u8> {
        let mut f = Vec::new();
        let name = b"hi.txt";
        let data = b"hello";
        // local header
        f.extend(0x0403_4B50u32.to_le_bytes());
        f.extend([20, 0, 0, 0, 0, 0]); // version, flags, method 0
        f.extend([0u8; 4]); // time/date
        f.extend(0x3610_A686u32.to_le_bytes()); // crc
        f.extend((data.len() as u32).to_le_bytes());
        f.extend((data.len() as u32).to_le_bytes());
        f.extend((name.len() as u16).to_le_bytes());
        f.extend(0u16.to_le_bytes());
        f.extend(name);
        f.extend(data);
        let cd = f.len() as u32;
        f.extend(0x0201_4B50u32.to_le_bytes());
        f.extend([20, 0, 20, 0, 0, 0, 0, 0]);
        f.extend([0x60, 0x60, 0x21, 0x58]); // 12:03:00, 2024-01-01
        f.extend(0x3610_A686u32.to_le_bytes());
        f.extend((data.len() as u32).to_le_bytes());
        f.extend((data.len() as u32).to_le_bytes());
        f.extend((name.len() as u16).to_le_bytes());
        f.extend([0u8; 12]); // extra, comment, disk, internal, external
        f.extend(0u32.to_le_bytes()); // local header offset
        f.extend(name);
        let cd_size = f.len() as u32 - cd;
        f.extend(0x0605_4B50u32.to_le_bytes());
        f.extend([0u8; 4]);
        f.extend(1u16.to_le_bytes());
        f.extend(1u16.to_le_bytes());
        f.extend(cd_size.to_le_bytes());
        f.extend(cd.to_le_bytes());
        f.extend(0u16.to_le_bytes());
        f
    }

    #[test]
    fn zip_entries() {
        let f = zip();
        let p = detect(&mut reader(&f), f.len() as u64).unwrap();
        assert_eq!(p.format, "ZIP");
        assert_eq!(p.summary, "ZIP archive, 1 file(s)");
        let files = &p.nodes[0];
        assert_eq!(files.children.len(), 1);
        let entry = &files.children[0];
        assert!(
            entry.name.starts_with("hi.txt  (5 bytes, stored)"),
            "{}",
            entry.name
        );
        assert_eq!(entry.data, Some((36, 5)));
        assert_eq!(
            find(&entry.children, "Modified").unwrap().value,
            "2024-01-01 12:03:00"
        );
        assert!(find(&entry.children, "Local header").is_some());
    }

    #[test]
    fn pe() {
        let mut f = vec![0u8; 0x200];
        f[0..2].copy_from_slice(b"MZ");
        f[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..0x84].copy_from_slice(b"PE\0\0");
        f[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        f[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        f[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // optional header size
        f[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = 0x98;
        f[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        f[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        f[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        f[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        f[sec..sec + 5].copy_from_slice(b".text");
        f[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        f[sec + 16..sec + 20].copy_from_slice(&0x20u32.to_le_bytes());
        f[sec + 20..sec + 24].copy_from_slice(&0x1C0u32.to_le_bytes());
        f[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let p = detect(&mut reader(&f), f.len() as u64).unwrap();
        assert_eq!(p.format, "PE");
        assert_eq!(p.summary, "Windows EXE, x64, Windows console");
        let s = &p.nodes[3].children[0];
        assert_eq!(s.name, "[0] .text  R-X  at 0x140001000");
        assert_eq!(s.data, Some((0x1C0, 0x20)));
        assert_eq!(find(&p.nodes, "Import table").unwrap().value, "none");
    }

    #[test]
    fn self_header() {
        let mut f = vec![0u8; 0x400];
        let put = |f: &mut Vec<u8>, at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
        put(&mut f, 0, b"SCE\0");
        put(&mut f, 4, &2u32.to_be_bytes());
        put(&mut f, 0xA, &1u16.to_be_bytes());
        put(&mut f, 0x10, &0x300u64.to_be_bytes());
        put(&mut f, 0x28, &0x70u64.to_be_bytes()); // app info
        put(&mut f, 0x30, &0x90u64.to_be_bytes()); // ELF
        put(&mut f, 0x38, &0xD0u64.to_be_bytes()); // program headers
        put(&mut f, 0x48, &0x200u64.to_be_bytes()); // section info
        put(&mut f, 0x7C, &4u32.to_be_bytes()); // app type
        put(&mut f, 0x80, &0x0004_0001_0000_0000u64.to_be_bytes());
        // Embedded ELF header: 64-bit big-endian PowerPC, 1 program header.
        put(&mut f, 0x90, b"\x7FELF\x02\x02\x01\x66");
        put(&mut f, 0x90 + 16, &2u16.to_be_bytes());
        put(&mut f, 0x90 + 18, &21u16.to_be_bytes());
        put(&mut f, 0x90 + 32, &0x40u64.to_be_bytes());
        put(&mut f, 0x90 + 54, &0x38u16.to_be_bytes());
        put(&mut f, 0x90 + 56, &1u16.to_be_bytes());
        put(&mut f, 0xD0, &1u32.to_be_bytes()); // LOAD
        // Section info for it.
        put(&mut f, 0x200, &0x1000u64.to_be_bytes());
        put(&mut f, 0x208, &0x5000u64.to_be_bytes());
        put(&mut f, 0x210, &2u32.to_be_bytes());
        put(&mut f, 0x21C, &1u32.to_be_bytes());
        let p = detect(&mut reader(&f), f.len() as u64).unwrap();
        assert_eq!(p.format, "SELF");
        assert!(
            p.summary.starts_with("PS3 SELF executable"),
            "{}",
            p.summary
        );
        assert_eq!(p.nodes[0].children[3].value, "1 (SELF)");
        let app = find(&p.nodes, "App info").unwrap();
        assert_eq!(app.children[2].value, "4 (Application (EBOOT / SPRX))");
        assert_eq!(app.children[3].value, "4.01 (0x4000100000000)");
        assert!(find(&p.nodes, "ELF header (embedded)").is_some());
        let ph = find(&p.nodes, "Program headers").unwrap();
        assert_eq!(ph.children[0].offset, 0xD0);
        let si = find(&p.nodes, "Section info").unwrap();
        assert_eq!(si.children[0].name, "[0] 0x1000  compressed  encrypted");
        assert_eq!(si.children[0].data, Some((0x1000, 0x5000)));
    }

    #[test]
    fn user_template() {
        let def = parse_definition(EXAMPLE_TEMPLATE).unwrap();
        assert_eq!(def.structs.len(), 2);
        let mut f = b"TEST".to_vec();
        f.extend(3u32.to_be_bytes());
        f.extend(2u32.to_be_bytes());
        for i in 0..2u32 {
            f.extend((0xAB00 + i).to_be_bytes());
            f.extend((i * 16).to_be_bytes());
            f.extend(8u32.to_be_bytes());
            f.extend(1.5f32.to_be_bytes());
        }
        f.extend([0xFF; 4]);
        let p = apply(&def, "example", &mut reader(&f), f.len() as u64, 0).unwrap();
        let root = &p.nodes[0];
        assert_eq!(root.size, 12 + 32);
        assert_eq!(root.children[0].value, "\"TEST\"");
        assert_eq!(root.children[2].value, "2");
        let entries = &root.children[3];
        assert_eq!(entries.name, "entries  Entry[2]");
        assert_eq!(entries.children.len(), 2);
        let second = &entries.children[1];
        assert_eq!(second.offset, 28);
        assert_eq!(second.children[0].value, "0x0000AB01");
        assert_eq!(second.children[1].value, "16 (0x10)");
        assert_eq!(second.children[3].value, "1.5");

        // Little-endian override, signed numbers, strings, byte arrays.
        let def = parse_definition("struct A { i16le x; string s; u8 raw[3]; u32be n; } # comment")
            .unwrap();
        let f = [0xFE, 0xFF, b'h', b'i', 0, 1, 2, 3, 0, 0, 0, 7];
        let p = apply(&def, "a", &mut reader(&f), f.len() as u64, 0).unwrap();
        let c = &p.nodes[0].children;
        assert_eq!(c[0].value, "-2");
        assert_eq!((c[1].value.as_str(), c[1].size), ("\"hi\"", 3));
        assert_eq!(c[2].value, "01 02 03");
        assert_eq!(c[3].value, "7");
    }

    #[test]
    fn template_errors() {
        assert!(
            parse_definition("struct A { u32 x }")
                .err()
                .unwrap()
                .contains("line 1")
        );
        assert!(
            parse_definition("struct A { foo x; }")
                .err()
                .unwrap()
                .contains("unknown type")
        );
        assert!(parse_definition("").is_err());
        let def = parse_definition("struct A { u8 x[n]; }").unwrap();
        let f = [0u8; 4];
        assert!(
            apply(&def, "a", &mut reader(&f), 4, 0)
                .err()
                .unwrap()
                .contains("no earlier field")
        );
        // A struct inside itself stops instead of running forever.
        let def = parse_definition("struct A { u8 x; A again; }").unwrap();
        let f = [0u8; 64];
        assert!(apply(&def, "a", &mut reader(&f), 64, 0).is_err());
    }

    #[test]
    fn times() {
        assert_eq!(unix_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(unix_time(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }
}
