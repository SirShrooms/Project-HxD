//! ELF template: decodes an ELF file's headers into named fields.
//! GPUI-free so it can be unit tested on its own.
//!
//! An ELF file starts with a fixed header, which points to two tables:
//! - program headers: how the file is loaded into memory ("segments")
//! - section headers: the named parts of the file (.text = code, .data, ...)
//!
//! Works for 32- and 64-bit, big- and little-endian files (PS3 EBOOTs are
//! 64-bit big-endian PowerPC).

/// One named value inside a header.
pub struct Field {
    pub name: &'static str,
    pub offset: u64,
    pub size: u64,
    pub value: String,
}

/// A header (or table entry) made of fields.
pub struct Group {
    pub title: String,
    pub offset: u64,
    pub size: u64,
    pub fields: Vec<Field>,
    /// Where the data this entry describes lives (segment/section contents).
    pub data: Option<(u64, u64)>,
    /// Memory address the data is loaded at (0 if none).
    pub addr: u64,
    /// Program headers: the segment type (1 = LOAD, ...) and permission flags
    /// (1 = executable, 2 = writable, 4 = readable). 0 for everything else.
    pub kind: u64,
    pub flags: u64,
}

pub struct Elf {
    pub summary: String,
    pub header: Group,
    pub program_headers: Vec<Group>,
    pub sections: Vec<Group>,
    /// (offset, size) of the program header table and section header table.
    pub ph_table: (u64, u64),
    pub sh_table: (u64, u64),
}

const MAX_ENTRIES: u64 = 4096; // ignore absurd counts in damaged files

/// Parse an ELF file. `read(offset, count)` returns up to `count` bytes.
/// Returns None if the data doesn't start with the ELF signature.
pub fn parse(read: &mut dyn FnMut(u64, usize) -> Vec<u8>, len: u64) -> Option<Elf> {
    let ident = read(0, 64);
    if ident.len() < 52 || &ident[0..4] != b"\x7FELF" {
        return None;
    }
    let is_64 = ident[4] == 2;
    let be = ident[5] == 2;
    let d = Decoder { be };

    // Field layout: (name, offset32, size32, offset64, size64, formatter)
    type Fmt = fn(u64) -> String;
    #[rustfmt::skip]
    let layout: [(&'static str, u64, u64, u64, u64, Fmt); 19] = [
        ("Magic",          0, 4,  0, 4, |_| "7F 45 4C 46 (\\x7FELF)".into()),
        ("Class",          4, 1,  4, 1, |v| named(v, &[(1, "ELF32"), (2, "ELF64")])),
        ("Byte order",     5, 1,  5, 1, |v| named(v, &[(1, "little-endian"), (2, "big-endian")])),
        ("Version",        6, 1,  6, 1, dec),
        ("OS / ABI",       7, 1,  7, 1, |v| named(v, &[(0, "System V"), (3, "Linux"), (9, "FreeBSD / PS4"), (0x66, "Cell OS Lv-2 (PS3)")])),
        ("ABI version",    8, 1,  8, 1, dec),
        ("Type",          16, 2, 16, 2, |v| named(v, TYPES)),
        ("Machine",       18, 2, 18, 2, |v| named(v, MACHINES)),
        ("ELF version",   20, 4, 20, 4, dec),
        ("Entry point",   24, 4, 24, 8, hex),
        ("Program headers offset", 28, 4, 32, 8, hex),
        ("Section headers offset", 32, 4, 40, 8, hex),
        ("Flags",         36, 4, 48, 4, hex),
        ("Header size",   40, 2, 52, 2, dec),
        ("Program header size", 42, 2, 54, 2, dec),
        ("Program header count", 44, 2, 56, 2, dec),
        ("Section header size", 46, 2, 58, 2, dec),
        ("Section header count", 48, 2, 60, 2, dec),
        ("Section names index", 50, 2, 62, 2, dec),
    ];
    let mut fields = Vec::new();
    let mut raw = std::collections::HashMap::new();
    for (name, o32, s32, o64, s64, fmt) in layout {
        let (off, size) = if is_64 { (o64, s64) } else { (o32, s32) };
        let v = d.uint(&ident, off, size)?;
        raw.insert(name, v);
        fields.push(Field {
            name,
            offset: off,
            size,
            value: fmt(v),
        });
    }
    let ehsize = if is_64 { 64 } else { 52 };
    let header = Group {
        title: "ELF header".into(),
        offset: 0,
        size: ehsize,
        fields,
        data: None,
        addr: 0,
        kind: 0,
        flags: 0,
    };

    // e.g. "64-bit, big-endian, PowerPC 64 / PS3 executable"
    let lookup = |v: u64, names: &[(u64, &'static str)]| {
        names.iter().find(|(n, _)| *n == v).map(|(_, s)| *s)
    };
    let summary = format!(
        "{}, {}, {} {}",
        if is_64 { "64-bit" } else { "32-bit" },
        if be { "big-endian" } else { "little-endian" },
        lookup(raw["Machine"], MACHINES).unwrap_or("unknown CPU"),
        lookup(raw["Type"], TYPES).unwrap_or("file"),
    );

    // ---- Program headers ----
    let phoff = raw["Program headers offset"];
    let phentsize = raw["Program header size"];
    let phnum = raw["Program header count"].min(MAX_ENTRIES);
    let mut program_headers = Vec::new();
    if phoff > 0 && phentsize > 0 && phoff < len {
        let table = read(phoff, (phnum * phentsize) as usize);
        #[rustfmt::skip]
        let ph_layout: [(&'static str, u64, u64, u64, u64, Fmt); 8] = [
            ("Type",             0, 4,  0, 4, p_type),
            ("Flags",           24, 4,  4, 4, rwx),
            ("Offset in file",   4, 4,  8, 8, hex),
            ("Virtual address",  8, 4, 16, 8, hex),
            ("Physical address",12, 4, 24, 8, hex),
            ("Size in file",    16, 4, 32, 8, hex_dec),
            ("Size in memory",  20, 4, 40, 8, hex_dec),
            ("Alignment",       28, 4, 48, 8, hex),
        ];
        for i in 0..phnum {
            let base = i * phentsize;
            let Some(entry) = table.get(base as usize..(base + phentsize) as usize) else {
                break;
            };
            let mut fields = Vec::new();
            let mut vals = Vec::new();
            for (name, o32, s32, o64, s64, fmt) in ph_layout {
                let (off, size) = if is_64 { (o64, s64) } else { (o32, s32) };
                let v = d.uint(entry, off, size).unwrap_or(0);
                vals.push(v);
                fields.push(Field {
                    name,
                    offset: phoff + base + off,
                    size,
                    value: fmt(v),
                });
            }
            let (ty, flags, file_off, vaddr, file_size) =
                (vals[0], vals[1], vals[2], vals[3], vals[5]);
            program_headers.push(Group {
                title: format!("[{i}] {}  {}", p_type(ty), rwx(flags)),
                offset: phoff + base,
                size: phentsize,
                fields,
                data: (file_size > 0).then_some((file_off, file_size)),
                addr: vaddr,
                kind: ty,
                flags,
            });
        }
    }

    // ---- Section headers ----
    let shoff = raw["Section headers offset"];
    let shentsize = raw["Section header size"];
    let shnum = raw["Section header count"].min(MAX_ENTRIES);
    let shstrndx = raw["Section names index"];
    let mut sections = Vec::new();
    if shoff > 0 && shentsize > 0 && shoff < len {
        let table = read(shoff, (shnum * shentsize) as usize);
        #[rustfmt::skip]
        let sh_layout: [(&'static str, u64, u64, u64, u64, Fmt); 10] = [
            ("Name offset",      0, 4,  0, 4, hex),
            ("Type",             4, 4,  4, 4, sh_type),
            ("Flags",            8, 4,  8, 8, sh_flags),
            ("Address",         12, 4, 16, 8, hex),
            ("Offset in file",  16, 4, 24, 8, hex),
            ("Size",            20, 4, 32, 8, hex_dec),
            ("Link",            24, 4, 40, 4, dec),
            ("Info",            28, 4, 44, 4, dec),
            ("Alignment",       32, 4, 48, 8, hex),
            ("Entry size",      36, 4, 56, 8, dec),
        ];
        let mut entries = Vec::new();
        for i in 0..shnum {
            let base = i * shentsize;
            let Some(entry) = table.get(base as usize..(base + shentsize) as usize) else {
                break;
            };
            let vals: Vec<u64> = sh_layout
                .iter()
                .map(|&(_, o32, s32, o64, s64, _)| {
                    let (off, size) = if is_64 { (o64, s64) } else { (o32, s32) };
                    d.uint(entry, off, size).unwrap_or(0)
                })
                .collect();
            entries.push((base, vals));
        }
        // Section names live in the string table section named by e_shstrndx.
        let names: Vec<u8> = entries
            .get(shstrndx as usize)
            .map(|(_, v)| read(v[4], v[5].min(1 << 20) as usize))
            .unwrap_or_default();
        let name_at = |off: u64| -> String {
            let start = off as usize;
            names
                .get(start..)
                .and_then(|rest| rest.split(|&b| b == 0).next())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "(no name)".into())
        };
        for (i, (base, vals)) in entries.into_iter().enumerate() {
            let fields = sh_layout
                .iter()
                .zip(&vals)
                .map(|(&(name, o32, s32, o64, s64, fmt), &v)| {
                    let (off, size) = if is_64 { (o64, s64) } else { (o32, s32) };
                    Field {
                        name,
                        offset: shoff + base + off,
                        size,
                        value: fmt(v),
                    }
                })
                .collect();
            let (ty, addr, file_off, size) = (vals[1], vals[3], vals[4], vals[5]);
            sections.push(Group {
                title: format!("[{i}] {}", name_at(vals[0])),
                offset: shoff + base,
                size: shentsize,
                fields,
                // NOBITS sections (.bss) take up no space in the file.
                data: (size > 0 && ty != 8).then_some((file_off, size)),
                addr,
                kind: 0,
                flags: 0,
            });
        }
    }

    Some(Elf {
        summary,
        header,
        program_headers,
        ph_table: (phoff, phnum * phentsize),
        sh_table: (shoff, shnum * shentsize),
        sections,
    })
}

const TYPES: &[(u64, &str)] = &[
    (0, "none"),
    (1, "relocatable"),
    (2, "executable"),
    (3, "shared object"),
    (4, "core dump"),
    (0xFE00, "PS4 executable"),
    (0xFE04, "PS4 relocatable executable"),
    (0xFE0C, "PS4 stub library"),
    (0xFE10, "PS4 executable"),
    (0xFE18, "PS4 PRX module"),
    (0xFFA4, "PS3 PRX module"),
];

const MACHINES: &[(u64, &str)] = &[
    (3, "x86"),
    (20, "PowerPC"),
    (21, "PowerPC 64 / PS3"),
    (23, "Cell SPU"),
    (40, "ARM"),
    (62, "x86-64"),
    (183, "AArch64"),
    (243, "RISC-V"),
];

struct Decoder {
    be: bool,
}

impl Decoder {
    fn uint(&self, bytes: &[u8], off: u64, size: u64) -> Option<u64> {
        let b = bytes.get(off as usize..(off + size) as usize)?;
        let fold = |acc: u64, &x: &u8| (acc << 8) | x as u64;
        Some(if self.be {
            b.iter().fold(0, fold)
        } else {
            b.iter().rev().fold(0, fold)
        })
    }
}

fn dec(v: u64) -> String {
    v.to_string()
}

fn hex(v: u64) -> String {
    format!("0x{v:X}")
}

fn hex_dec(v: u64) -> String {
    format!("0x{v:X} ({v})")
}

fn named(v: u64, names: &[(u64, &str)]) -> String {
    match names.iter().find(|(n, _)| *n == v) {
        Some((_, name)) => format!("{v} ({name})"),
        None => format!("{v} (0x{v:X})"),
    }
}

fn p_type(v: u64) -> String {
    match v {
        0 => "NULL".into(),
        1 => "LOAD".into(),
        2 => "DYNAMIC".into(),
        3 => "INTERP".into(),
        4 => "NOTE".into(),
        6 => "PHDR".into(),
        7 => "TLS".into(),
        0x6474_E550 => "GNU_EH_FRAME".into(),
        0x6474_E551 => "GNU_STACK".into(),
        0x6474_E552 => "GNU_RELRO".into(),
        0x6000_0001 => "SCE_PROC_PARAM".into(), // PS3
        0x6000_0002 => "SCE_PRX_PARAM".into(),  // PS3
        _ => format!("0x{v:X}"),
    }
}

fn sh_type(v: u64) -> String {
    let name = match v {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        _ => return format!("0x{v:X}"),
    };
    name.into()
}

/// Segment permissions: R = readable, W = writable, X = executable (code).
fn rwx(v: u64) -> String {
    format!(
        "{}{}{}",
        if v & 4 != 0 { 'R' } else { '-' },
        if v & 2 != 0 { 'W' } else { '-' },
        if v & 1 != 0 { 'X' } else { '-' }
    )
}

/// Section flags: W = writable, A = loaded into memory, X = executable.
fn sh_flags(v: u64) -> String {
    let s: String = [(1, 'W'), (2, 'A'), (4, 'X')]
        .iter()
        .filter(|(bit, _)| v & bit != 0)
        .map(|(_, c)| *c)
        .collect();
    if s.is_empty() { "-".into() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny 64-bit big-endian ELF: header, 1 program header, 3 sections
    /// (null, .text, .shstrtab).
    fn sample_elf64_be() -> Vec<u8> {
        let mut f = vec![0u8; 0x200];
        let put = |f: &mut Vec<u8>, off: usize, bytes: &[u8]| {
            f[off..off + bytes.len()].copy_from_slice(bytes)
        };
        put(&mut f, 0, b"\x7FELF");
        f[4] = 2; // 64-bit
        f[5] = 2; // big-endian
        f[6] = 1;
        f[7] = 0x66; // PS3
        put(&mut f, 16, &2u16.to_be_bytes()); // executable
        put(&mut f, 18, &21u16.to_be_bytes()); // PPC64
        put(&mut f, 24, &0x10200u64.to_be_bytes()); // entry
        put(&mut f, 32, &0x40u64.to_be_bytes()); // phoff
        put(&mut f, 40, &0x100u64.to_be_bytes()); // shoff
        put(&mut f, 52, &64u16.to_be_bytes());
        put(&mut f, 54, &56u16.to_be_bytes()); // phentsize
        put(&mut f, 56, &1u16.to_be_bytes()); // phnum
        put(&mut f, 58, &64u16.to_be_bytes()); // shentsize
        put(&mut f, 60, &3u16.to_be_bytes()); // shnum
        put(&mut f, 62, &2u16.to_be_bytes()); // shstrndx
        // program header 0: LOAD R-X, file 0x180..0x1A0
        put(&mut f, 0x40, &1u32.to_be_bytes());
        put(&mut f, 0x44, &5u32.to_be_bytes());
        put(&mut f, 0x48, &0x180u64.to_be_bytes());
        put(&mut f, 0x60, &0x20u64.to_be_bytes());
        // section 1: .text (name offset 1), PROGBITS, AX, at 0x180 size 0x20
        let s1 = 0x100 + 64;
        put(&mut f, s1, &1u32.to_be_bytes());
        put(&mut f, s1 + 4, &1u32.to_be_bytes());
        put(&mut f, s1 + 8, &6u64.to_be_bytes());
        put(&mut f, s1 + 24, &0x180u64.to_be_bytes());
        put(&mut f, s1 + 32, &0x20u64.to_be_bytes());
        // section 2: .shstrtab (name offset 7), STRTAB, at 0x1C0
        let s2 = 0x100 + 128;
        put(&mut f, s2, &7u32.to_be_bytes());
        put(&mut f, s2 + 4, &3u32.to_be_bytes());
        put(&mut f, s2 + 24, &0x1C0u64.to_be_bytes());
        put(&mut f, s2 + 32, &17u64.to_be_bytes());
        put(&mut f, 0x1C0, b"\0.text\0.shstrtab\0");
        f
    }

    fn parse_bytes(data: &[u8]) -> Option<Elf> {
        let mut read = |off: u64, n: usize| {
            let start = (off as usize).min(data.len());
            data[start..(start + n).min(data.len())].to_vec()
        };
        parse(&mut read, data.len() as u64)
    }

    #[test]
    fn parses_ps3_style_elf() {
        let elf = parse_bytes(&sample_elf64_be()).unwrap();
        assert_eq!(
            elf.summary,
            "64-bit, big-endian, PowerPC 64 / PS3 executable"
        );
        let field = |name: &str| {
            elf.header
                .fields
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .value
                .clone()
        };
        assert_eq!(field("Machine"), "21 (PowerPC 64 / PS3)");
        assert_eq!(field("OS / ABI"), "102 (Cell OS Lv-2 (PS3))");
        assert_eq!(field("Entry point"), "0x10200");

        assert_eq!(elf.program_headers.len(), 1);
        assert_eq!(elf.program_headers[0].title, "[0] LOAD  R-X");
        assert_eq!(elf.program_headers[0].data, Some((0x180, 0x20)));

        assert_eq!(elf.sections.len(), 3);
        assert_eq!(elf.sections[1].title, "[1] .text");
        assert_eq!(elf.sections[1].fields[2].value, "AX");
        assert_eq!(elf.sections[2].title, "[2] .shstrtab");
        assert_eq!(elf.sections[1].fields[4].offset, 0x100 + 64 + 24); // where sh_offset sits
        assert_eq!(elf.ph_table, (0x40, 56));
    }

    #[test]
    fn little_endian_32_bit() {
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7FELF");
        f[4] = 1; // 32-bit
        f[5] = 1; // little-endian
        f[18..20].copy_from_slice(&3u16.to_le_bytes()); // x86
        f[24..28].copy_from_slice(&0x8048000u32.to_le_bytes());
        let elf = parse_bytes(&f).unwrap();
        assert!(elf.summary.starts_with("32-bit, little-endian"));
        assert_eq!(elf.header.fields[9].value, "0x8048000");
        assert!(elf.program_headers.is_empty() && elf.sections.is_empty());
    }

    #[test]
    fn not_elf() {
        assert!(parse_bytes(b"MZ\x90\x00 this is a Windows exe").is_none());
    }
}
