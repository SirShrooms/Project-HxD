//! PowerPC disassembler for the PS3's PPU (64-bit PowerPC, big-endian).
//! GPUI-free so it can be unit tested on its own.
//!
//! Every instruction is one 32-bit word. The top 6 bits are the "primary
//! opcode"; many instructions then use further bits (an "extended opcode")
//! to say exactly which operation it is. Fields are numbered from the left
//! in IBM's manuals; here they're pulled out with shifts and masks.
//!
//! Common instructions are shown with their usual shorthand names, the way
//! assemblers and debuggers print them: `li r3, 0` rather than
//! `addi r3, r0, 0`, `mr r9, r3` rather than `or r9, r3, r3`, `blr`, etc.
//! Anything not covered here is shown as `.long 0x...`.

pub struct Insn {
    pub mnemonic: String,
    pub operands: String,
    /// For branches: the address they jump to (to make it clickable).
    pub target: Option<u64>,
}

fn insn(mnemonic: impl Into<String>, operands: impl Into<String>) -> Insn {
    Insn {
        mnemonic: mnemonic.into(),
        operands: operands.into(),
        target: None,
    }
}

fn r(n: u32) -> String {
    format!("r{n}")
}

fn f(n: u32) -> String {
    format!("f{n}")
}

/// Signed hex, e.g. 0x10 or -0x80.
fn shex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:X}", -v)
    } else {
        format!("0x{v:X}")
    }
}

/// `offset(rA)` as used by loads and stores.
fn mem(d: i64, ra: u32) -> String {
    format!("{}({})", shex(d), r(ra))
}

/// Decode one instruction word found at address `addr`.
pub fn decode(w: u32, addr: u64) -> Insn {
    let op = w >> 26;
    let rd = (w >> 21) & 31; // also rS, frD, BO, TO
    let ra = (w >> 16) & 31; // also BI
    let rb = (w >> 11) & 31;
    let simm = (w & 0xFFFF) as i16 as i64;
    let uimm = w & 0xFFFF;
    let rc = if w & 1 != 0 { "." } else { "" };

    let unknown = || insn(".long", format!("0x{w:08X}"));

    match op {
        2 => insn("tdi", format!("{rd}, {}, {simm}", r(ra))),
        3 => insn("twi", format!("{rd}, {}, {simm}", r(ra))),
        4 => insn(".long", format!("0x{w:08X}  ; vector (AltiVec)")),
        7 => insn("mulli", format!("{}, {}, {simm}", r(rd), r(ra))),
        8 => insn("subfic", format!("{}, {}, {simm}", r(rd), r(ra))),
        10 | 11 => {
            // Compare immediate: cmpwi/cmpdi (signed), cmplwi/cmpldi (unsigned)
            let crf = rd >> 2;
            let wide = rd & 1 != 0;
            let name = match (op, wide) {
                (10, false) => "cmplwi",
                (10, true) => "cmpldi",
                (_, false) => "cmpwi",
                (_, true) => "cmpdi",
            };
            let value = if op == 10 {
                format!("0x{uimm:X}")
            } else {
                simm.to_string()
            };
            let cr = if crf != 0 {
                format!("cr{crf}, ")
            } else {
                String::new()
            };
            insn(name, format!("{cr}{}, {value}", r(ra)))
        }
        12 => insn("addic", format!("{}, {}, {simm}", r(rd), r(ra))),
        13 => insn("addic.", format!("{}, {}, {simm}", r(rd), r(ra))),
        14 => {
            if ra == 0 {
                insn("li", format!("{}, {simm}", r(rd)))
            } else {
                insn("addi", format!("{}, {}, {}", r(rd), r(ra), shex(simm)))
            }
        }
        15 => {
            if ra == 0 {
                insn("lis", format!("{}, 0x{uimm:X}", r(rd)))
            } else {
                insn("addis", format!("{}, {}, 0x{uimm:X}", r(rd), r(ra)))
            }
        }
        16 => {
            // Conditional branch
            let bd = (w & 0xFFFC) as i16 as i64;
            let absolute = w & 2 != 0;
            let target = if absolute {
                bd as u64
            } else {
                addr.wrapping_add(bd as u64)
            };
            let mut i = cond_branch(rd, ra, w & 1 != 0, absolute, "", format!("0x{target:X}"));
            i.target = Some(target);
            i
        }
        17 => insn("sc", ""),
        18 => {
            // Unconditional branch: 24-bit word offset
            let li = (((w & 0x03FF_FFFC) << 6) as i32 >> 6) as i64;
            let absolute = w & 2 != 0;
            let target = if absolute {
                li as u64
            } else {
                addr.wrapping_add(li as u64)
            };
            let name = format!(
                "b{}{}",
                if w & 1 != 0 { "l" } else { "" },
                if absolute { "a" } else { "" }
            );
            Insn {
                mnemonic: name,
                operands: format!("0x{target:X}"),
                target: Some(target),
            }
        }
        19 => match (w >> 1) & 0x3FF {
            16 => cond_branch(rd, ra, w & 1 != 0, false, "lr", String::new()),
            528 => cond_branch(rd, ra, w & 1 != 0, false, "ctr", String::new()),
            0 => insn("mcrf", format!("cr{}, cr{}", rd >> 2, ra >> 2)),
            150 => insn("isync", ""),
            193 if rd == ra && ra == rb => insn("crclr", format!("{rd}")),
            289 if rd == ra && ra == rb => insn("crset", format!("{rd}")),
            449 if ra == rb => insn("crmove", format!("{rd}, {ra}")),
            33 if ra == rb => insn("crnot", format!("{rd}, {ra}")),
            x => match x {
                33 => insn("crnor", format!("{rd}, {ra}, {rb}")),
                129 => insn("crandc", format!("{rd}, {ra}, {rb}")),
                193 => insn("crxor", format!("{rd}, {ra}, {rb}")),
                225 => insn("crnand", format!("{rd}, {ra}, {rb}")),
                257 => insn("crand", format!("{rd}, {ra}, {rb}")),
                289 => insn("creqv", format!("{rd}, {ra}, {rb}")),
                417 => insn("crorc", format!("{rd}, {ra}, {rb}")),
                449 => insn("cror", format!("{rd}, {ra}, {rb}")),
                _ => unknown(),
            },
        },
        20 | 21 | 23 => {
            // 32-bit rotate and mask
            let (sh, mb, me) = (rb, (w >> 6) & 31, (w >> 1) & 31);
            let (rs, ra_) = (r(rd), r(ra));
            match op {
                20 => insn(
                    format!("rlwimi{rc}"),
                    format!("{ra_}, {rs}, {sh}, {mb}, {me}"),
                ),
                23 if mb == 0 && me == 31 => {
                    insn(format!("rotlw{rc}"), format!("{ra_}, {rs}, {}", r(rb)))
                }
                23 => insn(
                    format!("rlwnm{rc}"),
                    format!("{ra_}, {rs}, {}, {mb}, {me}", r(rb)),
                ),
                _ if mb == 0 && me == 31 - sh => {
                    insn(format!("slwi{rc}"), format!("{ra_}, {rs}, {sh}"))
                }
                _ if me == 31 && sh != 0 && sh + mb == 32 => {
                    insn(format!("srwi{rc}"), format!("{ra_}, {rs}, {mb}"))
                }
                _ if sh == 0 && me == 31 => {
                    insn(format!("clrlwi{rc}"), format!("{ra_}, {rs}, {mb}"))
                }
                _ if mb == 0 && me == 31 => {
                    insn(format!("rotlwi{rc}"), format!("{ra_}, {rs}, {sh}"))
                }
                _ => insn(
                    format!("rlwinm{rc}"),
                    format!("{ra_}, {rs}, {sh}, {mb}, {me}"),
                ),
            }
        }
        24 if w == 0x6000_0000 => insn("nop", ""),
        24 => insn("ori", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        25 => insn("oris", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        26 => insn("xori", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        27 => insn("xoris", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        28 => insn("andi.", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        29 => insn("andis.", format!("{}, {}, 0x{uimm:X}", r(ra), r(rd))),
        30 => rotate64(w, rd, ra, rc),
        31 => op31(w, rd, ra, rb, rc).unwrap_or_else(unknown),
        32..=55 => {
            const NAMES: [&str; 24] = [
                "lwz", "lwzu", "lbz", "lbzu", "stw", "stwu", "stb", "stbu", "lhz", "lhzu", "lha",
                "lhau", "sth", "sthu", "lmw", "stmw", "lfs", "lfsu", "lfd", "lfdu", "stfs",
                "stfsu", "stfd", "stfdu",
            ];
            let reg = if op >= 48 { f(rd) } else { r(rd) };
            insn(
                NAMES[(op - 32) as usize],
                format!("{reg}, {}", mem(simm, ra)),
            )
        }
        58 | 62 => {
            // 64-bit loads/stores with a 4-byte-aligned offset
            let ds = (w & 0xFFFC) as i16 as i64;
            let name = match (op, w & 3) {
                (58, 0) => "ld",
                (58, 1) => "ldu",
                (58, 2) => "lwa",
                (62, 0) => "std",
                (62, 1) => "stdu",
                _ => return unknown(),
            };
            insn(name, format!("{}, {}", r(rd), mem(ds, ra)))
        }
        59 | 63 => float_op(w, op, rd, ra, rb, rc).unwrap_or_else(unknown),
        _ => unknown(),
    }
}

/// Conditional branches, shown with their usual names: beq, bne, blt, bdnz,
/// blr, beqlr, bctr, ... `to` is "" (relative/absolute), "lr" or "ctr".
fn cond_branch(bo: u32, bi: u32, link: bool, absolute: bool, to: &str, target: String) -> Insn {
    let suffix = format!(
        "{to}{}{}",
        if link { "l" } else { "" },
        if absolute { "a" } else { "" }
    );
    let cr = bi / 4;
    let cr_prefix = if cr != 0 {
        format!("cr{cr}")
    } else {
        String::new()
    };
    let join = |a: String, b: String| match (a.is_empty(), b.is_empty()) {
        (true, _) => b,
        (_, true) => a,
        _ => format!("{a}, {b}"),
    };
    // BO says how to test: always, if the condition bit is true/false, or
    // decrement the count register and test it (bdnz = loop).
    let base = match bo & 0b11110 {
        0b10100 => return insn(format!("b{suffix}"), target),
        0b01100 => ["blt", "bgt", "beq", "bso"][(bi % 4) as usize],
        0b00100 => ["bge", "ble", "bne", "bns"][(bi % 4) as usize],
        0b10000 => return insn(format!("bdnz{suffix}"), target),
        0b10010 => return insn(format!("bdz{suffix}"), target),
        _ => return insn(format!("bc{suffix}"), join(format!("{bo}, {bi}"), target)),
    };
    insn(format!("{base}{suffix}"), join(cr_prefix, target))
}

/// Opcode 30: 64-bit rotates (rldicl, rldicr, ...), with sldi/srdi/clrldi names.
fn rotate64(w: u32, rs: u32, ra: u32, rc: &str) -> Insn {
    let sh = ((w >> 11) & 31) | (((w >> 1) & 1) << 5);
    let mb = ((w >> 6) & 31) | (((w >> 5) & 1) << 5); // also "me" for rldicr
    let (a, s) = (r(ra), r(rs));
    match (w >> 2) & 7 {
        0 if sh == 0 => insn(format!("clrldi{rc}"), format!("{a}, {s}, {mb}")),
        0 if mb == 0 => insn(format!("rotldi{rc}"), format!("{a}, {s}, {sh}")),
        0 if sh + mb == 64 => insn(format!("srdi{rc}"), format!("{a}, {s}, {mb}")),
        0 => insn(format!("rldicl{rc}"), format!("{a}, {s}, {sh}, {mb}")),
        1 if mb == 63 - sh => insn(format!("sldi{rc}"), format!("{a}, {s}, {sh}")),
        1 => insn(format!("rldicr{rc}"), format!("{a}, {s}, {sh}, {mb}")),
        2 => insn(format!("rldic{rc}"), format!("{a}, {s}, {sh}, {mb}")),
        3 => insn(format!("rldimi{rc}"), format!("{a}, {s}, {sh}, {mb}")),
        _ => insn(".long", format!("0x{w:08X}")),
    }
}

/// Opcode 31: register-register operations, indexed loads/stores, SPR moves.
fn op31(w: u32, rd: u32, ra: u32, rb: u32, rc: &str) -> Option<Insn> {
    let (d, a, b) = (r(rd), r(ra), r(rb));
    let xo = (w >> 1) & 0x3FF;
    // Three-register forms in IBM order (rD, rA, rB) and logical order (rA, rS, rB).
    let arith = |name: &str| insn(format!("{name}{rc}"), format!("{d}, {a}, {b}"));
    let logic = |name: &str| insn(format!("{name}{rc}"), format!("{a}, {d}, {b}"));
    let index = |name: &str| insn(name, format!("{d}, {a}, {b}"));
    let findex = |name: &str| insn(name, format!("{}, {a}, {b}", f(rd)));
    let spr = ((w >> 16) & 31) | (((w >> 11) & 31) << 5);
    let spr_name = match spr {
        1 => Some("xer"),
        8 => Some("lr"),
        9 => Some("ctr"),
        _ => None,
    };
    let cmp = |signed: bool| {
        let crf = rd >> 2;
        let wide = rd & 1 != 0;
        let name = match (signed, wide) {
            (true, false) => "cmpw",
            (true, true) => "cmpd",
            (false, false) => "cmplw",
            (false, true) => "cmpld",
        };
        let cr = if crf != 0 {
            format!("cr{crf}, ")
        } else {
            String::new()
        };
        insn(name, format!("{cr}{a}, {b}"))
    };

    Some(match xo {
        0 => cmp(true),
        32 => cmp(false),
        4 if rd == 31 => insn("trap", ""),
        4 => insn("tw", format!("{rd}, {a}, {b}")),
        68 => insn("td", format!("{rd}, {a}, {b}")),
        19 => insn("mfcr", d),
        20 => index("lwarx"),
        21 => index("ldx"),
        23 => index("lwzx"),
        24 => logic("slw"),
        26 => insn(format!("cntlzw{rc}"), format!("{a}, {d}")),
        27 => logic("sld"),
        28 => logic("and"),
        53 => index("ldux"),
        54 => insn("dcbst", format!("{a}, {b}")),
        55 => index("lwzux"),
        58 => insn(format!("cntlzd{rc}"), format!("{a}, {d}")),
        60 => logic("andc"),
        83 => insn("mfmsr", d),
        84 => index("ldarx"),
        86 => insn("dcbf", format!("{a}, {b}")),
        87 => index("lbzx"),
        119 => index("lbzux"),
        124 if rd == rb => insn(format!("not{rc}"), format!("{a}, {d}")),
        124 => logic("nor"),
        144 => insn("mtcrf", format!("0x{:X}, {d}", (w >> 12) & 0xFF)),
        149 => index("stdx"),
        150 => index("stwcx."),
        151 => index("stwx"),
        181 => index("stdux"),
        183 => index("stwux"),
        214 => index("stdcx."),
        215 => index("stbx"),
        247 => index("stbux"),
        279 => index("lhzx"),
        284 => logic("eqv"),
        311 => index("lhzux"),
        316 => logic("xor"),
        339 => match spr_name {
            Some(n) => insn(format!("mf{n}"), d),
            None => insn("mfspr", format!("{d}, {spr}")),
        },
        343 => index("lhax"),
        371 => insn("mftb", d),
        407 => index("sthx"),
        412 => logic("orc"),
        439 => index("sthux"),
        444 if rd == rb => insn(format!("mr{rc}"), format!("{a}, {d}")),
        444 => logic("or"),
        467 => match spr_name {
            Some(n) => insn(format!("mt{n}"), d),
            None => insn("mtspr", format!("{spr}, {d}")),
        },
        476 => logic("nand"),
        534 => index("lwbrx"),
        535 => findex("lfsx"),
        536 => logic("srw"),
        539 => logic("srd"),
        567 => findex("lfsux"),
        598 => insn("sync", ""),
        599 => findex("lfdx"),
        631 => findex("lfdux"),
        662 => index("stwbrx"),
        663 => findex("stfsx"),
        695 => findex("stfsux"),
        727 => findex("stfdx"),
        759 => findex("stfdux"),
        790 => index("lhbrx"),
        792 => logic("sraw"),
        794 => logic("srad"),
        824 => insn(format!("srawi{rc}"), format!("{a}, {d}, {rb}")),
        854 => insn("eieio", ""),
        918 => index("sthbrx"),
        922 => insn(format!("extsh{rc}"), format!("{a}, {d}")),
        954 => insn(format!("extsb{rc}"), format!("{a}, {d}")),
        982 => insn("icbi", format!("{a}, {b}")),
        986 => insn(format!("extsw{rc}"), format!("{a}, {d}")),
        1014 => insn("dcbz", format!("{a}, {b}")),
        _ => {
            // sradi uses a 9-bit extended opcode with a 6-bit shift
            if (w >> 2) & 0x1FF == 413 {
                let sh = rb | (((w >> 1) & 1) << 5);
                return Some(insn(format!("sradi{rc}"), format!("{a}, {d}, {sh}")));
            }
            // Arithmetic: 9-bit extended opcode; bit 21 (OE) adds an "o" suffix.
            let oe = if (w >> 10) & 1 != 0 { "o" } else { "" };
            let name = match (w >> 1) & 0x1FF {
                8 => "subfc",
                10 => "addc",
                11 => "mulhwu",
                40 => "subf",
                73 => "mulhd",
                75 => "mulhw",
                104 => {
                    return Some(insn(format!("neg{oe}{rc}"), format!("{d}, {a}")));
                }
                136 => "subfe",
                138 => "adde",
                200 => return Some(insn(format!("subfze{oe}{rc}"), format!("{d}, {a}"))),
                202 => return Some(insn(format!("addze{oe}{rc}"), format!("{d}, {a}"))),
                233 => "mulld",
                235 => "mullw",
                266 => "add",
                457 => "divdu",
                459 => "divwu",
                489 => "divd",
                491 => "divw",
                _ => return None,
            };
            arith(&format!("{name}{oe}"))
        }
    })
}

/// Opcodes 59 (single precision) and 63 (double precision) floating point.
fn float_op(w: u32, op: u32, rd: u32, ra: u32, rb: u32, rc: &str) -> Option<Insn> {
    let rcc = (w >> 6) & 31;
    let s = if op == 59 { "s" } else { "" };
    let (d, a, b, c) = (f(rd), f(ra), f(rb), f(rcc));
    // X-form (opcode 63 only): compares, moves, conversions
    if op == 63 {
        let x = match (w >> 1) & 0x3FF {
            0 => Some(insn("fcmpu", format!("cr{}, {a}, {b}", rd >> 2))),
            32 => Some(insn("fcmpo", format!("cr{}, {a}, {b}", rd >> 2))),
            12 => Some(insn(format!("frsp{rc}"), format!("{d}, {b}"))),
            14 => Some(insn(format!("fctiw{rc}"), format!("{d}, {b}"))),
            15 => Some(insn(format!("fctiwz{rc}"), format!("{d}, {b}"))),
            40 => Some(insn(format!("fneg{rc}"), format!("{d}, {b}"))),
            72 => Some(insn(format!("fmr{rc}"), format!("{d}, {b}"))),
            136 => Some(insn(format!("fnabs{rc}"), format!("{d}, {b}"))),
            264 => Some(insn(format!("fabs{rc}"), format!("{d}, {b}"))),
            583 => Some(insn(format!("mffs{rc}"), d.clone())),
            711 => Some(insn(
                format!("mtfsf{rc}"),
                format!("0x{:X}, {b}", (w >> 17) & 0xFF),
            )),
            814 => Some(insn(format!("fctid{rc}"), format!("{d}, {b}"))),
            815 => Some(insn(format!("fctidz{rc}"), format!("{d}, {b}"))),
            846 => Some(insn(format!("fcfid{rc}"), format!("{d}, {b}"))),
            _ => None,
        };
        if x.is_some() {
            return x;
        }
    }
    // A-form: arithmetic with up to three source registers
    Some(match (w >> 1) & 31 {
        18 => insn(format!("fdiv{s}{rc}"), format!("{d}, {a}, {b}")),
        20 => insn(format!("fsub{s}{rc}"), format!("{d}, {a}, {b}")),
        21 => insn(format!("fadd{s}{rc}"), format!("{d}, {a}, {b}")),
        22 => insn(format!("fsqrt{s}{rc}"), format!("{d}, {b}")),
        23 if op == 63 => insn(format!("fsel{rc}"), format!("{d}, {a}, {c}, {b}")),
        24 => insn(format!("fres{rc}"), format!("{d}, {b}")),
        25 => insn(format!("fmul{s}{rc}"), format!("{d}, {a}, {c}")),
        26 if op == 63 => insn(format!("frsqrte{rc}"), format!("{d}, {b}")),
        28 => insn(format!("fmsub{s}{rc}"), format!("{d}, {a}, {c}, {b}")),
        29 => insn(format!("fmadd{s}{rc}"), format!("{d}, {a}, {c}, {b}")),
        30 => insn(format!("fnmsub{s}{rc}"), format!("{d}, {a}, {c}, {b}")),
        31 => insn(format!("fnmadd{s}{rc}"), format!("{d}, {a}, {c}, {b}")),
        _ => return None,
    })
}

// ===========================================================================
// Assembler: the reverse of `decode`. Turns `li r3, 1` back into a word.
// ===========================================================================

/// Assemble one instruction placed at address `addr` (branch targets are
/// absolute addresses, as `decode` prints them). Accepts the same shorthand
/// names the disassembler shows, plus a few extras (`sub`, `subi`, `.long`).
/// Registers can be written `r3` or `3`, floats `f1`, condition fields `cr7`.
pub fn assemble(text: &str, addr: u64) -> Result<u32, String> {
    let text = text.trim();
    let (name, rest) = match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim()),
        None => (text, ""),
    };
    let name = name.to_ascii_lowercase();
    let ops: Vec<&str> = if rest.is_empty() {
        vec![]
    } else {
        rest.split(',').map(str::trim).collect()
    };
    let a = Args {
        ops: &ops,
        name: &name,
    };
    assemble_parts(&name, &a, addr)
}

struct Args<'a> {
    ops: &'a [&'a str],
    name: &'a str,
}

impl Args<'_> {
    fn count(&self, n: usize) -> Result<(), String> {
        if self.ops.len() == n {
            Ok(())
        } else {
            Err(format!(
                "{} needs {n} operand(s), got {}",
                self.name,
                self.ops.len()
            ))
        }
    }
    fn get(&self, i: usize) -> Result<&str, String> {
        self.ops
            .get(i)
            .copied()
            .ok_or_else(|| format!("{}: missing operand {}", self.name, i + 1))
    }
    fn reg(&self, i: usize) -> Result<u32, String> {
        parse_reg(self.get(i)?, 'r')
    }
    fn freg(&self, i: usize) -> Result<u32, String> {
        parse_reg(self.get(i)?, 'f')
    }
    fn imm(&self, i: usize) -> Result<i64, String> {
        parse_int(self.get(i)?)
    }
    /// `d(rA)` memory operand.
    fn mem(&self, i: usize) -> Result<(i64, u32), String> {
        let s = self.get(i)?;
        let open = s
            .find('(')
            .ok_or_else(|| format!("expected offset(rA), got '{s}'"))?;
        let close = s
            .rfind(')')
            .ok_or_else(|| format!("expected offset(rA), got '{s}'"))?;
        let d = if s[..open].trim().is_empty() {
            0
        } else {
            parse_int(&s[..open])?
        };
        Ok((d, parse_reg(&s[open + 1..close], 'r')?))
    }
}

fn parse_reg(s: &str, kind: char) -> Result<u32, String> {
    let s = s.trim().to_ascii_lowercase();
    let digits = s.strip_prefix(kind).unwrap_or(&s);
    match digits.parse::<u32>() {
        Ok(n) if n < 32 => Ok(n),
        _ => Err(format!(
            "'{s}' isn't a {} register",
            if kind == 'f' {
                "float (f0-f31)"
            } else {
                "general (r0-r31)"
            }
        )),
    }
}

fn parse_cr(s: &str) -> Result<u32, String> {
    let s = s.trim().to_ascii_lowercase();
    match s.strip_prefix("cr").unwrap_or(&s).parse::<u32>() {
        Ok(n) if n < 8 => Ok(n),
        _ => Err(format!("'{s}' isn't a condition field (cr0-cr7)")),
    }
}

fn parse_int(s: &str) -> Result<i64, String> {
    let s = s.trim();
    let (neg, body) = match s.strip_prefix('-') {
        Some(b) => (true, b.trim()),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let v = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        // Up to 64-bit hex; values past i64::MAX wrap (e.g. sign-extended addresses).
        Some(h) => u64::from_str_radix(h, 16).map(|u| u as i64),
        None => body.parse::<i64>(),
    }
    .map_err(|_| format!("'{s}' isn't a number"))?;
    Ok(if neg { -v } else { v })
}

fn check_range(v: i64, lo: i64, hi: i64, what: &str) -> Result<(), String> {
    if v < lo || v > hi {
        Err(format!("{what} {v} is out of range ({lo} to {hi})"))
    } else {
        Ok(())
    }
}

/// 16-bit signed immediate.
fn simm16(v: i64) -> Result<u32, String> {
    check_range(v, -0x8000, 0x7FFF, "value")?;
    Ok((v as u32) & 0xFFFF)
}

/// 16-bit unsigned immediate (also accepts negatives as their 16-bit pattern).
fn uimm16(v: i64) -> Result<u32, String> {
    check_range(v, -0x8000, 0xFFFF, "value")?;
    Ok((v as u32) & 0xFFFF)
}

fn d_form(op: u32, rd: u32, ra: u32, imm: u32) -> u32 {
    (op << 26) | (rd << 21) | (ra << 16) | (imm & 0xFFFF)
}

fn x_form(rd: u32, ra: u32, rb: u32, xo: u32, rc: bool) -> u32 {
    (31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc as u32
}

fn branch_offset(target: i64, addr: u64, bits: u32) -> Result<u32, String> {
    let off = target.wrapping_sub(addr as i64);
    if off % 4 != 0 {
        return Err("branch target must be a multiple of 4".into());
    }
    let limit = 1i64 << (bits - 1);
    if off < -limit || off >= limit {
        return Err(format!("branch target 0x{target:X} is too far away"));
    }
    Ok((off as u32) & ((1u32 << bits) - 1) & !3)
}

fn assemble_parts(full: &str, a: &Args, addr: u64) -> Result<u32, String> {
    // Record forms: a trailing "." sets the Rc bit (except names where the dot is part of the name).
    let dotted = matches!(full, "andi." | "andis." | "stwcx." | "stdcx." | "addic.");
    let (name, rc) = match full.strip_suffix('.') {
        Some(n) if !dotted => (n, true),
        _ => (full, false),
    };

    // ---- Fixed words and raw data ----
    match name {
        "nop" => return Ok(0x6000_0000),
        "sc" => return Ok(0x4400_0002),
        "trap" => return Ok(0x7FE0_0008),
        "sync" => return Ok(0x7C00_04AC),
        "isync" => return Ok(0x4C00_012C),
        "eieio" => return Ok(0x7C00_06AC),
        ".long" | ".word" => {
            a.count(1)?;
            let v = a.imm(0)?;
            check_range(v, i32::MIN as i64, u32::MAX as i64, "value")?;
            return Ok(v as u32);
        }
        _ => {}
    }

    // ---- D-form immediates ----
    let imm_op = match name {
        "addi" => Some(14),
        "addis" => Some(15),
        "addic" => Some(12),
        "addic." => Some(13),
        "mulli" => Some(7),
        "subfic" => Some(8),
        _ => None,
    };
    if let Some(op) = imm_op {
        a.count(3)?;
        let v = a.imm(2)?;
        let imm = if op == 15 { uimm16(v)? } else { simm16(v)? };
        return Ok(d_form(op, a.reg(0)?, a.reg(1)?, imm));
    }
    match name {
        "li" => {
            a.count(2)?;
            return Ok(d_form(14, a.reg(0)?, 0, simm16(a.imm(1)?)?));
        }
        "lis" => {
            a.count(2)?;
            return Ok(d_form(15, a.reg(0)?, 0, uimm16(a.imm(1)?)?));
        }
        "subi" => {
            a.count(3)?;
            return Ok(d_form(14, a.reg(0)?, a.reg(1)?, simm16(-a.imm(2)?)?));
        }
        "mr" => {
            a.count(2)?;
            let (ra, rs) = (a.reg(0)?, a.reg(1)?);
            return Ok(x_form(rs, ra, rs, 444, rc));
        }
        "not" => {
            a.count(2)?;
            let (ra, rs) = (a.reg(0)?, a.reg(1)?);
            return Ok(x_form(rs, ra, rs, 124, rc));
        }
        _ => {}
    }
    // Logical immediates: rA, rS, uimm (rS goes in the first register field)
    let logic_imm = match name {
        "ori" => Some(24),
        "oris" => Some(25),
        "xori" => Some(26),
        "xoris" => Some(27),
        "andi." => Some(28),
        "andis." => Some(29),
        _ => None,
    };
    if let Some(op) = logic_imm {
        a.count(3)?;
        return Ok(d_form(op, a.reg(1)?, a.reg(0)?, uimm16(a.imm(2)?)?));
    }

    // ---- Compares: [crN,] rA, value ----
    let cmp = match name {
        "cmpwi" => Some((11, false, true)),
        "cmpdi" => Some((11, true, true)),
        "cmplwi" => Some((10, false, true)),
        "cmpldi" => Some((10, true, true)),
        "cmpw" => Some((0, false, false)),
        "cmpd" => Some((0, true, false)),
        "cmplw" => Some((32, false, false)),
        "cmpld" => Some((32, true, false)),
        _ => None,
    };
    if let Some((code, wide, immediate)) = cmp {
        let (crf, first) = if a.ops.len() == 3 {
            (parse_cr(a.get(0)?)?, 1)
        } else {
            (0, 0)
        };
        if a.ops.len() != 2 && a.ops.len() != 3 {
            return Err(format!("{name} needs [crN,] rA, value"));
        }
        let field = (crf << 2) | wide as u32;
        let ra = a.reg(first)?;
        return Ok(if immediate {
            let v = a.imm(first + 1)?;
            let imm = if code == 10 { uimm16(v)? } else { simm16(v)? };
            d_form(code, field, ra, imm)
        } else {
            x_form(field, ra, a.reg(first + 1)?, code, false)
        });
    }

    // ---- Loads and stores: rD, d(rA) ----
    const MEM: [&str; 24] = [
        "lwz", "lwzu", "lbz", "lbzu", "stw", "stwu", "stb", "stbu", "lhz", "lhzu", "lha", "lhau",
        "sth", "sthu", "lmw", "stmw", "lfs", "lfsu", "lfd", "lfdu", "stfs", "stfsu", "stfd",
        "stfdu",
    ];
    if let Some(i) = MEM.iter().position(|&m| m == name) {
        a.count(2)?;
        let op = 32 + i as u32;
        let rd = if op >= 48 { a.freg(0)? } else { a.reg(0)? };
        let (d, ra) = a.mem(1)?;
        return Ok(d_form(op, rd, ra, simm16(d)?));
    }
    let ds = match name {
        "ld" => Some((58, 0)),
        "ldu" => Some((58, 1)),
        "lwa" => Some((58, 2)),
        "std" => Some((62, 0)),
        "stdu" => Some((62, 1)),
        _ => None,
    };
    if let Some((op, xo)) = ds {
        a.count(2)?;
        let (d, ra) = a.mem(1)?;
        if d % 4 != 0 {
            return Err(format!("{name} offset must be a multiple of 4"));
        }
        return Ok(d_form(op, a.reg(0)?, ra, (simm16(d)? & 0xFFFC) | xo));
    }

    // ---- Branches ----
    if let Some(w) = assemble_branch(name, a, addr)? {
        return Ok(w);
    }

    // ---- Special registers ----
    let spr = |n: u32| ((n & 31) << 16) | ((n >> 5) << 11);
    match name {
        "mflr" | "mfctr" | "mfxer" => {
            a.count(1)?;
            let n = match name {
                "mflr" => 8,
                "mfctr" => 9,
                _ => 1,
            };
            return Ok((31 << 26) | (a.reg(0)? << 21) | spr(n) | (339 << 1));
        }
        "mtlr" | "mtctr" | "mtxer" => {
            a.count(1)?;
            let n = match name {
                "mtlr" => 8,
                "mtctr" => 9,
                _ => 1,
            };
            return Ok((31 << 26) | (a.reg(0)? << 21) | spr(n) | (467 << 1));
        }
        "mfspr" => {
            a.count(2)?;
            return Ok((31 << 26) | (a.reg(0)? << 21) | spr(a.imm(1)? as u32) | (339 << 1));
        }
        "mtspr" => {
            a.count(2)?;
            return Ok((31 << 26) | (a.reg(1)? << 21) | spr(a.imm(0)? as u32) | (467 << 1));
        }
        "mfcr" => {
            a.count(1)?;
            return Ok(x_form(a.reg(0)?, 0, 0, 19, false));
        }
        "mftb" => {
            a.count(1)?;
            return Ok((31 << 26) | (a.reg(0)? << 21) | spr(268) | (371 << 1));
        }
        _ => {}
    }

    // ---- 32-bit rotates and their shorthands ----
    let rlw = |rs: u32, ra: u32, sh: i64, mb: i64, me: i64, op: u32| -> Result<u32, String> {
        for (v, what) in [(sh, "shift"), (mb, "mask begin"), (me, "mask end")] {
            check_range(v, 0, 31, what)?;
        }
        Ok((op << 26)
            | (rs << 21)
            | (ra << 16)
            | ((sh as u32) << 11)
            | ((mb as u32) << 6)
            | ((me as u32) << 1)
            | rc as u32)
    };
    match name {
        "rlwinm" | "rlwimi" => {
            a.count(5)?;
            let op = if name == "rlwinm" { 21 } else { 20 };
            return rlw(a.reg(1)?, a.reg(0)?, a.imm(2)?, a.imm(3)?, a.imm(4)?, op);
        }
        "rlwnm" => {
            a.count(5)?;
            let (mb, me) = (a.imm(3)?, a.imm(4)?);
            return rlw(a.reg(1)?, a.reg(0)?, a.reg(2)? as i64, mb, me, 23);
        }
        "rotlw" => {
            a.count(3)?;
            return rlw(a.reg(1)?, a.reg(0)?, a.reg(2)? as i64, 0, 31, 23);
        }
        "slwi" | "srwi" | "clrlwi" | "rotlwi" => {
            a.count(3)?;
            let n = a.imm(2)?;
            check_range(n, 0, 31, "shift")?;
            let (sh, mb, me) = match name {
                "slwi" => (n, 0, 31 - n),
                "srwi" => ((32 - n) % 32, n, 31),
                "clrlwi" => (0, n, 31),
                _ => (n, 0, 31),
            };
            return rlw(a.reg(1)?, a.reg(0)?, sh, mb, me, 21);
        }
        _ => {}
    }

    // ---- 64-bit rotates ----
    let md = |rs: u32, ra: u32, sh: i64, mb: i64, xo: u32| -> Result<u32, String> {
        check_range(sh, 0, 63, "shift")?;
        check_range(mb, 0, 63, "mask")?;
        let (sh, mb) = (sh as u32, mb as u32);
        Ok((30 << 26)
            | (rs << 21)
            | (ra << 16)
            | ((sh & 31) << 11)
            | ((mb & 31) << 6)
            | ((mb >> 5) << 5)
            | (xo << 2)
            | ((sh >> 5) << 1)
            | rc as u32)
    };
    match name {
        "rldicl" | "rldicr" | "rldic" | "rldimi" => {
            a.count(4)?;
            let xo = match name {
                "rldicl" => 0,
                "rldicr" => 1,
                "rldic" => 2,
                _ => 3,
            };
            return md(a.reg(1)?, a.reg(0)?, a.imm(2)?, a.imm(3)?, xo);
        }
        "sldi" | "srdi" | "clrldi" | "rotldi" => {
            a.count(3)?;
            let n = a.imm(2)?;
            check_range(n, 0, 63, "shift")?;
            let (sh, mb, xo) = match name {
                "sldi" => (n, 63 - n, 1),
                "srdi" => ((64 - n) % 64, n, 0),
                "clrldi" => (0, n, 0),
                _ => (n, 0, 0),
            };
            return md(a.reg(1)?, a.reg(0)?, sh, mb, xo);
        }
        "srawi" => {
            a.count(3)?;
            let sh = a.imm(2)?;
            check_range(sh, 0, 31, "shift")?;
            return Ok(x_form(a.reg(1)?, a.reg(0)?, sh as u32, 824, rc));
        }
        "sradi" => {
            a.count(3)?;
            let sh = a.imm(2)?;
            check_range(sh, 0, 63, "shift")?;
            let sh = sh as u32;
            return Ok((31 << 26)
                | (a.reg(1)? << 21)
                | (a.reg(0)? << 16)
                | ((sh & 31) << 11)
                | (413 << 2)
                | ((sh >> 5) << 1)
                | rc as u32);
        }
        _ => {}
    }

    // ---- Register-register logic: rA, rS, rB ----
    let logic = match name {
        "and" => Some(28),
        "andc" => Some(60),
        "or" => Some(444),
        "orc" => Some(412),
        "xor" => Some(316),
        "nor" => Some(124),
        "nand" => Some(476),
        "eqv" => Some(284),
        "slw" => Some(24),
        "srw" => Some(536),
        "sraw" => Some(792),
        "sld" => Some(27),
        "srd" => Some(539),
        "srad" => Some(794),
        _ => None,
    };
    if let Some(xo) = logic {
        a.count(3)?;
        return Ok(x_form(a.reg(1)?, a.reg(0)?, a.reg(2)?, xo, rc));
    }
    let unary = match name {
        "extsb" => Some(954),
        "extsh" => Some(922),
        "extsw" => Some(986),
        "cntlzw" => Some(26),
        "cntlzd" => Some(58),
        _ => None,
    };
    if let Some(xo) = unary {
        a.count(2)?;
        return Ok(x_form(a.reg(1)?, a.reg(0)?, 0, xo, rc));
    }

    // ---- Arithmetic: rD, rA, rB (an extra "o" sets the overflow bit) ----
    let (base, oe) = match name.strip_suffix('o') {
        Some(b) if arith_xo(b).is_some() || matches!(b, "neg" | "addze" | "subfze" | "sub") => {
            (b, true)
        }
        _ => (name, false),
    };
    let oe_bit = (oe as u32) << 10;
    if base == "sub" {
        // sub rD, rA, rB  =  subf rD, rB, rA
        a.count(3)?;
        return Ok(x_form(a.reg(0)?, a.reg(2)?, a.reg(1)?, 40, rc) | oe_bit);
    }
    if let Some(xo) = arith_xo(base) {
        a.count(3)?;
        return Ok(x_form(a.reg(0)?, a.reg(1)?, a.reg(2)?, xo, rc) | oe_bit);
    }
    let unary_arith = match base {
        "neg" => Some(104),
        "addze" => Some(202),
        "subfze" => Some(200),
        _ => None,
    };
    if let Some(xo) = unary_arith {
        a.count(2)?;
        return Ok(x_form(a.reg(0)?, a.reg(1)?, 0, xo, rc) | oe_bit);
    }

    // ---- Indexed loads/stores and cache ops: rD, rA, rB ----
    let indexed = match name {
        "lwarx" => Some((20, false)),
        "ldx" => Some((21, false)),
        "lwzx" => Some((23, false)),
        "ldux" => Some((53, false)),
        "lwzux" => Some((55, false)),
        "ldarx" => Some((84, false)),
        "lbzx" => Some((87, false)),
        "lbzux" => Some((119, false)),
        "stdx" => Some((149, false)),
        "stwcx." => Some((150, false)),
        "stwx" => Some((151, false)),
        "stdux" => Some((181, false)),
        "stwux" => Some((183, false)),
        "stdcx." => Some((214, false)),
        "stbx" => Some((215, false)),
        "stbux" => Some((247, false)),
        "lhzx" => Some((279, false)),
        "lhzux" => Some((311, false)),
        "lhax" => Some((343, false)),
        "sthx" => Some((407, false)),
        "sthux" => Some((439, false)),
        "lwbrx" => Some((534, false)),
        "stwbrx" => Some((662, false)),
        "lhbrx" => Some((790, false)),
        "sthbrx" => Some((918, false)),
        "lfsx" => Some((535, true)),
        "lfsux" => Some((567, true)),
        "lfdx" => Some((599, true)),
        "lfdux" => Some((631, true)),
        "stfsx" => Some((663, true)),
        "stfsux" => Some((695, true)),
        "stfdx" => Some((727, true)),
        "stfdux" => Some((759, true)),
        _ => None,
    };
    if let Some((xo, float)) = indexed {
        a.count(3)?;
        let rd = if float { a.freg(0)? } else { a.reg(0)? };
        let rc_bit = matches!(name, "stwcx." | "stdcx.");
        return Ok(x_form(rd, a.reg(1)?, a.reg(2)?, xo, rc_bit));
    }
    let cache = match name {
        "dcbst" => Some(54),
        "dcbf" => Some(86),
        "icbi" => Some(982),
        "dcbz" => Some(1014),
        _ => None,
    };
    if let Some(xo) = cache {
        a.count(2)?;
        return Ok(x_form(0, a.reg(0)?, a.reg(1)?, xo, false));
    }
    match name {
        "tw" | "td" => {
            a.count(3)?;
            let to = a.imm(0)?;
            check_range(to, 0, 31, "trap condition")?;
            return Ok(x_form(
                to as u32,
                a.reg(1)?,
                a.reg(2)?,
                if name == "tw" { 4 } else { 68 },
                false,
            ));
        }
        "twi" | "tdi" => {
            a.count(3)?;
            let to = a.imm(0)?;
            check_range(to, 0, 31, "trap condition")?;
            return Ok(d_form(
                if name == "twi" { 3 } else { 2 },
                to as u32,
                a.reg(1)?,
                simm16(a.imm(2)?)?,
            ));
        }
        _ => {}
    }

    // ---- Condition register logic (crXXX bitD, bitA, bitB) and friends ----
    let cr_op = match name {
        "crnor" => Some(33),
        "crandc" => Some(129),
        "crxor" => Some(193),
        "crnand" => Some(225),
        "crand" => Some(257),
        "creqv" => Some(289),
        "crorc" => Some(417),
        "cror" => Some(449),
        _ => None,
    };
    let crbit = |i: usize| -> Result<u32, String> {
        let v = a.imm(i)?;
        check_range(v, 0, 31, "condition bit")?;
        Ok(v as u32)
    };
    let xl = |d: u32, x: u32, y: u32, xo: u32| {
        (19 << 26) | (d << 21) | (x << 16) | (y << 11) | (xo << 1)
    };
    if let Some(xo) = cr_op {
        a.count(3)?;
        return Ok(xl(crbit(0)?, crbit(1)?, crbit(2)?, xo));
    }
    match name {
        "crclr" | "crset" => {
            a.count(1)?;
            let b = crbit(0)?;
            return Ok(xl(b, b, b, if name == "crclr" { 193 } else { 289 }));
        }
        "crmove" | "crnot" => {
            a.count(2)?;
            let (d, s) = (crbit(0)?, crbit(1)?);
            return Ok(xl(d, s, s, if name == "crmove" { 449 } else { 33 }));
        }
        "mcrf" => {
            a.count(2)?;
            return Ok((19 << 26) | (parse_cr(a.get(0)?)? << 23) | (parse_cr(a.get(1)?)? << 18));
        }
        "mtcrf" => {
            a.count(2)?;
            let mask = a.imm(0)?;
            check_range(mask, 0, 255, "field mask")?;
            return Ok((31 << 26) | (a.reg(1)? << 21) | ((mask as u32) << 12) | (144 << 1));
        }
        "mfmsr" => {
            a.count(1)?;
            return Ok(x_form(a.reg(0)?, 0, 0, 83, false));
        }
        "mtfsf" => {
            a.count(2)?;
            let mask = a.imm(0)?;
            check_range(mask, 0, 255, "field mask")?;
            return Ok((63 << 26)
                | ((mask as u32) << 17)
                | (a.freg(1)? << 11)
                | (711 << 1)
                | rc as u32);
        }
        _ => {}
    }

    // ---- Floating point ----
    if let Some(w) = assemble_float(name, rc, a)? {
        return Ok(w);
    }

    Err(format!("unknown instruction '{full}'"))
}

/// XO-form arithmetic: name -> extended opcode.
fn arith_xo(name: &str) -> Option<u32> {
    Some(match name {
        "subfc" => 8,
        "addc" => 10,
        "mulhwu" => 11,
        "subf" => 40,
        "mulhd" => 73,
        "mulhw" => 75,
        "subfe" => 136,
        "adde" => 138,
        "mulld" => 233,
        "mullw" => 235,
        "add" => 266,
        "divdu" => 457,
        "divwu" => 459,
        "divd" => 489,
        "divw" => 491,
        _ => return None,
    })
}

fn assemble_branch(name: &str, a: &Args, addr: u64) -> Result<Option<u32>, String> {
    if !name.starts_with('b') {
        return Ok(None);
    }
    // Branch names are built from parts: b + condition + [lr|ctr] + [l] + [a].
    // Rather than peel suffixes off (ambiguous: is "bltl" blt+l or b+ltl?),
    // try every combination and see which one spells the name.
    const CONDS: [&str; 12] = [
        "", "lt", "gt", "eq", "so", "ge", "le", "ne", "ns", "dnz", "dz", "c",
    ];
    let mut found = None;
    'search: for cond in CONDS {
        for to in ["", "lr", "ctr"] {
            for link in [false, true] {
                for absolute in [false, true] {
                    if absolute && !to.is_empty() {
                        continue; // bclr/bcctr have no absolute form
                    }
                    let spelled = format!(
                        "b{cond}{to}{}{}",
                        if link { "l" } else { "" },
                        if absolute { "a" } else { "" }
                    );
                    if spelled == name {
                        found = Some((cond, to, link, absolute));
                        break 'search;
                    }
                }
            }
        }
    }
    let Some((cond, to, link, absolute)) = found else {
        return Ok(None);
    };
    let lk = link as u32;
    let aa = (absolute as u32) << 1;

    // Unconditional "b": the long-range form (opcode 18).
    if cond.is_empty() && to.is_empty() {
        a.count(1)?;
        let target = a.imm(0)?;
        let li = if absolute {
            check_range(target, -(1 << 25), (1 << 25) - 1, "address")?;
            (target as u32) & 0x03FF_FFFC
        } else {
            branch_offset(target, addr, 26)?
        };
        return Ok(Some((18 << 26) | li | aa | lk));
    }

    // Work out BO/BI and which operands remain.
    let mut next = 0;
    let (bo, bi) = match cond {
        "" => (20, 0), // blr, bctr: always
        "dnz" => (16, 0),
        "dz" => (18, 0),
        "c" => {
            // generic: bc BO, BI[, target]
            let bo = a.imm(0)?;
            let bi = a.imm(1)?;
            check_range(bo, 0, 31, "BO")?;
            check_range(bi, 0, 31, "BI")?;
            next = 2;
            (bo as u32, bi as u32)
        }
        c => {
            let (bo, bit) = cond_code(c).unwrap();
            // Optional leading crN operand.
            let wants_target = to.is_empty();
            let has_cr = a.ops.len() == if wants_target { 2 } else { 1 };
            let cr = if has_cr {
                next = 1;
                parse_cr(a.get(0)?)?
            } else {
                0
            };
            (bo, cr * 4 + bit)
        }
    };
    let base = (bo << 21) | (bi << 16);
    Ok(Some(match to {
        "" => {
            a.count(next + 1)?;
            let target = a.imm(next)?;
            let bd = if absolute {
                check_range(target, -0x8000, 0x7FFC, "address")?;
                (target as u32) & 0xFFFC
            } else {
                branch_offset(target, addr, 16)?
            };
            (16 << 26) | base | bd | aa | lk
        }
        "lr" => {
            a.count(next)?;
            (19 << 26) | base | (16 << 1) | lk
        }
        _ => {
            a.count(next)?;
            (19 << 26) | base | (528 << 1) | lk
        }
    }))
}

/// Condition name -> (BO, bit within the CR field).
fn cond_code(c: &str) -> Option<(u32, u32)> {
    Some(match c {
        "lt" => (12, 0),
        "gt" => (12, 1),
        "eq" => (12, 2),
        "so" => (12, 3),
        "ge" => (4, 0),
        "le" => (4, 1),
        "ne" => (4, 2),
        "ns" => (4, 3),
        _ => return None,
    })
}

fn assemble_float(name: &str, rc: bool, a: &Args) -> Result<Option<u32>, String> {
    let rcb = rc as u32;
    // X-form, opcode 63: fD, fB
    let unary = match name {
        "frsp" => Some(12),
        "fctiw" => Some(14),
        "fctiwz" => Some(15),
        "fneg" => Some(40),
        "fmr" => Some(72),
        "fnabs" => Some(136),
        "fabs" => Some(264),
        "fctid" => Some(814),
        "fctidz" => Some(815),
        "fcfid" => Some(846),
        _ => None,
    };
    if let Some(xo) = unary {
        a.count(2)?;
        return Ok(Some(
            (63 << 26) | (a.freg(0)? << 21) | (a.freg(1)? << 11) | (xo << 1) | rcb,
        ));
    }
    match name {
        "fcmpu" | "fcmpo" => {
            a.count(3)?;
            let xo = if name == "fcmpu" { 0 } else { 32 };
            let crf = parse_cr(a.get(0)?)?;
            return Ok(Some(
                (63 << 26) | (crf << 23) | (a.freg(1)? << 16) | (a.freg(2)? << 11) | (xo << 1),
            ));
        }
        "mffs" => {
            a.count(1)?;
            return Ok(Some((63 << 26) | (a.freg(0)? << 21) | (583 << 1) | rcb));
        }
        _ => {}
    }
    // A-form: single (opcode 59, names ending in "s") or double (63)
    let (base, op) = match name.strip_suffix('s') {
        Some(b)
            if matches!(
                b,
                "fdiv"
                    | "fsub"
                    | "fadd"
                    | "fsqrt"
                    | "fmul"
                    | "fmsub"
                    | "fmadd"
                    | "fnmsub"
                    | "fnmadd"
            ) =>
        {
            (b, 59)
        }
        _ => (name, 63),
    };
    let xo = match base {
        "fdiv" => 18,
        "fsub" => 20,
        "fadd" => 21,
        "fsqrt" => 22,
        "fsel" if op == 63 => 23,
        "fres" => 24,
        "fmul" => 25,
        "frsqrte" if op == 63 => 26,
        "fmsub" => 28,
        "fmadd" => 29,
        "fnmsub" => 30,
        "fnmadd" => 31,
        _ => return Ok(None),
    };
    // "fres" is single-precision only (opcode 59) even though it has no "s".
    let op = if base == "fres" { 59 } else { op };
    let w = (op << 26) | (xo << 1) | rcb;
    Ok(Some(match xo {
        18 | 20 | 21 => {
            a.count(3)?;
            w | (a.freg(0)? << 21) | (a.freg(1)? << 16) | (a.freg(2)? << 11)
        }
        22 | 24 | 26 => {
            a.count(2)?;
            w | (a.freg(0)? << 21) | (a.freg(1)? << 11)
        }
        25 => {
            a.count(3)?;
            w | (a.freg(0)? << 21) | (a.freg(1)? << 16) | (a.freg(2)? << 6)
        }
        _ => {
            // fD, fA, fC, fB
            a.count(4)?;
            w | (a.freg(0)? << 21) | (a.freg(1)? << 16) | (a.freg(2)? << 6) | (a.freg(3)? << 11)
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(w: u32, addr: u64) -> String {
        let i = decode(w, addr);
        if i.operands.is_empty() {
            i.mnemonic
        } else {
            format!("{} {}", i.mnemonic, i.operands)
        }
    }

    #[test]
    fn common_instructions() {
        let cases: &[(u32, &str)] = &[
            (0x4E80_0020, "blr"),
            (0x4E80_0420, "bctr"),
            (0x4E80_0421, "bctrl"),
            (0x6000_0000, "nop"),
            (0x3860_0000, "li r3, 0"),
            (0x3860_FFFF, "li r3, -1"),
            (0x3C60_8000, "lis r3, 0x8000"),
            (0x3863_0010, "addi r3, r3, 0x10"),
            (0x7C08_02A6, "mflr r0"),
            (0x7C08_03A6, "mtlr r0"),
            (0x7C69_03A6, "mtctr r3"),
            (0x9421_FF80, "stwu r1, -0x80(r1)"),
            (0xF801_0010, "std r0, 0x10(r1)"),
            (0xE801_0010, "ld r0, 0x10(r1)"),
            (0xF821_FF71, "stdu r1, -0x90(r1)"),
            (0x7C63_1A14, "add r3, r3, r3"),
            (0x7C69_1B78, "mr r9, r3"),
            (0x2C03_0000, "cmpwi r3, 0"),
            (0x2F83_0000, "cmpwi cr7, r3, 0"),
            (0x2803_000A, "cmplwi r3, 0xA"),
            (0x7C03_2000, "cmpw r3, r4"),
            (0x5463_103A, "slwi r3, r3, 2"),
            (0x5463_F0BE, "srwi r3, r3, 2"),
            (0x7863_0020, "clrldi r3, r3, 32"),
            (0x7C63_07B4, "extsw r3, r3"),
            (0xFC20_0890, "fmr f1, f1"),
            (0xC03F_0004, "lfs f1, 0x4(r31)"),
            (0xEC21_102A, "fadds f1, f1, f2"),
            (0x4400_0002, "sc"),
            (0x7FE0_0008, "trap"),
            (0x7C63_2214, "add r3, r3, r4"),
            (0x7C64_1850, "subf r3, r4, r3"),
            (0x7C63_00D0, "neg r3, r3"),
            (0x7C63_21D6, "mullw r3, r3, r4"),
            (0x7C63_23D6, "divw r3, r3, r4"),
            (0x7063_00FF, "andi. r3, r3, 0xFF"),
            (0x1000_0000, ".long 0x10000000  ; vector (AltiVec)"),
            (0x0000_0000, ".long 0x00000000"),
        ];
        for &(w, expected) in cases {
            assert_eq!(text(w, 0x1000), expected, "word {w:08X}");
        }
    }

    fn round_trip(w: u32, addr: u64) -> Result<(), String> {
        let first = text(w, addr);
        if first.starts_with(".long") {
            return Ok(());
        }
        let back = assemble(&first, addr).map_err(|e| format!("{w:08X} '{first}': {e}"))?;
        let second = text(back, addr);
        if first != second {
            return Err(format!("{w:08X} '{first}' -> {back:08X} '{second}'"));
        }
        Ok(())
    }

    #[test]
    fn assembler_basics() {
        assert_eq!(assemble("li r3, 1", 0).unwrap(), 0x3860_0001);
        assert_eq!(assemble("nop", 0).unwrap(), 0x6000_0000);
        assert_eq!(assemble("blr", 0).unwrap(), 0x4E80_0020);
        assert_eq!(assemble("bl 0x1004", 0x1000).unwrap(), 0x4800_0005);
        assert_eq!(assemble("b 0xFFC", 0x1000).unwrap(), 0x4BFF_FFFC);
        assert_eq!(assemble("beq cr7, 0x110", 0x100).unwrap(), 0x419E_0010);
        assert_eq!(assemble("stwu r1, -0x80(r1)", 0).unwrap(), 0x9421_FF80);
        assert_eq!(assemble("lis r3, -32768", 0).unwrap(), 0x3C60_8000);
        assert_eq!(assemble("mr r9, r3", 0).unwrap(), 0x7C69_1B78);
        assert_eq!(assemble("sub r3, r3, r4", 0).unwrap(), 0x7C64_1850);
        assert_eq!(assemble("LI 3, 0x10", 0).unwrap(), 0x3860_0010); // case and bare numbers
        assert_eq!(assemble(".long 0xDEADBEEF", 0).unwrap(), 0xDEAD_BEEF);
        assert!(assemble("li r3, 70000", 0).is_err());
        assert!(assemble("li r33, 1", 0).is_err());
        assert!(assemble("ld r3, 3(r1)", 0).is_err()); // must be a multiple of 4
        assert!(assemble("frobnicate r1", 0).is_err());
        assert!(assemble("b 0x10000000", 0).is_err()); // too far
    }

    #[test]
    fn assembler_round_trips() {
        // Every hand-picked example, plus thousands of random instructions:
        // decode -> assemble -> decode must give back the same text.
        let fixed = [
            0x4E80_0020,
            0x4E80_0420,
            0x4E80_0421,
            0x6000_0000,
            0x3860_0000,
            0x3860_FFFF,
            0x3C60_8000,
            0x3863_0010,
            0x7C08_02A6,
            0x7C08_03A6,
            0x7C69_03A6,
            0x9421_FF80,
            0xF801_0010,
            0xE801_0010,
            0xF821_FF71,
            0x7C63_1A14,
            0x7C69_1B78,
            0x2C03_0000,
            0x2F83_0000,
            0x2803_000A,
            0x7C03_2000,
            0x5463_103A,
            0x5463_F0BE,
            0x7863_0020,
            0x7C63_07B4,
            0xFC20_0890,
            0xC03F_0004,
            0xEC21_102A,
            0x4400_0002,
            0x7FE0_0008,
            0x7C63_2214,
            0x7C64_1850,
            0x7C63_00D0,
            0x7C63_21D6,
            0x7C63_23D6,
            0x7063_00FF,
            0x4182_000C,
            0x4082_0008,
            0x419E_0010,
            0x4200_FFF0,
            0x4D82_0020,
            0x4800_0005,
            0x4BFF_FFFC,
            0x4D9E_0421,
            0x4180_0011,
        ];
        let mut failures = Vec::new();
        for w in fixed {
            if let Err(e) = round_trip(w, 0x1000) {
                failures.push(e);
            }
        }
        let mut x: u32 = 0x1234_5678;
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if let Err(e) = round_trip(x, 0x0100_0000) {
                failures.push(e);
            }
        }
        assert!(
            failures.is_empty(),
            "{} failures, e.g.:\n{}",
            failures.len(),
            failures
                .iter()
                .take(25)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    #[test]
    fn branches() {
        assert_eq!(text(0x4800_0005, 0x1000), "bl 0x1004");
        assert_eq!(text(0x4BFF_FFFC, 0x1000), "b 0xFFC");
        assert_eq!(decode(0x4800_0005, 0x1000).target, Some(0x1004));
        assert_eq!(text(0x4182_000C, 0x100), "beq 0x10C");
        assert_eq!(text(0x4082_0008, 0x100), "bne 0x108");
        assert_eq!(text(0x419E_0010, 0x100), "beq cr7, 0x110");
        assert_eq!(text(0x4200_FFF0, 0x100), "bdnz 0xF0");
        assert_eq!(text(0x4D82_0020, 0), "beqlr");
        assert_eq!(decode(0x4D82_0020, 0).target, None);
    }
}
