//! Code analysis for PS3 executables: functions, cross-references, and the
//! names of imported system functions. GPUI-free so it can be unit tested.
//!
//! Addresses here are *memory* addresses (what the game sees once loaded),
//! not file offsets; `Image` maps between the two.

use std::collections::{BTreeSet, HashMap};

use crate::ppc;

/// One loaded segment of the program, with its bytes.
pub struct Segment {
    pub file_offset: u64,
    pub vaddr: u64,
    pub exec: bool, // contains code
    pub data: Vec<u8>,
}

/// The program as it sits in memory: a few segments at known addresses.
pub struct Image {
    pub segments: Vec<Segment>,
}

impl Image {
    pub fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        self.segments.iter().find_map(|s| {
            let off = vaddr.checked_sub(s.vaddr)? as usize;
            s.data.get(off..off.checked_add(len)?)
        })
    }

    pub fn u32_at(&self, vaddr: u64) -> Option<u32> {
        self.bytes(vaddr, 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }

    pub fn u16_at(&self, vaddr: u64) -> Option<u16> {
        self.bytes(vaddr, 2)
            .map(|b| u16::from_be_bytes(b.try_into().unwrap()))
    }

    /// A NUL-terminated string at `vaddr` (up to 255 bytes).
    pub fn c_string(&self, vaddr: u64) -> Option<String> {
        let seg = self
            .segments
            .iter()
            .find(|s| vaddr >= s.vaddr && vaddr < s.vaddr + s.data.len() as u64)?;
        let start = (vaddr - seg.vaddr) as usize;
        let rest = &seg.data[start..seg.data.len().min(start + 256)];
        let end = rest.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    pub fn is_code(&self, vaddr: u64) -> bool {
        self.segments
            .iter()
            .any(|s| s.exec && vaddr >= s.vaddr && vaddr < s.vaddr + s.data.len() as u64)
    }

    /// Every instruction word in the code segments: (address, word).
    pub fn code_words(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.segments.iter().filter(|s| s.exec).flat_map(|s| {
            s.data.chunks_exact(4).enumerate().map(move |(i, w)| {
                (
                    s.vaddr + i as u64 * 4,
                    u32::from_be_bytes(w.try_into().unwrap()),
                )
            })
        })
    }

    #[allow(dead_code)]
    pub fn file_offset(&self, vaddr: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|s| vaddr >= s.vaddr && vaddr < s.vaddr + s.data.len() as u64)
            .map(|s| s.file_offset + (vaddr - s.vaddr))
    }
}

// ---- Functions ----------------------------------------------------------

/// Guess where functions start: every target of a `bl` (call), plus code
/// that follows a `blr` (return) and looks like a function setting up its
/// stack frame. Returns sorted addresses.
pub fn find_functions(img: &Image) -> Vec<u64> {
    let mut starts = BTreeSet::new();
    let mut after_return = false;
    for (addr, w) in img.code_words() {
        // bl: opcode 18 with the link bit set and the absolute bit clear
        if w >> 26 == 18 && w & 3 == 1 {
            let li = (((w & 0x03FF_FFFC) << 6) as i32 >> 6) as i64;
            let target = addr.wrapping_add(li as u64);
            if img.is_code(target) {
                starts.insert(target);
            }
        }
        // After a blr, skip padding (nop / 0) and take the next instruction if it
        // looks like a prologue: stwu/stdu r1,-N(r1) or mflr r0.
        if after_return && w != 0x6000_0000 && w != 0 {
            let stack_frame = (w & 0xFFFF_0000 == 0x9421_0000 || (w & 0xFFFF_0003) == 0xF821_0001)
                && (w & 0x8000) != 0; // negative offset
            if stack_frame || w == 0x7C08_02A6 {
                starts.insert(addr);
            }
            after_return = false;
        }
        if w == 0x4E80_0020 {
            after_return = true;
        }
    }
    starts.into_iter().collect()
}

/// The function containing `addr`, given the sorted list of starts.
pub fn function_containing(starts: &[u64], addr: u64) -> Option<u64> {
    match starts.binary_search(&addr) {
        Ok(i) => Some(starts[i]),
        Err(0) => None,
        Err(i) => Some(starts[i - 1]),
    }
}

// ---- Cross-references ---------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum RefKind {
    Call, // bl
    Jump, // b / bc
    Data, // lis + addi/ori/load/store building the address
}

#[derive(Clone, Debug)]
pub struct Xref {
    pub from: u64,
    pub kind: RefKind,
}

/// Everywhere the code refers to `target`: branches to it, and the usual
/// two-instruction pattern that builds an address (`lis rX, hi` then
/// `addi/ori/lwz/stw/... rY, lo(rX)` a few instructions later).
pub fn find_xrefs(img: &Image, target: u64) -> Vec<Xref> {
    let mut out = Vec::new();
    let words: Vec<(u64, u32)> = img.code_words().collect();
    for (i, &(addr, w)) in words.iter().enumerate() {
        let op = w >> 26;
        if op == 18 || op == 16 {
            let insn = ppc::decode(w, addr);
            if insn.target == Some(target) {
                let kind = if op == 18 && w & 1 == 1 {
                    RefKind::Call
                } else {
                    RefKind::Jump
                };
                out.push(Xref { from: addr, kind });
            }
            continue;
        }
        // lis rX, hi   (addis rX, 0, hi)
        if op == 15 && (w >> 16) & 31 == 0 {
            let rx = (w >> 21) & 31;
            let hi = ((w & 0xFFFF) as u64) << 16;
            for &(addr2, w2) in words.iter().skip(i + 1).take(6) {
                let op2 = w2 >> 26;
                if (w2 >> 16) & 31 != rx {
                    continue;
                }
                let lo = w2 & 0xFFFF;
                let value = match op2 {
                    24 => Some(hi | lo as u64), // ori
                    // addic (12/13, used by Sony's SNC compiler), addi (14), loads, stores
                    12 | 13 | 14 | 32..=55 | 58 | 62 => {
                        Some(hi.wrapping_add(lo as i16 as i64 as u64))
                    }
                    _ => None,
                };
                let value = value.map(|v| v & 0xFFFF_FFFF);
                if value == Some(target) {
                    out.push(Xref {
                        from: addr2,
                        kind: RefKind::Data,
                    });
                    break;
                }
            }
        }
    }
    out
}

// ---- PS3 imports --------------------------------------------------------

pub struct Import {
    pub library: String,
    pub nid: u32,
    pub name: Option<String>,
    pub slot: u64,         // where the loader writes the real address
    pub stub: Option<u64>, // the small function in the game that jumps through the slot
}

impl Import {
    /// The name to show: the function's name if known, else library + NID.
    pub fn display_name(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("{}_{:08X}", self.library, self.nid),
        }
    }
}

/// Read the import tables. `libstub` is the (start, end) address range from
/// the program's PRX parameter block (program header type 0x60000002).
pub fn parse_imports(
    img: &Image,
    libstub: (u64, u64),
    names: &HashMap<u32, String>,
) -> Vec<Import> {
    let mut out = Vec::new();
    let mut at = libstub.0;
    while at < libstub.1 {
        let Some(size) = img.bytes(at, 1).map(|b| b[0] as u64) else {
            break;
        };
        if size < 0x2C {
            break; // not a module entry: stop rather than misread
        }
        let num_func = img.u16_at(at + 6).unwrap_or(0) as u64;
        let library = img
            .u32_at(at + 0x10)
            .and_then(|p| img.c_string(p as u64))
            .unwrap_or_default();
        let nids = img.u32_at(at + 0x14).unwrap_or(0) as u64;
        let slots = img.u32_at(at + 0x18).unwrap_or(0) as u64;
        for i in 0..num_func.min(4096) {
            let Some(nid) = img.u32_at(nids + i * 4) else {
                break;
            };
            out.push(Import {
                library: library.clone(),
                nid,
                name: names.get(&nid).cloned(),
                slot: slots + i * 4,
                stub: None,
            });
        }
        at += size;
    }
    out
}

/// Find each import's stub: game code that loads the import's slot address
/// with `lis r12, hi` (or `li r12, 0` + `oris r12, r12, hi`) followed by
/// `lwz r12, lo(r12)`, then jumps through it with `bctr`.
pub fn find_import_stubs(img: &Image, imports: &mut [Import]) {
    let by_slot: HashMap<u64, usize> = imports
        .iter()
        .enumerate()
        .map(|(i, im)| (im.slot, i))
        .collect();
    let words: Vec<(u64, u32)> = img.code_words().collect();
    for (i, &(addr, w)) in words.iter().enumerate() {
        // lis r12, hi  /  oris r12, r12, hi
        let is_lis = w & 0xFFFF_0000 == 0x3D80_0000;
        let is_oris = w & 0xFFFF_0000 == 0x658C_0000;
        if !is_lis && !is_oris {
            continue;
        }
        let hi = ((w & 0xFFFF) as u64) << 16;
        // Stub starts at the li r12, 0 before an oris, else at the lis.
        let start = if is_oris && i > 0 && words[i - 1].1 == 0x3980_0000 {
            words[i - 1].0
        } else {
            addr
        };
        let Some(&(_, w2)) = words.get(i + 1) else {
            continue;
        };
        if w2 & 0xFFFF_0000 != 0x818C_0000 {
            continue; // lwz r12, lo(r12)
        }
        let slot = hi.wrapping_add((w2 & 0xFFFF) as i16 as i64 as u64) & 0xFFFF_FFFF;
        let ends_in_bctr = words
            .iter()
            .skip(i + 2)
            .take(8)
            .any(|&(_, x)| x == 0x4E80_0420);
        if let (true, Some(&idx)) = (ends_in_bctr, by_slot.get(&slot)) {
            imports[idx].stub.get_or_insert(start);
        }
    }
}

// ---- NIDs ---------------------------------------------------------------

/// The PS3's function ID for a name: the first 4 bytes of
/// SHA-1(name + a fixed 16-byte suffix), read little-endian.
pub fn nid(name: &str) -> u32 {
    const SUFFIX: [u8; 16] = [
        0x67, 0x59, 0x65, 0x99, 0x04, 0x25, 0x04, 0x90, 0x56, 0x64, 0x27, 0x49, 0x94, 0x89, 0x74,
        0x1A,
    ];
    let mut data = name.as_bytes().to_vec();
    data.extend_from_slice(&SUFFIX);
    let h = sha1(&data);
    u32::from_le_bytes([h[0], h[1], h[2], h[3]])
}

/// NID -> name for the built-in list plus any `extra` names.
pub fn name_table(extra: &[String]) -> HashMap<u32, String> {
    KNOWN_NAMES
        .iter()
        .map(|s| s.to_string())
        .chain(extra.iter().cloned())
        .map(|n| (nid(&n), n))
        .collect()
}

/// Minimal SHA-1 (only used to compute NIDs).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// Common PS3 SDK function names. A name that a game doesn't import simply
/// never matches, so this list can be generous. More names can be added in
/// the user's nids.txt (one name per line).
const KNOWN_NAMES: &[&str] = &[
    // sysPrxForUser
    "sys_initialize_tls",
    "sys_process_exit",
    "_sys_process_atexitspawn",
    "_sys_process_at_Exitspawn",
    "sys_process_is_stack",
    "sys_process_get_paramsfo",
    "sys_ppu_thread_create",
    "sys_ppu_thread_exit",
    "sys_ppu_thread_get_id",
    "sys_lwmutex_create",
    "sys_lwmutex_destroy",
    "sys_lwmutex_lock",
    "sys_lwmutex_unlock",
    "sys_lwmutex_trylock",
    "sys_lwcond_create",
    "sys_lwcond_destroy",
    "sys_lwcond_wait",
    "sys_lwcond_signal",
    "sys_lwcond_signal_all",
    "sys_lwcond_signal_to",
    "sys_time_get_system_time",
    "sys_prx_load_module",
    "sys_prx_load_module_list",
    "sys_prx_start_module",
    "sys_prx_stop_module",
    "sys_prx_unload_module",
    "sys_prx_exitspawn_with_level",
    "sys_prx_get_module_list",
    "sys_prx_get_module_id_by_name",
    "sys_prx_register_library",
    "_sys_malloc",
    "_sys_free",
    "_sys_memalign",
    "_sys_memset",
    "_sys_memcpy",
    "_sys_memcmp",
    "_sys_memchr",
    "_sys_memmove",
    "_sys_strlen",
    "_sys_strcmp",
    "_sys_strncmp",
    "_sys_strcpy",
    "_sys_strncpy",
    "_sys_strcat",
    "_sys_strncat",
    "_sys_strchr",
    "_sys_strrchr",
    "_sys_strncasecmp",
    "_sys_tolower",
    "_sys_toupper",
    "_sys_sprintf",
    "_sys_snprintf",
    "_sys_printf",
    "_sys_vprintf",
    "_sys_vsprintf",
    "_sys_vsnprintf",
    "_sys_heap_create_heap",
    "_sys_heap_delete_heap",
    "_sys_heap_malloc",
    "_sys_heap_memalign",
    "_sys_heap_free",
    "sys_spu_image_import",
    "sys_spu_image_close",
    "sys_raw_spu_load",
    "sys_raw_spu_image_load",
    "sys_spu_elf_get_information",
    "sys_spu_elf_get_segments",
    "sys_mmapper_allocate_memory",
    "sys_mmapper_free_memory",
    "sys_mmapper_map_memory",
    "sys_mmapper_unmap_memory",
    "sys_game_process_exitspawn",
    "sys_game_process_exitspawn2",
    "_sys_spu_printf_initialize",
    "_sys_spu_printf_finalize",
    "_sys_spu_printf_attach_group",
    "_sys_spu_printf_detach_group",
    "_sys_spu_printf_attach_thread",
    "_sys_spu_printf_detach_thread",
    "sys_get_random_number",
    "console_putc",
    "console_getc",
    "console_write",
    // cellSysutil
    "cellSysutilCheckCallback",
    "cellSysutilRegisterCallback",
    "cellSysutilUnregisterCallback",
    "cellSysutilGetSystemParamInt",
    "cellSysutilGetSystemParamString",
    "cellSysutilGetBgmPlaybackStatus",
    "cellSysutilEnableBgmPlayback",
    "cellSysutilDisableBgmPlayback",
    "cellVideoOutGetState",
    "cellVideoOutGetResolution",
    "cellVideoOutConfigure",
    "cellVideoOutGetConfiguration",
    "cellVideoOutGetDeviceInfo",
    "cellVideoOutGetNumberOfDevice",
    "cellVideoOutGetResolutionAvailability",
    "cellVideoOutGetConvertCursorColorInfo",
    "cellVideoOutSetGamma",
    "cellAudioOutGetState",
    "cellAudioOutConfigure",
    "cellAudioOutGetConfiguration",
    "cellAudioOutGetSoundAvailability",
    "cellAudioOutGetSoundAvailability2",
    "cellAudioOutGetNumberOfDevice",
    "cellAudioOutGetDeviceInfo",
    "cellAudioOutSetCopyControl",
    "cellMsgDialogOpen",
    "cellMsgDialogOpen2",
    "cellMsgDialogOpenErrorCode",
    "cellMsgDialogClose",
    "cellMsgDialogAbort",
    "cellMsgDialogProgressBarInc",
    "cellMsgDialogProgressBarReset",
    "cellMsgDialogProgressBarSetMsg",
    "cellSaveDataAutoSave2",
    "cellSaveDataAutoLoad2",
    "cellSaveDataListSave2",
    "cellSaveDataListLoad2",
    "cellSaveDataFixedSave2",
    "cellSaveDataFixedLoad2",
    "cellSaveDataDelete2",
    "cellSaveDataListAutoSave",
    "cellSaveDataListAutoLoad",
    "cellOskDialogLoadAsync",
    "cellOskDialogUnloadAsync",
    "cellOskDialogGetInputText",
    "cellOskDialogSetKeyLayoutOption",
    "cellOskDialogAddSupportLanguage",
    "cellScreenShotEnable",
    "cellScreenShotDisable",
    "cellScreenShotSetParameter",
    "cellGameContentPermit",
    "cellGameBootCheck",
    "cellGameDataCheck",
    "cellGameDataCheckCreate2",
    "cellGameGetParamInt",
    "cellGameGetParamString",
    "cellGameGetSizeKB",
    "cellGameSetParamString",
    "cellGameGetLocalWebContentPath",
    "cellGameGetDiscContentInfoUpdatePath",
    "cellHddGameCheck",
    "cellDiscGameGetBootDiscInfo",
    "cellDiscGameRegisterDiscChangeCallback",
    "cellDiscGameUnregisterDiscChangeCallback",
    "cellWebBrowserActivate",
    "cellSysCacheMount",
    "cellSysCacheClear",
    "cellUserInfoGetStat",
    "cellUserInfoGetList",
    "cellSysutilAvc2InitParam",
    "cellSysutilGetLicenseArea",
    "cellSysutilAvatarDialogLoadAsync",
    // cellPad / cellKb / cellMouse
    "cellPadInit",
    "cellPadEnd",
    "cellPadGetData",
    "cellPadGetDataExtra",
    "cellPadGetInfo",
    "cellPadGetInfo2",
    "cellPadClearBuf",
    "cellPadSetPortSetting",
    "cellPadSetActDirect",
    "cellPadGetCapabilityInfo",
    "cellPadSetPressMode",
    "cellPadInfoPressMode",
    "cellPadSetSensorMode",
    "cellPadInfoSensorMode",
    "cellPadGetRawData",
    "cellPadLddRegisterController",
    "cellPadLddUnregisterController",
    "cellPadLddDataInsert",
    "cellPadLddGetPortNo",
    "cellPadPeriphGetInfo",
    "cellPadPeriphGetData",
    "cellKbInit",
    "cellKbEnd",
    "cellKbRead",
    "cellKbGetInfo",
    "cellKbSetCodeType",
    "cellKbCnvRawCode",
    "cellKbSetReadMode",
    "cellKbClearBuf",
    "cellKbGetConfiguration",
    "cellKbSetLEDStatus",
    "cellMouseInit",
    "cellMouseEnd",
    "cellMouseGetData",
    "cellMouseGetDataList",
    "cellMouseGetInfo",
    "cellMouseClearBuf",
    // cellFs
    "cellFsOpen",
    "cellFsClose",
    "cellFsRead",
    "cellFsWrite",
    "cellFsLseek",
    "cellFsStat",
    "cellFsFstat",
    "cellFsMkdir",
    "cellFsRmdir",
    "cellFsUnlink",
    "cellFsRename",
    "cellFsOpendir",
    "cellFsReaddir",
    "cellFsClosedir",
    "cellFsTruncate",
    "cellFsFtruncate",
    "cellFsGetFreeSize",
    "cellFsFsync",
    "cellFsChmod",
    "cellFsUtime",
    "cellFsAioInit",
    "cellFsAioFinish",
    "cellFsAioRead",
    "cellFsAioWrite",
    "cellFsAioCancel",
    "cellFsGetBlockSize",
    "cellFsFGetBlockSize",
    "cellFsReadWithOffset",
    "cellFsWriteWithOffset",
    "cellFsSetIoBufferFromDefaultContainer",
    "cellFsSetDefaultContainer",
    "cellFsStReadInit",
    "cellFsStReadFinish",
    "cellFsStReadStart",
    "cellFsStReadStop",
    "cellFsStRead",
    "cellFsStReadGetStatus",
    "cellFsStReadGetRingBuf",
    "cellFsStReadWait",
    "cellFsSdataOpen",
    "cellFsGetDirectoryEntries",
    "cellFsAllocateFileAreaWithoutZeroFill",
    "cellFsArcadeHddSerialNumber",
    // cellGcmSys
    "_cellGcmInitBody",
    "cellGcmGetConfiguration",
    "cellGcmAddressToOffset",
    "cellGcmIoOffsetToAddress",
    "cellGcmMapMainMemory",
    "cellGcmMapEaIoAddress",
    "cellGcmMapEaIoAddressWithFlags",
    "cellGcmUnmapEaIoAddress",
    "cellGcmUnmapIoAddress",
    "cellGcmGetOffsetTable",
    "cellGcmGetMaxIoMapSize",
    "cellGcmSetFlipMode",
    "cellGcmGetFlipStatus",
    "cellGcmResetFlipStatus",
    "cellGcmSetFlipHandler",
    "cellGcmSetVBlankHandler",
    "cellGcmSetSecondVHandler",
    "cellGcmSetGraphicsHandler",
    "cellGcmSetQueueHandler",
    "cellGcmSetUserHandler",
    "cellGcmSetDisplayBuffer",
    "cellGcmGetTiledPitchSize",
    "cellGcmSetTile",
    "cellGcmSetTileInfo",
    "cellGcmSetZcull",
    "cellGcmBindTile",
    "cellGcmUnbindTile",
    "cellGcmBindZcull",
    "cellGcmUnbindZcull",
    "cellGcmGetControlRegister",
    "cellGcmGetLabelAddress",
    "cellGcmGetReportDataAddressLocation",
    "cellGcmGetReportDataLocation",
    "cellGcmGetTimeStampLocation",
    "cellGcmGetTimeStamp",
    "cellGcmSetWaitFlip",
    "cellGcmSetFlipCommand",
    "cellGcmSetFlipCommandWithWaitLabel",
    "cellGcmSetPrepareFlip",
    "cellGcmSetFlip",
    "cellGcmGetCurrentField",
    "cellGcmSetDefaultCommandBuffer",
    "cellGcmSetDefaultCommandBufferAndSegmentWordSize",
    "cellGcmGetDefaultCommandWordSize",
    "cellGcmGetDefaultSegmentWordSize",
    "cellGcmSetDefaultFifoSize",
    "cellGcmGetLastFlipTime",
    "cellGcmGetLastSecondVTime",
    "cellGcmSetSecondVFrequency",
    "cellGcmGetVBlankCount",
    "cellGcmSetDebugOutputLevel",
    "cellGcmSetInvalidateTile",
    "cellGcmSetFlipStatus",
    "cellGcmGetDisplayInfo",
    "cellGcmGetCurrentDisplayBufferId",
    "cellGcmSetVBlankFrequency",
    "cellGcmSortRemapEaIoAddress",
    "cellGcmInitDefaultFifoMode",
    "cellGcmGetZcullInfo",
    "cellGcmGetTileInfo",
    "cellGcmSetFlipImmediate",
    // cellResc
    "cellRescInit",
    "cellRescExit",
    "cellRescSetDisplayMode",
    "cellRescSetConvertAndFlip",
    "cellRescSetSrc",
    "cellRescSetDsts",
    "cellRescGetBufferSize",
    "cellRescSetBufferAddress",
    "cellRescSetFlipHandler",
    "cellRescGetNumColorBuffers",
    "cellRescVideoOutResolutionId2RescBufferMode",
    "cellRescSetWaitFlip",
    "cellRescGetLastFlipTime",
    "cellRescSetVBlankHandler",
    "cellRescAdjustAspectRatio",
    "cellRescSetPalInterpolateDropFlexRatio",
    "cellRescGetFlipStatus",
    "cellRescResetFlipStatus",
    "cellRescCreateInterlaceTable",
    "cellRescGcmSurface2RescSrc",
    "cellRescGetRegisterCount",
    // cellAudio
    "cellAudioInit",
    "cellAudioQuit",
    "cellAudioPortOpen",
    "cellAudioPortClose",
    "cellAudioPortStart",
    "cellAudioPortStop",
    "cellAudioGetPortConfig",
    "cellAudioGetPortTimestamp",
    "cellAudioGetPortBlockTag",
    "cellAudioSetNotifyEventQueue",
    "cellAudioSetNotifyEventQueueEx",
    "cellAudioCreateNotifyEventQueue",
    "cellAudioCreateNotifyEventQueueEx",
    "cellAudioRemoveNotifyEventQueue",
    "cellAudioRemoveNotifyEventQueueEx",
    "cellAudioAddData",
    "cellAudioAdd2chData",
    "cellAudioAdd6chData",
    "cellAudioSetPortLevel",
    "cellAudioMiscSetAccessoryVolume",
    "cellAudioSendAck",
    "cellAudioSetPersonalDevice",
    "cellAudioUnsetPersonalDevice",
    // cellSysmodule
    "cellSysmoduleLoadModule",
    "cellSysmoduleUnloadModule",
    "cellSysmoduleIsLoaded",
    "cellSysmoduleInitialize",
    "cellSysmoduleFinalize",
    "cellSysmoduleSetMemcontainer",
    "cellSysmoduleGetImagesize",
    "cellSysmoduleFetchImage",
    "cellSysmoduleLoadModuleInternal",
    "cellSysmoduleUnloadModuleInternal",
    // cellRtc
    "cellRtcGetCurrentTick",
    "cellRtcGetCurrentClock",
    "cellRtcGetCurrentClockLocalTime",
    "cellRtcSetTick",
    "cellRtcGetTick",
    "cellRtcTickAddSeconds",
    "cellRtcTickAddMinutes",
    "cellRtcTickAddDays",
    "cellRtcConvertUtcToLocalTime",
    "cellRtcConvertLocalTimeToUtc",
    "cellRtcFormatRfc3339",
    "cellRtcParseDateTime",
    "cellRtcGetDaysInMonth",
    "cellRtcGetDayOfWeek",
    "cellRtcCheckValid",
    "cellRtcSetTime_t",
    "cellRtcGetTime_t",
    "cellRtcCompareTick",
    "cellRtcGetCurrentSecureTick",
    // network
    "cellNetCtlInit",
    "cellNetCtlTerm",
    "cellNetCtlGetState",
    "cellNetCtlGetInfo",
    "cellNetCtlNetStartDialogLoadAsync",
    "cellNetCtlNetStartDialogUnloadAsync",
    "cellNetCtlNetStartDialogAbortAsync",
    "cellNetCtlGetNatInfo",
    "cellNetCtlAddHandler",
    "cellNetCtlDelHandler",
    "accept",
    "bind",
    "connect",
    "getpeername",
    "getsockname",
    "getsockopt",
    "listen",
    "recv",
    "recvfrom",
    "recvmsg",
    "send",
    "sendto",
    "sendmsg",
    "setsockopt",
    "shutdown",
    "socket",
    "socketclose",
    "socketpoll",
    "socketselect",
    "inet_addr",
    "inet_aton",
    "inet_ntoa",
    "inet_ntop",
    "inet_pton",
    "gethostbyaddr",
    "gethostbyname",
    "sys_net_initialize_network_ex",
    "sys_net_finalize_network",
    "sys_net_errno_loc",
    "sys_net_h_errno_loc",
    "sys_net_free_thread_context",
    "sys_net_get_sockinfo",
    "sys_net_abort_socket",
    "cellHttpInit",
    "cellHttpEnd",
    "cellHttpCreateClient",
    "cellHttpDestroyClient",
    "cellHttpCreateTransaction",
    "cellHttpDestroyTransaction",
    "cellHttpSendRequest",
    "cellHttpRecvResponse",
    "cellHttpResponseGetStatusCode",
    "cellHttpInitCookie",
    "cellHttpEndCookie",
    "cellHttpUtilParseUri",
    "cellSslInit",
    "cellSslEnd",
    "cellSslCertificateLoader",
    // cellSpurs / cellSync
    "cellSpursInitialize",
    "cellSpursInitializeWithAttribute",
    "cellSpursInitializeWithAttribute2",
    "cellSpursFinalize",
    "_cellSpursAttributeInitialize",
    "cellSpursAttributeSetNamePrefix",
    "cellSpursAttributeEnableSpuPrintfIfAvailable",
    "cellSpursAttributeSetMemoryContainerForSpuThread",
    "cellSpursAttachLv2EventQueue",
    "cellSpursDetachLv2EventQueue",
    "cellSpursCreateTaskset",
    "cellSpursCreateTasksetWithAttribute",
    "cellSpursCreateTask",
    "cellSpursShutdownTaskset",
    "cellSpursJoinTaskset",
    "_cellSpursEventFlagInitialize",
    "cellSpursEventFlagWait",
    "cellSpursEventFlagSet",
    "cellSpursEventFlagClear",
    "cellSpursEventFlagAttachLv2EventQueue",
    "cellSpursGetInfo",
    "cellSpursSetMaxContention",
    "cellSpursSetPriorities",
    "cellSpursGetSpuThreadGroupId",
    "cellSpursGetSpuThreadId",
    "cellSpursCreateJobChainWithAttribute",
    "cellSpursRunJobChain",
    "cellSpursJoinJobChain",
    "cellSpursShutdownJobChain",
    "cellSpursKickJobChain",
    "cellSpursJobChainAttributeInitialize",
    "cellSpursAddWorkload",
    "cellSpursWakeUp",
    "cellSpursReadyCountStore",
    "cellSyncMutexInitialize",
    "cellSyncMutexLock",
    "cellSyncMutexUnlock",
    "cellSyncMutexTryLock",
    "cellSyncBarrierInitialize",
    "cellSyncBarrierNotify",
    "cellSyncBarrierWait",
    "cellSyncBarrierTryNotify",
    "cellSyncBarrierTryWait",
    "cellSyncRwmInitialize",
    "cellSyncRwmRead",
    "cellSyncRwmWrite",
    "cellSyncQueueInitialize",
    "cellSyncQueuePush",
    "cellSyncQueuePop",
    "cellSyncQueueSize",
    "cellSyncQueueClear",
    "cellSyncLFQueueInitialize",
    "_cellSyncLFQueuePushBody",
    "_cellSyncLFQueuePopBody",
    // NP / trophies
    "sceNpInit",
    "sceNpTerm",
    "sceNp2Init",
    "sceNp2Term",
    "sceNpManagerGetNpId",
    "sceNpManagerGetOnlineId",
    "sceNpManagerGetOnlineName",
    "sceNpManagerGetStatus",
    "sceNpManagerRegisterCallback",
    "sceNpManagerUnregisterCallback",
    "sceNpManagerGetTicket",
    "sceNpManagerRequestTicket",
    "sceNpManagerRequestTicket2",
    "sceNpManagerGetAccountRegion",
    "sceNpManagerGetAccountAge",
    "sceNpManagerGetContentRatingFlag",
    "sceNpManagerGetChatRestrictionFlag",
    "sceNpManagerGetNetworkTime",
    "sceNpTrophyInit",
    "sceNpTrophyTerm",
    "sceNpTrophyCreateContext",
    "sceNpTrophyDestroyContext",
    "sceNpTrophyCreateHandle",
    "sceNpTrophyDestroyHandle",
    "sceNpTrophyRegisterContext",
    "sceNpTrophyUnlockTrophy",
    "sceNpTrophyGetTrophyUnlockState",
    "sceNpTrophyGetRequiredDiskSpace",
    "sceNpTrophyGetGameInfo",
    "sceNpTrophyGetTrophyInfo",
    "sceNpTrophyGetGameProgress",
    "sceNpBasicRegisterHandler",
    "sceNpBasicUnregisterHandler",
    "sceNpBasicSendMessageGui",
    "sceNpBasicGetEvent",
    "sceNpBasicSetPresence",
    "sceNpDrmIsAvailable",
    "sceNpDrmIsAvailable2",
    "sceNpDrmVerifyUpgradeLicense",
    "sceNpDrmExecuteGamePurchase",
    "sceNpScoreInit",
    "sceNpScoreTerm",
    "sceNpCommerce2Init",
    "sceNpCommerce2Term",
    "sceNpMatching2Init",
    "sceNpMatching2Term",
    "sceNpMatching2ContextStart",
    "sceNpMatching2ContextStop",
    "sceNpMatching2CreateContext",
    "sceNpLookupInit",
    "sceNpLookupTerm",
    "sceNpFriendlistAbortGui",
    "sceNpProfileCallGui",
    // standard C library
    "printf",
    "sprintf",
    "snprintf",
    "vsnprintf",
    "vsprintf",
    "vprintf",
    "puts",
    "putchar",
    "fprintf",
    "fputs",
    "fputc",
    "malloc",
    "free",
    "calloc",
    "realloc",
    "memalign",
    "reallocalign",
    "memcpy",
    "memset",
    "memmove",
    "memcmp",
    "memchr",
    "strlen",
    "strnlen",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "strchr",
    "strrchr",
    "strstr",
    "strtok",
    "strdup",
    "strtol",
    "strtoul",
    "strtoll",
    "strtoull",
    "strtod",
    "strtof",
    "atoi",
    "atol",
    "atof",
    "abs",
    "labs",
    "rand",
    "srand",
    "qsort",
    "bsearch",
    "exit",
    "abort",
    "atexit",
    "tolower",
    "toupper",
    "isdigit",
    "isspace",
    "isalpha",
    "isalnum",
    "isupper",
    "islower",
    "isxdigit",
    "isprint",
    "fopen",
    "fclose",
    "fread",
    "fwrite",
    "fseek",
    "ftell",
    "fflush",
    "feof",
    "ferror",
    "rewind",
    "fgets",
    "fgetc",
    "sscanf",
    "scanf",
    "time",
    "clock",
    "localtime",
    "gmtime",
    "mktime",
    "difftime",
    "strftime",
    "wcslen",
    "wcscpy",
    "wcsncpy",
    "wcscmp",
    "wcsncmp",
    "mbstowcs",
    "wcstombs",
    "mbtowc",
    "wctomb",
    "swprintf",
    "setjmp",
    "longjmp",
    "_Assert",
    "__cxa_guard_acquire",
    "__cxa_guard_release",
    "__cxa_pure_virtual",
    "_Unwind_Resume",
    // misc
    "cellSailPlayerInitialize",
    "cellPamfReaderInitialize",
    "cellDmuxOpen",
    "cellVdecOpen",
    "cellAdecOpen",
    "cellJpgDecCreate",
    "cellPngDecCreate",
    "cellGifDecCreate",
    "cellFontInit",
    "cellFontEnd",
    "cellFontOpenFontset",
    "cellL10nInitialize",
    "UTF8toUTF16",
    "UTF16toUTF8",
    "cellMicInit",
    "cellMicEnd",
    "cellCameraInit",
    "cellCameraEnd",
    "cellGemInit",
    "cellGemEnd",
    "cellUsbdInit",
    "cellUsbdEnd",
    "cellVoiceInit",
    "cellVoiceEnd",
    "cellSearchInitialize",
    "cellSearchFinalize",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_values() {
        let hex = |h: [u8; 20]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        let long = vec![b'a'; 1000];
        assert_eq!(hex(sha1(&long)), "291e9a6c66994949b57ba5e650361e98fc36b1ba");
    }

    #[test]
    fn nids() {
        // Well-known PS3 NIDs
        assert_eq!(nid("cellPadGetData"), 0x8B72_CDA1);
        assert_eq!(nid("cellPadInit"), 0x1CF9_8800);
        assert_eq!(nid("cellFsOpen"), 0x718B_F5F8);
        assert_eq!(nid("sys_process_exit"), 0xE6F2_C1E7);
        assert_eq!(nid("cellSysutilCheckCallback"), 0x189A_74DA);
        let table = name_table(&["myFunction".to_string()]);
        assert_eq!(
            table.get(&0x8B72_CDA1).map(String::as_str),
            Some("cellPadGetData")
        );
        assert!(table.values().any(|n| n == "myFunction"));
    }

    /// A tiny PS3-like program: code at 0x10000, data (import tables) at 0x20000.
    fn sample() -> Image {
        let mut code = Vec::new();
        let mut put = |w: u32| code.extend_from_slice(&w.to_be_bytes());
        // 0x10000: main: mflr r0; bl 0x10010 (helper); bl 0x10020 (stub); blr
        put(0x7C08_02A6);
        put(0x4800_000D); // bl +0xC -> 0x10010
        put(0x4800_0019); // bl +0x18 -> 0x10020
        put(0x4E80_0020);
        // 0x10010: helper: stwu r1,-0x10(r1); lis r3, 0x2; addi r3, r3, 0x100 (-> 0x20100); blr
        put(0x9421_FFF0);
        put(0x3C60_0002);
        put(0x3863_0100);
        put(0x4E80_0020);
        // 0x10020: import stub: li r12,0; oris r12,r12,2; lwz r12,0x200(r12); std r2,0x28(r1);
        //          lwz r0,0(r12); lwz r2,4(r12); mtctr r0; bctr
        for w in [
            0x3980_0000,
            0x658C_0002,
            0x818C_0200,
            0xF841_0028,
            0x800C_0000,
            0x804C_0004,
            0x7C09_03A6,
            0x4E80_0420,
        ] {
            put(w);
        }

        let mut data = vec![0u8; 0x400];
        let w32 =
            |d: &mut Vec<u8>, off: usize, v: u32| d[off..off + 4].copy_from_slice(&v.to_be_bytes());
        // Import module entry at 0x20000 (size 0x2C, 1 function)
        data[0] = 0x2C;
        data[6..8].copy_from_slice(&1u16.to_be_bytes());
        w32(&mut data, 0x10, 0x2030_0); // library name -> 0x20300
        w32(&mut data, 0x14, 0x2010_0); // NIDs -> 0x20100
        w32(&mut data, 0x18, 0x2020_0); // slots -> 0x20200
        w32(&mut data, 0x100, nid("cellPadGetData"));
        data[0x300..0x307].copy_from_slice(b"cellPad");
        Image {
            segments: vec![
                Segment {
                    file_offset: 0x100,
                    vaddr: 0x10000,
                    exec: true,
                    data: code,
                },
                Segment {
                    file_offset: 0x1000,
                    vaddr: 0x20000,
                    exec: false,
                    data,
                },
            ],
        }
    }

    #[test]
    fn functions_and_xrefs() {
        let img = sample();
        let funcs = find_functions(&img);
        assert_eq!(funcs, vec![0x10010, 0x10020]);
        assert_eq!(function_containing(&funcs, 0x10018), Some(0x10010));
        assert_eq!(function_containing(&funcs, 0x10004), None);

        let calls = find_xrefs(&img, 0x10010);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].from, 0x10004);
        assert_eq!(calls[0].kind, RefKind::Call);

        let data = find_xrefs(&img, 0x20100);
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].from, 0x10018);
        assert_eq!(data[0].kind, RefKind::Data);
        assert_eq!(img.file_offset(0x10010), Some(0x110));

        // SNC builds addresses with lis + addic: lis r4,2 / addic r4,r4,0x100
        let mut img = sample();
        let code = &mut img.segments[0].data;
        code[0x18..0x1C].copy_from_slice(&0x3084_0100u32.to_be_bytes()); // addic r4,r4,0x100
        code[0x14..0x18].copy_from_slice(&0x3C80_0002u32.to_be_bytes()); // lis r4,2
        let data = find_xrefs(&img, 0x20100);
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].from, 0x10018);
    }

    #[test]
    fn imports_and_stubs() {
        let img = sample();
        let names = name_table(&[]);
        let mut imports = parse_imports(&img, (0x20000, 0x2002C), &names);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].library, "cellPad");
        assert_eq!(imports[0].display_name(), "cellPadGetData");
        assert_eq!(imports[0].slot, 0x20200);
        find_import_stubs(&img, &mut imports);
        assert_eq!(imports[0].stub, Some(0x10020));
    }
}
