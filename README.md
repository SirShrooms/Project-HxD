<p align="center">
  <img src="assets/icon.png" width="96" alt="Project HxD icon">
</p>

<h1 align="center">Project HxD</h1>

<p align="center">
  A fast, modern hex editor for Windows, with built-in tools for PS3 modding.<br>
  Written in Rust with <a href="https://www.gpui.rs">GPUI</a>, the UI framework behind the Zed editor.
</p>

<p align="center">
  <a href="../../releases/latest"><b>Download</b></a> ·
  <a href="#features">Features</a> ·
  <a href="#ps3-modding">PS3 modding</a> ·
  <a href="#building-from-source">Build from source</a>
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="Project HxD showing a PS3 EBOOT with the Code panel open" width="900">
</p>
<p align="center">
  <img src="docs/structure.png" alt="Structure panel decoding a PS3 EBOOT's ELF header" width="900">
</p>

---

## Why Project HxD?

[HxD](https://mh-nexus.de/en/hxd/) is a great hex editor, and Project HxD keeps what makes it good: it opens huge files instantly, it handles raw disks and process memory, and it stays out of your way.

Project HxD adds what PS3 modders usually need three or four other tools for:

- **PowerPC disassembly and assembly.** Read the game's code, double-click an instruction, type `li r3, 1`, and press Enter.
- **Real function names.** Calls show as `bl cellPadGetData`, not `bl 0x8A2F3C`.
- **Patches you can switch on and off**, exported straight to RPCS3's `patch.yml`.

## Features

### Editing
- Opens files of any size instantly. Only the visible part is read from disk.
- Insert and overwrite modes, unlimited undo/redo, cut/copy/paste (as hex, text, C or Rust arrays).
- Find and replace hex bytes or text, forwards or backwards. Go to an offset, fill or select a block.
- Save a selection as a file, or insert a whole file at the cursor.
- Tabs, drag-and-drop, recent files. Your window size and view options are remembered.

### Looking at data
- **Data inspector (F2):** the bytes at the cursor as every common type: 8/16/24/32/64-bit integers, floats, LEB128, characters, UTF-8, Unix and Windows timestamps. Little- or big-endian, and every value is editable. Includes a bit editor for single bits.
- **Structure (F7):** decodes file headers into a clickable tree and tints the hex view to match. Built in:
  - ELF (Linux programs and decrypted PS3 EBOOTs/SPRX)
  - PS3 SELF/SPRX (encrypted): SCE header, app info, segments, NPDRM content ID
  - PNG, ZIP, Windows EXE/DLL
  - [**your own templates**](#your-own-templates), written as simple C-like structs
- **Value search (F8):** find a number (e.g. your health, `100`) as any type, with tolerance for floats.
- **Bookmarks (F9):** name and colour byte ranges. They're saved next to the file.
- **Strings (F10):** every piece of readable text in the file, filterable.
- **Minimap:** a strip showing the whole file at a glance: text, code/data, empty padding, and compressed or encrypted areas.
- Checksums (CRC-32, MD5, SHA-1, SHA-256), byte statistics, and file compare, side by side, with differences highlighted.

### Beyond files
- **Open disk:** read physical drives and partitions (read-only, for safety).
- **Open process memory:** browse and edit a running program's memory, region by region.

### Comfort
- Command palette (Ctrl+Shift+P or F1) for every command.
- Dark and light themes, six accent colours.
- Every shortcut is listed in Help > Keyboard shortcuts (Ctrl+/).

## PS3 modding

Project HxD works on **decrypted** executables (`EBOOT.ELF` / `.prx`). Decrypt them first with RPCS3 (*Utilities → Decrypt PS3 Binaries*) or a similar tool. Opening an encrypted `EBOOT.BIN` shows its SELF headers, but the code itself stays encrypted.

### Code panel (F11)

- **Listing:** PowerPC disassembly using memory addresses from the ELF headers. Blue branch targets are links: click to follow them.
- **Edit in place:** double-click an instruction, type new assembly, and press Enter. The bytes are written and the next instruction is ready to edit, so patching a run of code is fast. Function names work as operands: `bl cellPadGetData`.
- **Function names:** imported system functions are named from the game's import tables (over 650 common PS3 SDK functions are built in). Other functions get `sub_XXXXXXXX` names, which you can rename. Your names are saved next to the file.
- **Functions:** every function found, searchable. Orange names are PS3 system functions.
- **References (Ctrl+Shift+X):** everything that calls, jumps to, or loads the address of the function or instruction at the cursor.

To name more imports, add them to `nids.txt` in the data folder (Help > Open data folder), one function name per line. If a name doesn't hash to its NID, give both: `8B72CDA1 cellPadGetData`.

### Patches (F12)

1. Make your edits: change bytes, or assemble new instructions.
2. Type a name ("Infinite ammo") and click **Add from my edits**.
3. Switch each patch off and on to test it. The original bytes are always kept.
4. Click **Export all to RPCS3** to write a `patch.yml` with one entry per patch. Replace the `PPU-000…` line with your game's PPU hash (RPCS3 shows it in its log and patch manager), then copy the entries into RPCS3's `patches/patch.yml`.

Patch lists are saved next to the file (`EBOOT.ELF.patches`). File > Export patch also writes plain-text and IPS patches.

## Your own templates

Put `.hxt` files in the `templates` folder inside the data folder (the Structure panel's **Templates folder** button opens it). Pick one in the Structure panel to decode the data at the cursor:

```c
big;   // PS3 data is big-endian. Use little; for PC files.

struct SaveHeader {
    char   magic[4];
    u32    version;
    u32    count;
    Item   items[count];    // array length from an earlier field
    string player_name;     // text up to a zero byte
}

struct Item {
    hex32  id;
    u16    amount;
    u16le  flags;           // le/be overrides the byte order for one field
    f32    durability;
}
```

Types: `u8` `u16` `u24` `u32` `u64`, `i8` … `i64`, `f32` `f64`, `bool`, `char[n]`, `string`, `hex8` … `hex64`, `u8[n]` (shown as hex bytes), and any struct you define. The first struct in the file is the one applied. Mistakes are reported with their line number.

## Download

Get the latest `.zip` from [Releases](../../releases/latest), unzip it anywhere, and run `Project_HxD.exe`. Nothing is installed.

Windows may show a SmartScreen warning ("Windows protected your PC") because the app isn't code-signed. Click **More info → Run anyway**. The full source is in this repository if you'd rather build it yourself.

Requires Windows 10 or 11 (64-bit).

## Building from source

You need:
- [Rust](https://rustup.rs) 1.85 or newer
- [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the **Desktop development with C++** workload (for the MSVC linker and the Windows SDK)

```sh
git clone https://github.com/SirShrooms/Project-HxD.git
cd Project-HxD
cargo run --release
```

The release build is at `target/release/Project_HxD.exe`. Run the tests with `cargo test`.

### Project layout

| File | What it does |
|---|---|
| `src/main.rs` | The app: window, menus, hex view, panels, dialogs |
| `src/document.rs` | The file being edited (piece table, undo/redo, paged reading, saving) |
| `src/ppc.rs` | PowerPC disassembler and assembler |
| `src/code.rs` | Function detection, cross-references, PS3 imports and NIDs |
| `src/elf.rs`, `src/templates.rs` | ELF parser, built-in templates and the template language |
| `src/patch.rs` | Patch formats (text, IPS, RPCS3) and the patch list |
| `src/platform.rs` | Windows disks and process memory |
| `src/inspector.rs`, `src/values.rs`, `src/strings.rs`, `src/analysis.rs` | Data inspector, value search, strings, statistics |
| `src/theme.rs`, `src/settings.rs`, `src/bookmarks.rs` | Themes, saved settings, bookmarks |

Everything except `main.rs` and `platform.rs` is plain Rust with unit tests, independent of the UI.

## Data folder

Help > Open data folder opens `%APPDATA%\Project HxD\`, which holds:

| File | |
|---|---|
| `settings.txt` | View options, recent files, window position, theme |
| `templates\` | Your structure templates |
| `nids.txt` | Extra PS3 function names (optional) |
| `crash.log` | Details of any crash. Please attach it to bug reports |

Bookmarks (`.bookmarks`), function names (`.names`) and patch lists (`.patches`) are stored next to the file they belong to.

## Reporting bugs

Open an [issue](../../issues) with:
- the version (bottom-right of the window, or Help > About)
- what you did and what happened
- `crash.log` from the data folder, if it crashed

## Legal

Project HxD is a general-purpose hex editor. It contains no Sony code, keys or decryption, and it only reads executables you've already decrypted yourself. The PS3 function names are the public names of SDK functions, used so the code is readable. Use it on games you own.

## Licence

[MIT](LICENSE). Project HxD uses open-source libraries under their own licences. See [THIRD_PARTY_LICENSES.txt](assets/THIRD_PARTY_LICENSES.txt) or Help > About.

Project HxD isn't affiliated with HxD or its author, Maël Hörz.