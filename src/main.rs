// Release builds are a normal Windows app: no console window behind them.
// (Debug builds keep the console so println! and panics show up.)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Project HxD: an HxD-style hex editor built with GPUI.
//!
//! Usage: Project_HxD [file]
//!
//! Keys (on macOS, Cmd works in place of Ctrl):
//!   Arrows / PageUp / PageDown / Home / End   move (add Shift to select)
//!   Ctrl+Home / Ctrl+End         start / end of file
//!   Tab                          switch between the hex and text columns
//!   Insert                       toggle insert / overwrite mode
//!   Ctrl+X / C / V / B           cut / copy / paste insert / paste write
//!   Delete, Backspace            delete
//!   Ctrl+A / Ctrl+E              select all / select block
//!   Ctrl+F / Ctrl+R / F3 / Shift+F3   find / replace / find next / find previous
//!   Ctrl+G                       go to offset
//!   Ctrl+O / S / Shift+S / W     open / save / save as / close tab
//!   Ctrl+Tab / Ctrl+Shift+Tab    next / previous tab (or drag files onto the window)
//!   Ctrl+Z / Ctrl+Y              undo / redo
//!   F2 / F7 / F8 / F9 / F10      side panel: inspector / structure / values / bookmarks / strings
//!   Ctrl+D                       add a bookmark
//!   Ctrl+Shift+P or F1           command palette
//!   F11                          code panel (PowerPC disassembly)
//!   F6 / Shift+F6                next / previous difference (Analysis > Compare)

mod analysis;
mod assets;
mod bookmarks;
mod code;
mod document;
mod elf;
mod format;
mod inspector;
mod palette;
mod patch;
mod platform;
mod ppc;
mod settings;
mod strings;
mod templates;
mod theme;
mod values;

use std::collections::HashMap;
use std::ops::Range;
use std::path::PathBuf;

use bookmarks::Bookmark;
use document::Document;
use format::Encoding;
use gpui::{
    AnyElement, App, Application, Bounds, ClipboardItem, Context, Div, Entity, ExternalPaths,
    FocusHandle, Focusable, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, PathPromptOptions, Pixels, ScrollHandle, ScrollStrategy, SharedString, Stateful,
    Subscription, TitlebarOptions, UniformListScrollHandle, Window, WindowBounds, WindowOptions,
    deferred, div, point, prelude::*, px, relative, rgb, size, svg, uniform_list,
};
use gpui_component::{
    Root, Sizable, WindowExt,
    input::{Input, InputEvent, InputState},
    scroll::{Scrollbar, ScrollbarShow},
    theme::{Theme, ThemeMode},
};
use sha2::Digest as _;
use values::ValueType; // brings .update()/.finalize() into scope for MD5, SHA-1, SHA-256

const APP_NAME: &str = "Project HxD";
const VERSION: &str = env!("CARGO_PKG_VERSION"); // from Cargo.toml
/// The project's home page (shown in Help > About). Change to your GitHub page.
const REPO_URL: &str = "https://github.com/SirShrooms/Project-HxD";
/// Licence notices for the libraries we use, shown from Help > About.
const THIRD_PARTY_LICENSES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/THIRD_PARTY_LICENSES.txt"
));
const PAGE_ROWS: i64 = 32; // rows moved by PageUp/PageDown
const MAX_CLIPBOARD: u64 = 16 * 1024 * 1024; // refuse to copy more than this
const MAX_FILL: u64 = 256 * 1024 * 1024; // largest Insert bytes / Fill selection

#[cfg(target_os = "macos")]
const MONO_FONT: &str = "Menlo";
#[cfg(target_os = "windows")]
const MONO_FONT: &str = "Consolas";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const MONO_FONT: &str = "DejaVu Sans Mono";

#[cfg(target_os = "macos")]
const UI_FONT: &str = ".SystemUIFont";
#[cfg(target_os = "windows")]
const UI_FONT: &str = "Segoe UI";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const UI_FONT: &str = "DejaVu Sans";

// Colours come from the current theme (View > Theme), so they're functions.
#[allow(non_snake_case)]
fn BG() -> u32 {
    theme::palette().bg
}
#[allow(non_snake_case)]
fn PANEL_BG() -> u32 {
    theme::palette().panel_bg
}
#[allow(non_snake_case)]
fn SURFACE() -> u32 {
    theme::palette().surface
}
#[allow(non_snake_case)]
fn HOVER() -> u32 {
    theme::palette().hover
}
#[allow(non_snake_case)]
fn BORDER() -> u32 {
    theme::palette().border
}
#[allow(non_snake_case)]
fn FG() -> u32 {
    theme::palette().fg
}
#[allow(non_snake_case)]
fn DIM() -> u32 {
    theme::palette().dim
}
#[allow(non_snake_case)]
fn FAINT() -> u32 {
    theme::palette().faint
}
#[allow(non_snake_case)]
fn ACCENT() -> u32 {
    theme::accent()
}
#[allow(non_snake_case)]
fn ERROR_FG() -> u32 {
    theme::palette().error
}
#[allow(non_snake_case)]
fn MODIFIED_FG() -> u32 {
    theme::palette().modified
}
#[allow(non_snake_case)]
fn CURSOR_BG() -> u32 {
    theme::cursor_bg()
}
#[allow(non_snake_case)]
fn CURSOR_GHOST_BG() -> u32 {
    theme::palette().cursor_ghost
}
#[allow(non_snake_case)]
fn SELECTION_BG() -> u32 {
    theme::selection_bg()
}
#[allow(non_snake_case)]
fn DIFF_FG() -> u32 {
    theme::palette().diff
}
/// Bookmark colours (each new bookmark takes the next one).
const BOOKMARK_COLORS: [u32; 6] = [0x7aa2f7, 0x9ece6a, 0xe0af68, 0xbb9af7, 0x7dcfff, 0xf7768e];
// Structure panel: colours of the ELF header and the two header tables.
const ELF_HEADER_COLOR: u32 = 0xbb9af7;
const ELF_PH_COLOR: u32 = 0x73daca;
const ELF_SH_COLOR: u32 = 0xff9e64;
/// Colours of the top-level parts in the Structure panel (and their tints).
const STRUCT_COLORS: [u32; 8] = [
    ELF_HEADER_COLOR,
    ELF_PH_COLOR,
    ELF_SH_COLOR,
    0xe0af68,
    0x9ece6a,
    0x7aa2f7,
    0xf7768e,
    0x7dcfff,
];
const MAX_STRUCT_ROWS: usize = 4000; // rows drawn in the Structure panel
const VALUE_RESULT_LIMIT: usize = 10_000;

/// `color` mixed into the background: a subtle tint for highlighted regions.
fn tint(color: u32, amount: f32) -> u32 {
    theme::tint(color, amount)
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

/// Everything the menus and shortcuts can do. Both go through `HexEditor::run`.
#[derive(Clone, Copy, PartialEq)]
enum Command {
    // File
    Open,
    Close,
    Save,
    SaveAs,
    Exit,
    // Edit
    Undo,
    Redo,
    Cut,
    Copy,
    PasteInsert,
    PasteWrite,
    Delete,
    CopyAsHex,
    CopyAsC,
    CopyAsRust,
    InsertBytes,
    FillSelection,
    SaveSelection,
    InsertFile,
    Assemble,
    SelectBlock,
    SelectAll,
    CopyOffset,
    ToggleInsertMode,
    // Search
    Find,
    Replace,
    FindNext,
    FindPrev,
    GoTo,
    GoToStart,
    GoToEnd,
    FindReferences,
    AddBookmark,
    ExportPatch,
    ImportPatch,
    OpenDisk,
    OpenProcess,
    OpenRecent(usize),
    ClearRecent,
    // View
    BytesPerRow(u64),
    GroupSize(u64),
    OffsetsHex(bool),
    TextEncoding(Encoding),
    ToggleOffsetColumn,
    ToggleHexColumn,
    ToggleTextColumn,
    Panel(SidePanel), // show/hide a side panel
    // Window
    NextTab,
    PrevTab,
    CommandPalette,
    ToggleMinimap,
    ToggleSideBySide,
    About,
    Shortcuts,
    OpenDataFolder,
    Theme(bool), // true = light
    Accent(usize),
    // Analysis
    Checksums,
    Statistics,
    CompareWith,
    NextDifference,
    PrevDifference,
    StopComparing,
}

enum MenuItem {
    Action(&'static str, &'static str, Command), // label, shortcut text, command
    RecentFiles,                                 // filled in with the recent files list
    /// A label with a row of small pills, e.g. "Bytes per row [8 | 16 | 32]".
    /// Clicking a pill keeps the menu open so you can see the change.
    Choices(&'static str, &'static [(&'static str, Command)]),
    Heading(&'static str), // small grey label, not clickable
    Separator,
}

struct Menu {
    title: &'static str,
    items: &'static [MenuItem],
}

use Command as C;
use MenuItem::{Action as A, Choices as CH, Heading as H, Separator as SEP};

const MENUS: &[Menu] = &[
    Menu {
        title: "File",
        items: &[
            A("Open...", "Ctrl+O", C::Open),
            A("Close tab", "Ctrl+W", C::Close),
            SEP,
            A("Save", "Ctrl+S", C::Save),
            A("Save as...", "Ctrl+Shift+S", C::SaveAs),
            SEP,
            A("Export patch...", "", C::ExportPatch),
            A("Import patch...", "", C::ImportPatch),
            SEP,
            H("Recent files"),
            MenuItem::RecentFiles,
            A("Clear recent files", "", C::ClearRecent),
            SEP,
            A("Exit", "Ctrl+Q", C::Exit),
        ],
    },
    Menu {
        title: "Edit",
        items: &[
            A("Undo", "Ctrl+Z", C::Undo),
            A("Redo", "Ctrl+Y", C::Redo),
            SEP,
            A("Cut", "Ctrl+X", C::Cut),
            A("Copy", "Ctrl+C", C::Copy),
            A("Paste insert", "Ctrl+V", C::PasteInsert),
            A("Paste write", "Ctrl+B", C::PasteWrite),
            A("Delete", "Del", C::Delete),
            SEP,
            A("Copy as hex", "", C::CopyAsHex),
            A("Copy as C array", "", C::CopyAsC),
            A("Copy as Rust array", "", C::CopyAsRust),
            SEP,
            A("Insert bytes...", "", C::InsertBytes),
            A("Fill selection...", "", C::FillSelection),
            A("Save selection as file...", "", C::SaveSelection),
            A("Insert file...", "", C::InsertFile),
            SEP,
            A("Assemble instruction...", "Ctrl+Shift+A", C::Assemble),
            SEP,
            A("Select block...", "Ctrl+E", C::SelectBlock),
            A("Select all", "Ctrl+A", C::SelectAll),
            A("Copy offset", "Alt+Ins", C::CopyOffset),
            SEP,
            A("Insert mode", "Ins", C::ToggleInsertMode),
        ],
    },
    Menu {
        title: "Search",
        items: &[
            A("Find...", "Ctrl+F", C::Find),
            A("Replace...", "Ctrl+R", C::Replace),
            A("Find again", "F3", C::FindNext),
            A("Find again (reversed)", "Shift+F3", C::FindPrev),
            SEP,
            A("Go to...", "Ctrl+G", C::GoTo),
            A("Go to start", "Ctrl+Home", C::GoToStart),
            A("Go to end", "Ctrl+End", C::GoToEnd),
            A("Find references", "Ctrl+Shift+X", C::FindReferences),
            SEP,
            A("Add bookmark...", "Ctrl+D", C::AddBookmark),
            A("Value search", "F8", C::Panel(SidePanel::ValueSearch)),
        ],
    },
    Menu {
        title: "View",
        items: &[
            CH(
                "Bytes per row",
                &[
                    ("8", C::BytesPerRow(8)),
                    ("16", C::BytesPerRow(16)),
                    ("32", C::BytesPerRow(32)),
                ],
            ),
            CH(
                "Group bytes",
                &[
                    ("1", C::GroupSize(1)),
                    ("2", C::GroupSize(2)),
                    ("4", C::GroupSize(4)),
                    ("8", C::GroupSize(8)),
                ],
            ),
            CH(
                "Offsets",
                &[("Hex", C::OffsetsHex(true)), ("Dec", C::OffsetsHex(false))],
            ),
            CH(
                "Text encoding",
                &[
                    ("ASCII", C::TextEncoding(Encoding::Ascii)),
                    ("ANSI", C::TextEncoding(Encoding::Windows1252)),
                ],
            ),
            CH(
                "Columns",
                &[
                    ("Offset", C::ToggleOffsetColumn),
                    ("Hex", C::ToggleHexColumn),
                    ("Text", C::ToggleTextColumn),
                ],
            ),
            A("Minimap", "", C::ToggleMinimap),
            A("Side-by-side compare", "", C::ToggleSideBySide),
            CH(
                "Theme",
                &[("Dark", C::Theme(false)), ("Light", C::Theme(true))],
            ),
            CH(
                "Accent",
                &[
                    ("Blue", C::Accent(0)),
                    ("Purple", C::Accent(1)),
                    ("Green", C::Accent(2)),
                    ("Orange", C::Accent(3)),
                    ("Pink", C::Accent(4)),
                    ("Teal", C::Accent(5)),
                ],
            ),
            SEP,
            H("Side panel"),
            A("Data inspector", "F2", C::Panel(SidePanel::Inspector)),
            A("Structure", "F7", C::Panel(SidePanel::Structure)),
            A("Value search", "F8", C::Panel(SidePanel::ValueSearch)),
            A("Bookmarks", "F9", C::Panel(SidePanel::Bookmarks)),
            A("Strings", "F10", C::Panel(SidePanel::Strings)),
            A("Code (PowerPC)", "F11", C::Panel(SidePanel::Code)),
            A("Patches", "F12", C::Panel(SidePanel::Patches)),
        ],
    },
    Menu {
        title: "Tools",
        items: &[
            A("Open disk...", "", C::OpenDisk),
            A("Open process memory...", "", C::OpenProcess),
        ],
    },
    Menu {
        title: "Window",
        items: &[
            A("Next tab", "Ctrl+Tab", C::NextTab),
            A("Previous tab", "Ctrl+Shift+Tab", C::PrevTab),
            A("Close tab", "Ctrl+W", C::Close),
            SEP,
            A("Command palette...", "Ctrl+Shift+P", C::CommandPalette),
        ],
    },
    Menu {
        title: "Analysis",
        items: &[
            A("Checksums...", "", C::Checksums),
            A("Statistics...", "", C::Statistics),
            SEP,
            A("Compare with file...", "", C::CompareWith),
            A("Next difference", "F6", C::NextDifference),
            A("Previous difference", "Shift+F6", C::PrevDifference),
            A("Stop comparing", "", C::StopComparing),
        ],
    },
    Menu {
        title: "Help",
        items: &[
            A("Keyboard shortcuts", "Ctrl+/", C::Shortcuts),
            A("Open data folder", "", C::OpenDataFolder),
            SEP,
            A("About Project HxD", "", C::About),
        ],
    },
];

/// Which dialog is open.
#[derive(Clone, Copy, PartialEq)]
enum DialogKind {
    Find,
    Replace,
    GoTo,
    InsertBytes,
    FillSelection,
    SelectBlock,
    Checksums,
    Statistics,
    AddBookmark,
    ExportPatch,
    CommandPalette,
    OpenDisk,
    OpenProcess,
    About,
    Shortcuts,
}

impl DialogKind {
    /// Info dialogs only show results; they have just an OK button.
    fn is_info(self) -> bool {
        matches!(
            self,
            DialogKind::Checksums
                | DialogKind::Statistics
                | DialogKind::About
                | DialogKind::Shortcuts
        )
    }

    fn title(self) -> &'static str {
        match self {
            DialogKind::Find => "Find",
            DialogKind::Replace => "Replace all",
            DialogKind::GoTo => "Go to",
            DialogKind::InsertBytes => "Insert bytes",
            DialogKind::FillSelection => "Fill selection",
            DialogKind::SelectBlock => "Select block",
            DialogKind::Checksums => "Checksums",
            DialogKind::Statistics => "Statistics",
            DialogKind::About => "About Project HxD",
            DialogKind::Shortcuts => "Keyboard shortcuts",
            DialogKind::AddBookmark => "Add bookmark",
            DialogKind::ExportPatch => "Export patch",
            DialogKind::CommandPalette => "Command palette",
            DialogKind::OpenDisk => "Open disk",
            DialogKind::OpenProcess => "Open process memory",
        }
    }
}

// ---------------------------------------------------------------------------
// Editor state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Default)]
enum Pane {
    #[default]
    Hex,
    Text,
}

/// The panel on the right-hand side. One is shown at a time.
#[derive(Clone, Copy, PartialEq)]
enum SidePanel {
    Inspector,
    Structure,
    ValueSearch,
    Bookmarks,
    Strings,
    Code,
    Patches,
}

impl SidePanel {
    const ALL: [SidePanel; 7] = [
        SidePanel::Inspector,
        SidePanel::Structure,
        SidePanel::ValueSearch,
        SidePanel::Bookmarks,
        SidePanel::Strings,
        SidePanel::Code,
        SidePanel::Patches,
    ];

    fn label(self) -> &'static str {
        match self {
            SidePanel::Inspector => "Inspector",
            SidePanel::Structure => "Structure",
            SidePanel::ValueSearch => "Values",
            SidePanel::Bookmarks => "Bookmarks",
            SidePanel::Strings => "Strings",
            SidePanel::Code => "Code",
            SidePanel::Patches => "Patches",
        }
    }

    /// Shorter names for the tab row, so all seven fit.
    fn short_label(self) -> &'static str {
        match self {
            SidePanel::Bookmarks => "Marks",
            p => p.label(),
        }
    }
}

/// What the Structure panel's tree was built from: file, edit version, template.
type StructKey = (String, u64, u64, Option<(String, u64)>);

/// What the Code panel shows.
#[derive(Clone, Copy, PartialEq)]
enum CodeView {
    Listing,
    Functions,
    References,
}

/// Results of analysing a program's code (built when the Code panel opens,
/// rebuilt when another file is shown or "Re-analyse" is clicked).
struct CodeIndex {
    key: (String, u64), // (document title, length) it was built for
    image: code::Image,
    functions: Vec<u64>,         // start addresses, sorted
    names: HashMap<u64, String>, // address -> name (imports and your renames)
    imports: usize,
    named_imports: usize,
}

/// Everything that belongs to one open file.
///
/// The *active* tab's state lives directly in HexEditor's fields (`self.doc`,
/// `self.cursor`, ...), so the rest of the code doesn't need to know about tabs.
/// The other tabs are "parked" in `HexEditor::tabs`; switching tabs swaps them.
#[derive(Default)]
struct TabState {
    doc: Option<Document>,
    cursor: u64,
    anchor: Option<u64>,
    low_nibble: bool,
    pane: Pane,
    scroll: UniformListScrollHandle, // each tab keeps its own scroll position
    compare: Option<Document>,
    compare_diff_count: u64,
    bookmarks: Vec<Bookmark>,
    patches: Vec<patch::NamedPatch>,
}

struct HexEditor {
    /// One entry per tab. The active tab's entry is an empty placeholder while
    /// its state is "unparked" into the fields below.
    tabs: Vec<TabState>,
    active_tab: usize,

    doc: Option<Document>,
    /// Cursor offset. Can equal the file length (the empty cell at the end),
    /// which is where typing appends.
    cursor: u64,
    /// Other end of the selection. Selection = anchor..=cursor (either order).
    anchor: Option<u64>,
    drag_start: Option<u64>, // set while the mouse is held down on a byte
    low_nibble: bool,        // in the hex column: next digit goes to the low nibble
    pane: Pane,
    insert_mode: bool,
    focus_handle: FocusHandle,
    scroll: UniformListScrollHandle,
    message: SharedString,
    open_menu: Option<usize>, // index into MENUS
    side_panel: Option<SidePanel>,
    big_endian: bool,
    hex_basis: bool,
    window_title: String,

    // View options
    bytes_per_row: u64,
    group_size: u64, // bytes shown together without a gap (1, 2, 4 or 8)
    offsets_hex: bool,
    encoding: Encoding,
    show_offset_column: bool,
    show_hex_column: bool,
    show_text_column: bool,

    // Analysis
    checksums: Vec<(&'static str, String)>, // results shown in the Checksums dialog
    stats: Option<analysis::Stats>,         // results shown in the Statistics dialog
    analysis_scope: String,                 // "Whole file" or "Selection (n bytes)"
    compare: Option<Document>,              // file being compared against
    compare_diff_count: u64,
    bookmarks: Vec<Bookmark>, // the active tab's bookmarks

    // Structure panel: which tree rows are expanded (paths like "1.4.0")
    expanded: std::collections::HashSet<String>,
    // The decoded structure, rebuilt when the file or the template changes.
    structure: Option<(StructKey, Result<templates::Parsed, String>)>,
    // Your template picked in the Structure panel and where it's applied
    // (None = detect the file type automatically).
    template_choice: Option<(String, u64)>,
    template_files: Vec<String>,
    /// Coloured byte ranges drawn behind the hex view (bookmarks, ELF tables),
    /// rebuilt every frame: (start, length, background colour).
    regions: Vec<(u64, u64, u32)>,

    // Value search panel
    value_type: ValueType,
    value_big_endian: bool,
    value_aligned: bool,
    value_input: Entity<InputState>,
    value_results: Vec<u64>,
    value_truncated: bool, // hit the result limit
    value_status: SharedString,
    value_scroll: UniformListScrollHandle,
    name_input: Entity<InputState>, // Add bookmark dialog

    // Editable data inspector: the row being edited and its text box
    inspector_edit: Option<ValueType>,
    inspector_input: Entity<InputState>,

    // Strings panel
    strings_found: Vec<strings::Found>,
    strings_filtered: Vec<usize>, // indices into strings_found matching the filter
    strings_min_len: usize,
    strings_filter_input: Entity<InputState>,
    strings_scroll: UniformListScrollHandle,
    strings_scanned: bool,

    // Patches
    patch_format: patch::Format,
    pending_patch: Vec<patch::Change>, // computed when the Export dialog opens
    patch_source: String,              // what the patch was diffed against

    // Minimap: what each block of the file contains, cached until the file changes
    show_minimap: bool,
    side_by_side: bool,              // show the compared file next to this one
    patches: Vec<patch::NamedPatch>, // the active tab's patch list
    patch_name_input: Entity<InputState>,
    dialog_scroll: ScrollHandle, // scroll position of long dialogs (shortcuts)
    minimap: Vec<analysis::BlockKind>,
    minimap_key: Option<(String, u64, u64)>, // (file, length, version) it was built for

    // Command palette
    palette_input: Entity<InputState>,
    palette_index: usize,             // highlighted row
    pending_command: Option<Command>, // run once the palette has closed

    // Code panel (PowerPC disassembly)
    code_anchor: u64, // file offset of the first listed instruction
    code_scroll: UniformListScrollHandle,
    code_last_cursor: Option<u64>, // scroll the list only when the cursor moves
    code_segments: Vec<(u64, u64, u64)>, // ELF (file offset, size, memory address)

    code_view: CodeView,
    code_index: Option<CodeIndex>,
    fn_filter_input: Entity<InputState>,
    fn_scroll: UniformListScrollHandle,
    refs_target: Option<u64>,
    refs: Vec<code::Xref>,
    refs_scroll: UniformListScrollHandle,
    rename_target: Option<u64>,       // function being renamed
    user_names: HashMap<u64, String>, // names you gave (saved in <file>.names)
    rename_input: Entity<InputState>,

    asm_edit: Option<u64>, // file offset of the instruction being edited
    asm_input: Entity<InputState>,

    // Tools: open disk / process memory
    disks: Vec<platform::DiskInfo>,
    processes: Vec<platform::ProcessInfo>,
    process_filter_input: Entity<InputState>,
    picked_process: Option<(u32, String)>,
    mem_regions: Vec<platform::Region>,

    // Window position and size, remembered between runs
    window_rect: Option<(f32, f32, f32, f32)>,
    maximized: bool,

    // Settings saved between runs (recent files, view options)
    recent: Vec<PathBuf>,
    saved_settings: settings::Settings,

    // Dialogs
    dialog: Option<DialogKind>,
    dialog_error: SharedString,
    search_hex: bool, // Find/Replace: true = hex values, false = text
    last_search: Option<Vec<u8>>,
    find_input: Entity<InputState>,
    replace_input: Entity<InputState>,
    offset_input: Entity<InputState>,
    count_input: Entity<InputState>,
    pattern_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl HexEditor {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut input = |placeholder: &'static str, default: &'static str| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(default)
            })
        };
        let find_input = input("Text or hex values to find", "");
        let replace_input = input("Replace with", "");
        let offset_input = input("e.g. 1F0, 0x1F0, or #496 for decimal", "");
        let count_input = input("Number of bytes (decimal, or 0x.. for hex)", "");
        let pattern_input = input("Hex bytes, e.g. 00 or DE AD BE EF", "00");
        let name_input = input("e.g. ammo count", "");
        let value_input = input("Value, e.g. 100 or 1.5", "");
        let inspector_input = input("", "");
        let strings_filter_input = input("Filter, e.g. lib or .sprx", "");
        let palette_input = input("Type a command, e.g. fill or checksum", "");
        let process_filter_input = input("Filter by name, e.g. rpcs3", "");
        let asm_input = input("e.g. li r3, 1  or  nop", "");
        let fn_filter_input = input("Filter functions, e.g. cellPad", "");
        let rename_input = input("New name", "");
        let patch_name_input = input("Name for the new patch, e.g. No recoil", "");

        // Pressing Enter in any dialog input acts like clicking OK.
        let mut subscriptions = Vec::new();
        for input in [
            &find_input,
            &replace_input,
            &offset_input,
            &count_input,
            &pattern_input,
            &name_input,
            &palette_input,
        ] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                |this: &mut Self, _, event: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = event {
                        if this.dialog.is_some() && this.dialog_ok(window, cx) {
                            window.close_dialog(cx);
                            this.dialog_closed(window, cx);
                        }
                    }
                },
            ));
        }

        // Pressing Enter in the value search box runs the search.
        subscriptions.push(cx.subscribe_in(
            &value_input,
            window,
            |this: &mut Self, _, event: &InputEvent, _, cx| {
                if let InputEvent::PressEnter { .. } = event {
                    this.run_value_search(cx);
                    cx.notify();
                }
            },
        ));

        // Editable inspector: Enter writes the value, clicking away cancels.
        subscriptions.push(cx.subscribe_in(
            &inspector_input,
            window,
            |this: &mut Self, _, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => {
                    this.write_inspector_value(cx);
                    window.focus(&this.focus_handle);
                    cx.notify();
                }
                InputEvent::Blur => {
                    this.inspector_edit = None;
                    cx.notify();
                }
                _ => {}
            },
        ));
        // Code panel: Enter assembles the typed instruction; clicking away cancels.
        subscriptions.push(cx.subscribe_in(
            &asm_input,
            window,
            |this: &mut Self, _, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => {
                    this.commit_asm(window, cx);
                    cx.notify();
                }
                InputEvent::Blur => {
                    this.asm_edit = None;
                    cx.notify();
                }
                _ => {}
            },
        ));
        // Functions list: re-filter as you type.
        subscriptions.push(cx.subscribe_in(
            &fn_filter_input,
            window,
            |_: &mut Self, _, event: &InputEvent, _, cx| {
                if let InputEvent::Change = event {
                    cx.notify();
                }
            },
        ));
        // Renaming a function: Enter saves, clicking away cancels.
        subscriptions.push(cx.subscribe_in(
            &rename_input,
            window,
            |this: &mut Self, _, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => {
                    this.commit_rename(cx);
                    window.focus(&this.focus_handle);
                    cx.notify();
                }
                InputEvent::Blur => {
                    this.rename_target = None;
                    cx.notify();
                }
                _ => {}
            },
        ));
        // Process picker: re-filter as you type.
        subscriptions.push(cx.subscribe_in(
            &process_filter_input,
            window,
            |_: &mut Self, _, event: &InputEvent, _, cx| {
                if let InputEvent::Change = event {
                    cx.notify();
                }
            },
        ));
        // Strings panel: re-filter as you type.
        subscriptions.push(cx.subscribe_in(
            &strings_filter_input,
            window,
            |this: &mut Self, _, event: &InputEvent, _, cx| {
                if let InputEvent::Change = event {
                    this.filter_strings(cx);
                    cx.notify();
                }
            },
        ));

        // Command palette: typing resets the highlight to the best match.
        subscriptions.push(cx.subscribe_in(
            &palette_input,
            window,
            |this: &mut Self, _, event: &InputEvent, _, cx| {
                if let InputEvent::Change = event {
                    this.palette_index = 0;
                    cx.notify();
                }
            },
        ));

        // View options and recent files from last time.
        let saved = settings::load();

        Self {
            tabs: vec![TabState::default()],
            active_tab: 0,
            doc: None,
            cursor: 0,
            anchor: None,
            drag_start: None,
            low_nibble: false,
            pane: Pane::Hex,
            insert_mode: false,
            focus_handle: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            message: crash_notice().unwrap_or_default().into(),
            open_menu: None,
            side_panel: SidePanel::ALL
                .into_iter()
                .find(|p| p.label() == saved.side_panel),
            big_endian: saved.big_endian,
            hex_basis: saved.hex_basis,
            window_title: String::new(),
            bytes_per_row: saved.bytes_per_row,
            group_size: saved.group_size,
            offsets_hex: saved.offsets_hex,
            encoding: if saved.windows_1252 {
                Encoding::Windows1252
            } else {
                Encoding::Ascii
            },
            show_offset_column: saved.show_offset_column,
            show_hex_column: saved.show_hex_column,
            show_text_column: saved.show_text_column,
            checksums: Vec::new(),
            stats: None,
            analysis_scope: String::new(),
            compare: None,
            compare_diff_count: 0,
            bookmarks: Vec::new(),
            expanded: ["0".to_string()].into_iter().collect(),
            structure: None,
            template_choice: None,
            template_files: Vec::new(),
            regions: Vec::new(),
            value_type: ValueType::I32,
            value_big_endian: false,
            value_aligned: true,
            value_input,
            value_results: Vec::new(),
            value_truncated: false,
            value_status: "".into(),
            value_scroll: UniformListScrollHandle::new(),
            name_input,
            inspector_edit: None,
            inspector_input,
            strings_found: Vec::new(),
            strings_filtered: Vec::new(),
            strings_min_len: 4,
            strings_filter_input,
            strings_scroll: UniformListScrollHandle::new(),
            strings_scanned: false,
            patch_format: patch::Format::Text,
            pending_patch: Vec::new(),
            patch_source: String::new(),
            recent: saved.recent.clone(),
            show_minimap: saved.show_minimap,
            side_by_side: true,
            patches: Vec::new(),
            patch_name_input,
            dialog_scroll: ScrollHandle::new(),
            minimap: Vec::new(),
            minimap_key: None,
            palette_input,
            palette_index: 0,
            pending_command: None,
            code_anchor: 0,
            code_scroll: UniformListScrollHandle::new(),
            code_last_cursor: None,
            code_segments: Vec::new(),
            code_view: CodeView::Listing,
            code_index: None,
            fn_filter_input,
            fn_scroll: UniformListScrollHandle::new(),
            refs_target: None,
            refs: Vec::new(),
            refs_scroll: UniformListScrollHandle::new(),
            rename_target: None,
            user_names: HashMap::new(),
            rename_input,
            asm_edit: None,
            asm_input,
            disks: Vec::new(),
            processes: Vec::new(),
            process_filter_input,
            picked_process: None,
            mem_regions: Vec::new(),
            window_rect: saved.window,
            maximized: saved.maximized,
            saved_settings: saved,
            dialog: None,
            dialog_error: "".into(),
            search_hex: false,
            last_search: None,
            find_input,
            replace_input,
            offset_input,
            count_input,
            pattern_input,
            _subscriptions: subscriptions,
        }
    }

    fn len(&self) -> u64 {
        self.doc.as_ref().map_or(0, |d| d.len())
    }

    fn is_dirty(&self) -> bool {
        self.doc.as_ref().is_some_and(|d| d.is_dirty())
    }

    fn row_count(&self) -> usize {
        if self.doc.is_none() {
            return 0;
        }
        // +1 so there's always a row holding the end-of-file cell
        (self.len() / self.bytes_per_row + 1) as usize
    }

    /// (start, length) of the selection, if any.
    fn selection(&self) -> Option<(u64, u64)> {
        let a = self.anchor?;
        let (lo, hi) = (a.min(self.cursor), a.max(self.cursor));
        let hi = hi.min(self.len().saturating_sub(1));
        (lo <= hi && lo < self.len()).then(|| (lo, hi - lo + 1))
    }

    /// The selection, or else the single byte under the cursor.
    fn target(&self) -> Option<(u64, u64)> {
        self.selection()
            .or((self.cursor < self.len()).then_some((self.cursor, 1)))
    }

    fn set_cursor(&mut self, offset: u64) {
        self.cursor = offset.min(self.len());
        self.low_nibble = false;
        // With ScrollStrategy::Top, GPUI only scrolls if the row is off-screen.
        self.scroll.scroll_to_item(
            (self.cursor / self.bytes_per_row) as usize,
            ScrollStrategy::Top,
        );
    }

    /// Select `count` bytes from `start`, cursor on the last one.
    fn select(&mut self, start: u64, count: u64) {
        self.anchor = Some(start);
        self.set_cursor(start + count.max(1) - 1);
    }

    // ---- Commands ---------------------------------------------------------

    fn is_enabled(&self, cmd: Command) -> bool {
        let has_doc = self.doc.is_some();
        let has_sel = self.selection().is_some();
        let has_target = self.target().is_some();
        // Disks and process memory can't grow or shrink; disks can't be edited at all.
        let can_resize = self.doc.as_ref().is_some_and(|d| d.can_resize());
        let writable = self.doc.as_ref().is_some_and(|d| !d.is_read_only());
        match cmd {
            C::Open | C::Exit | C::Panel(_) | C::OpenDisk | C::OpenProcess => true,
            C::Cut => has_sel && can_resize,
            C::Delete => has_target && can_resize,
            C::PasteInsert | C::InsertBytes | C::Replace | C::ToggleInsertMode => can_resize,
            C::PasteWrite | C::ImportPatch => writable,
            C::FillSelection => has_sel && writable,
            C::SaveSelection => has_target,
            C::InsertFile | C::Assemble => writable,
            C::FindReferences => has_doc,
            C::AddBookmark => self.doc.as_ref().is_some_and(|d| d.is_file()),
            C::ExportPatch => has_doc,
            C::OpenRecent(i) => i < self.recent.len(),
            C::ClearRecent => !self.recent.is_empty(),
            C::BytesPerRow(_)
            | C::GroupSize(_)
            | C::OffsetsHex(_)
            | C::TextEncoding(_)
            | C::ToggleOffsetColumn => true,
            // Don't allow hiding both the hex and text columns.
            C::ToggleHexColumn => !self.show_hex_column || self.show_text_column,
            C::ToggleTextColumn => !self.show_text_column || self.show_hex_column,
            C::Checksums | C::Statistics | C::CompareWith => has_doc,
            C::NextTab | C::PrevTab => self.tabs.len() > 1,
            C::CommandPalette
            | C::ToggleMinimap
            | C::Theme(_)
            | C::Accent(_)
            | C::About
            | C::Shortcuts
            | C::OpenDataFolder => true,
            C::ToggleSideBySide => has_doc && self.compare.is_some(),
            C::NextDifference | C::PrevDifference | C::StopComparing => {
                has_doc && self.compare.is_some()
            }
            C::Save => self.is_dirty(),
            C::Undo => self.doc.as_ref().is_some_and(|d| d.can_undo()),
            C::Redo => self.doc.as_ref().is_some_and(|d| d.can_redo()),
            C::Copy | C::CopyAsHex | C::CopyAsC | C::CopyAsRust => has_target,
            C::FindNext | C::FindPrev => has_doc && self.last_search.is_some(),
            C::Close
            | C::SaveAs
            | C::SelectBlock
            | C::SelectAll
            | C::CopyOffset
            | C::Find
            | C::GoTo
            | C::GoToStart
            | C::GoToEnd => has_doc,
        }
    }

    fn is_checked(&self, cmd: Command) -> bool {
        match cmd {
            C::Panel(p) => self.side_panel == Some(p),
            C::ToggleMinimap => self.show_minimap,
            C::ToggleSideBySide => self.side_by_side,
            C::Theme(light) => theme::is_light() == light,
            C::Accent(i) => theme::accent_index() == i,
            C::ToggleInsertMode => self.insert_mode,
            C::BytesPerRow(n) => self.bytes_per_row == n,
            C::GroupSize(n) => self.group_size == n,
            C::OffsetsHex(hex) => self.offsets_hex == hex,
            C::TextEncoding(e) => self.encoding == e,
            C::ToggleOffsetColumn => self.show_offset_column,
            C::ToggleHexColumn => self.show_hex_column,
            C::ToggleTextColumn => self.show_text_column,
            _ => false,
        }
    }

    fn run(&mut self, cmd: Command, window: &mut Window, cx: &mut Context<Self>) {
        self.open_menu = None;
        if !self.is_enabled(cmd) {
            cx.notify();
            return;
        }
        self.message = "".into();
        match cmd {
            C::Open => self.open_dialog(cx),
            C::Close => self.close_tab(),
            C::NextTab => {
                let next = (self.active_tab + 1) % self.tabs.len();
                self.switch_tab(next);
            }
            C::PrevTab => {
                let prev = (self.active_tab + self.tabs.len() - 1) % self.tabs.len();
                self.switch_tab(prev);
            }
            C::Save => {
                if let Some(doc) = self.doc.as_mut() {
                    self.message = match doc.save() {
                        Ok(()) => "Saved".into(),
                        Err(e) => format!("Save failed: {e}").into(),
                    };
                }
            }
            C::SaveAs => self.save_as_dialog(cx),
            C::Exit => {
                if let Some(i) = self.first_dirty_tab() {
                    self.switch_tab(i);
                    self.message = "This tab has unsaved changes: save or undo them first".into();
                } else {
                    cx.quit();
                }
            }
            C::Undo => {
                if let Some(o) = self.doc.as_mut().and_then(|d| d.undo()) {
                    self.anchor = None;
                    self.set_cursor(o);
                }
            }
            C::Redo => {
                if let Some(o) = self.doc.as_mut().and_then(|d| d.redo()) {
                    self.anchor = None;
                    self.set_cursor(o);
                }
            }
            C::Copy => {
                self.copy(cx, |bytes, pane| match pane {
                    Pane::Hex => format::to_hex(bytes),
                    Pane::Text => String::from_utf8_lossy(bytes).into_owned(),
                });
            }
            C::CopyAsHex => {
                self.copy(cx, |b, _| format::to_hex(b));
            }
            C::CopyAsC => {
                self.copy(cx, |b, _| format::to_c_array(b));
            }
            C::CopyAsRust => {
                self.copy(cx, |b, _| format::to_rust_array(b));
            }
            C::Cut => {
                if self.copy(cx, |bytes, pane| match pane {
                    Pane::Hex => format::to_hex(bytes),
                    Pane::Text => String::from_utf8_lossy(bytes).into_owned(),
                }) {
                    self.delete_target();
                }
            }
            C::Delete => self.delete_target(),
            C::PasteInsert => self.paste(false, cx),
            C::PasteWrite => self.paste(true, cx),
            C::SelectAll => {
                let len = self.len();
                if len > 0 {
                    self.select(0, len);
                }
            }
            C::CopyOffset => {
                cx.write_to_clipboard(ClipboardItem::new_string(format!("{:X}", self.cursor)));
                self.message = "Offset copied".into();
            }
            C::ToggleInsertMode => self.insert_mode = !self.insert_mode,
            C::FindNext => {
                self.find_next(true);
            }
            C::FindPrev => {
                self.find_next(false);
            }
            C::GoToStart => {
                self.anchor = None;
                self.set_cursor(0);
            }
            C::GoToEnd => {
                self.anchor = None;
                self.set_cursor(u64::MAX);
            }
            C::Panel(p) => {
                // Choosing the open panel again hides it.
                self.side_panel = if self.side_panel == Some(p) {
                    None
                } else {
                    Some(p)
                };
            }
            C::AddBookmark => self.show_dialog(DialogKind::AddBookmark, window, cx),
            C::ExportPatch => {
                if self.prepare_patch() {
                    self.show_dialog(DialogKind::ExportPatch, window, cx);
                }
            }
            C::ImportPatch => self.import_patch_dialog(cx),
            C::SaveSelection => self.save_selection_dialog(cx),
            C::InsertFile => self.insert_file_dialog(cx),
            C::FindReferences => {
                self.side_panel = Some(SidePanel::Code);
                self.ensure_code_index();
                let target = self.code_address(self.cursor & !3);
                self.show_references(target);
            }
            C::Assemble => {
                self.side_panel = Some(SidePanel::Code);
                let at = self.cursor.min(self.len().saturating_sub(1)) & !3;
                self.start_asm_edit(at, window, cx);
            }
            C::OpenDisk => {
                self.disks = platform::list_disks();
                self.show_dialog(DialogKind::OpenDisk, window, cx);
            }
            C::OpenProcess => {
                self.processes = platform::list_processes();
                self.picked_process = None;
                self.mem_regions.clear();
                self.show_dialog(DialogKind::OpenProcess, window, cx);
            }
            C::OpenRecent(i) => {
                if let Some(path) = self.recent.get(i).cloned() {
                    self.open_path(path);
                }
            }
            C::ClearRecent => self.recent.clear(),
            C::ToggleMinimap => self.show_minimap = !self.show_minimap,
            C::ToggleSideBySide => self.side_by_side = !self.side_by_side,
            C::Theme(light) => {
                theme::set(light, theme::accent_index());
                // gpui-component's text boxes and dialogs follow along.
                let mode = if light {
                    ThemeMode::Light
                } else {
                    ThemeMode::Dark
                };
                Theme::change(mode, Some(window), cx);
                window.refresh();
            }
            C::Accent(i) => {
                theme::set(theme::is_light(), i);
                window.refresh();
            }
            C::About => self.show_dialog(DialogKind::About, window, cx),
            C::Shortcuts => self.show_dialog(DialogKind::Shortcuts, window, cx),
            C::OpenDataFolder => {
                if let Some(dir) = settings::config_dir() {
                    let _ = std::fs::create_dir_all(&dir);
                    open_in_system(&dir);
                }
            }
            C::CommandPalette => {
                self.palette_index = 0;
                self.show_dialog(DialogKind::CommandPalette, window, cx);
            }
            C::Find => self.show_dialog(DialogKind::Find, window, cx),
            C::Replace => self.show_dialog(DialogKind::Replace, window, cx),
            C::GoTo => self.show_dialog(DialogKind::GoTo, window, cx),
            C::InsertBytes => self.show_dialog(DialogKind::InsertBytes, window, cx),
            C::FillSelection => self.show_dialog(DialogKind::FillSelection, window, cx),
            C::SelectBlock => self.show_dialog(DialogKind::SelectBlock, window, cx),
            // View
            C::BytesPerRow(n) => {
                self.bytes_per_row = n;
                self.group_size = self.group_size.min(n);
                self.set_cursor(self.cursor); // keep the cursor's row in view
            }
            C::GroupSize(n) => self.group_size = n.min(self.bytes_per_row),
            C::OffsetsHex(hex) => self.offsets_hex = hex,
            C::TextEncoding(e) => self.encoding = e,
            C::ToggleOffsetColumn => self.show_offset_column = !self.show_offset_column,
            C::ToggleHexColumn => {
                self.show_hex_column = !self.show_hex_column;
                if !self.show_hex_column {
                    self.pane = Pane::Text;
                }
            }
            C::ToggleTextColumn => {
                self.show_text_column = !self.show_text_column;
                if !self.show_text_column {
                    self.pane = Pane::Hex;
                }
            }
            // Analysis
            C::Checksums => {
                self.compute_checksums();
                self.show_dialog(DialogKind::Checksums, window, cx);
            }
            C::Statistics => {
                self.compute_stats();
                self.show_dialog(DialogKind::Statistics, window, cx);
            }
            C::CompareWith => self.compare_dialog(cx),
            C::NextDifference => self.goto_difference(true),
            C::PrevDifference => self.goto_difference(false),
            C::StopComparing => {
                self.compare = None;
                self.message = "Stopped comparing".into();
            }
        }
        cx.notify();
    }

    // ---- Bookmarks, value search and structure ----------------------------

    fn save_bookmarks(&mut self) {
        let Some(doc) = self.doc.as_ref().filter(|d| d.is_file()) else {
            return;
        };
        if let Err(e) = bookmarks::save(doc.path(), &self.bookmarks) {
            self.message = format!("Couldn't save bookmarks: {e}").into();
        }
    }

    /// Search the whole file for the value typed in the Value search panel.
    fn run_value_search(&mut self, cx: &mut Context<Self>) {
        let text = self.value_input.read(cx).value().to_string();
        let (ty, be, aligned) = (self.value_type, self.value_big_endian, self.value_aligned);
        let needle = match values::parse_needle(ty, &text, be) {
            Ok(n) => n,
            Err(e) => {
                self.value_status = e.into();
                return;
            }
        };
        let Some(doc) = self.doc.as_mut() else { return };
        const CHUNK: usize = 1024 * 1024;
        let size = ty.size();
        // Each chunk overlaps the next by size-1 bytes so values that straddle
        // a chunk boundary are still found (each start offset is checked once).
        let mut buf = vec![0u8; CHUNK + size - 1];
        let mut results = Vec::new();
        let mut pos = 0;
        while pos < doc.len() && results.len() < VALUE_RESULT_LIMIT {
            let got = doc.read_into(pos, &mut buf);
            values::scan_chunk(
                &buf[..got],
                pos,
                ty,
                &needle,
                be,
                aligned,
                &mut results,
                VALUE_RESULT_LIMIT,
            );
            pos += CHUNK as u64;
        }
        self.value_truncated = results.len() >= VALUE_RESULT_LIMIT;
        self.value_status = match results.len() {
            0 => "No matches".into(),
            n if self.value_truncated => format!("Showing the first {n} matches").into(),
            n => format!("{n} match(es)").into(),
        };
        self.value_results = results;
        self.value_scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    /// Parse the current file as ELF (cheap: only the headers are read).
    fn parse_elf(&mut self) -> Option<elf::Elf> {
        let doc = self.doc.as_mut()?;
        let len = doc.len();
        let mut read = |offset: u64, count: usize| doc.read_range(offset, count);
        elf::parse(&mut read, len)
    }

    /// Work out which byte ranges get a coloured background this frame.
    fn build_regions(&mut self) {
        let mut regions = Vec::new();
        if self.side_panel == Some(SidePanel::Structure) {
            self.ensure_structure();
            if let Some((_, Ok(parsed))) = &self.structure {
                for (i, n) in parsed.nodes.iter().enumerate() {
                    let color = STRUCT_COLORS[i % STRUCT_COLORS.len()];
                    regions.push((n.offset, n.size, tint(color, 0.17)));
                }
            }
        }
        // Bookmarks come last so they win where they overlap.
        for b in &self.bookmarks {
            let color = BOOKMARK_COLORS[b.color % BOOKMARK_COLORS.len()];
            regions.push((b.offset, b.len.max(1), tint(color, 0.28)));
        }
        self.regions = regions;
    }

    // ---- Disks and process memory ------------------------------------------

    /// Show a disk or memory region in a new tab (like opening a file).
    fn open_raw(&mut self, doc: Document) {
        if self.doc.is_some() {
            self.new_tab();
        }
        self.doc = Some(doc);
        self.bookmarks.clear();
        self.patches.clear();
        self.insert_mode = false; // only overwriting makes sense here
        self.pane = Pane::Hex;
        self.anchor = None;
        self.set_cursor(0);
    }

    fn open_disk(&mut self, path: &str, label: &str) {
        match platform::open_disk(path) {
            Ok((source, len)) => {
                let title = format!("{label} (read-only)");
                self.open_raw(Document::from_raw(title, len, 0, source, true));
                self.message = format!("Opened {label}, {} (read-only)", human_size(len)).into();
            }
            Err(e) => {
                self.message = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    "Access denied: run Project HxD as administrator to open disks".into()
                } else {
                    format!("Can't open {label}: {e}").into()
                };
            }
        }
    }

    fn pick_process(&mut self, pid: u32, name: String) {
        match platform::list_regions(pid) {
            Ok(regions) => {
                self.mem_regions = regions;
                self.picked_process = Some((pid, name));
                self.dialog_error = "".into();
            }
            Err(e) => {
                self.dialog_error = format!(
                    "Can't read {name}'s memory: {e}. Try running Project HxD as administrator."
                )
                .into();
            }
        }
    }

    fn open_region(&mut self, index: usize) {
        let Some((pid, name)) = self.picked_process.clone() else {
            return;
        };
        let Some(r) = self.mem_regions.get(index) else {
            return;
        };
        let (base, size, writable) = (r.base, r.size, r.writable);
        match platform::open_region(pid, base, size, writable) {
            Ok((source, can_write)) => {
                let title = format!("{name} @ {base:X}");
                self.open_raw(Document::from_raw(title, size, base, source, !can_write));
                self.message = format!(
                    "{name}: {} at {base:X}{}. Offsets show memory addresses; Ctrl+S writes edits back.",
                    human_size(size),
                    if can_write { "" } else { " (read-only)" }
                )
                .into();
            }
            Err(e) => self.message = format!("Can't read that region: {e}").into(),
        }
    }

    // ---- Editable data inspector -----------------------------------------

    /// Start editing an inspector row: fill the text box with the current value.
    fn edit_inspector_row(
        &mut self,
        ty: ValueType,
        current: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.inspector_edit = Some(ty);
        self.inspector_input.update(cx, |input, cx| {
            input.set_value(current, window, cx);
            input.focus(window, cx);
        });
    }

    /// Enter pressed in the inspector's text box: write the value at the cursor.
    fn write_inspector_value(&mut self, cx: &mut Context<Self>) {
        let Some(ty) = self.inspector_edit.take() else {
            return;
        };
        let mut text = self.inspector_input.read(cx).value().trim().to_string();
        // With "Show integers in hex" on, plain digits mean hex.
        let is_float = matches!(ty, ValueType::F32 | ValueType::F64);
        if self.hex_basis && !is_float && !text.contains("0x") && !text.contains("0X") {
            text = match text.strip_prefix('-') {
                Some(rest) => format!("-0x{rest}"),
                None => format!("0x{text}"),
            };
        }
        match values::encode(ty, &text, self.big_endian) {
            Ok(bytes) => {
                let at = self.cursor;
                if let Some(doc) = self.doc.as_mut() {
                    doc.overwrite(at, &bytes);
                }
                self.message =
                    format!("Wrote {} at {at:X} ({} bytes)", ty.name(), bytes.len()).into();
            }
            Err(e) => self.message = e.into(),
        }
    }

    // ---- Strings panel -----------------------------------------------------

    fn scan_strings(&mut self, cx: &mut Context<Self>) {
        let mut scanner = strings::Scanner::new(self.strings_min_len, 50_000);
        let len = self.len();
        // for_each_chunk passes the file in order, so the scanner tracks offsets itself.
        self.for_each_chunk(0, len, |chunk| scanner.feed_next(chunk));
        scanner.finish();
        self.strings_found = std::mem::take(&mut scanner.found);
        self.strings_scanned = true;
        self.filter_strings(cx);
        self.strings_scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    fn filter_strings(&mut self, cx: &mut Context<Self>) {
        let filter = self.strings_filter_input.read(cx).value().to_lowercase();
        self.strings_filtered = self
            .strings_found
            .iter()
            .enumerate()
            .filter(|(_, f)| filter.is_empty() || f.text.to_lowercase().contains(&filter))
            .map(|(i, _)| i)
            .collect();
    }

    // ---- Patches -----------------------------------------------------------

    /// Work out what changed, ready for the Export patch dialog.
    /// Compares against the file being compared (Analysis > Compare) if any,
    /// otherwise against the file on disk (i.e. your unsaved edits).
    fn prepare_patch(&mut self) -> bool {
        let Some(path) = self.doc.as_ref().map(|d| d.path().to_path_buf()) else {
            return false;
        };
        let mut from_disk;
        let (baseline, source): (&mut Document, String) = if let Some(other) = self.compare.as_mut()
        {
            let name = other
                .path()
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            (other, format!("differences from {name}"))
        } else if self
            .doc
            .as_ref()
            .is_some_and(|d| d.is_dirty() && d.is_file())
        {
            from_disk = match Document::open(&path) {
                Ok(d) => d,
                Err(e) => {
                    self.message = format!("Can't read the original file: {e}").into();
                    return false;
                }
            };
            (&mut from_disk, "your unsaved edits".to_string())
        } else {
            self.message =
                "Nothing to export: make some edits first, or use Analysis > Compare with file \
                            to compare against the original"
                    .into();
            return false;
        };

        let Some(doc) = self.doc.as_mut() else {
            return false;
        };
        const CHUNK: usize = 1024 * 1024;
        let mut changes = Vec::new();
        let (mut old, mut new) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
        let mut pos = 0;
        while pos < doc.len() {
            let n_new = doc.read_into(pos, &mut new);
            let n_old = baseline.read_into(pos, &mut old[..n_new]);
            patch::diff_chunk(&old[..n_old], &new[..n_new], pos, &mut changes);
            let changed_bytes: usize = changes.iter().map(|c| c.new.len()).sum();
            if changed_bytes > 16 * 1024 * 1024 {
                self.message = "Too many changes for a patch (over 16 MiB). Bytes inserted or deleted \
                                in the middle shift everything after them; patches suit overwrite edits."
                    .into();
                return false;
            }
            pos += n_new as u64;
            if n_new == 0 {
                break;
            }
        }
        if changes.is_empty() {
            self.message = format!("No differences found ({source})").into();
            return false;
        }
        self.pending_patch = changes;
        self.patch_source = source;
        true
    }

    /// File offset -> memory address mapping for RPCS3 patches (from the ELF).
    fn rpcs3_segments(&mut self) -> Vec<patch::Segment> {
        self.parse_elf()
            .map(|elf| {
                elf.program_headers
                    .iter()
                    .filter_map(|g| {
                        let (file_offset, file_size) = g.data?;
                        Some(patch::Segment {
                            file_offset,
                            file_size,
                            vaddr: g.addr,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    // ---- Patch manager ----

    fn save_patches(&mut self) {
        let Some(doc) = self.doc.as_ref().filter(|d| d.is_file()) else {
            return;
        };
        if let Err(e) = patch::save_set(doc.path(), &self.patches) {
            self.message = format!("Couldn't save the patch list: {e}").into();
        }
    }

    /// Turn your edits (all of them, or those in the selection) into a named
    /// patch. Edits are found the same way as File > Export patch: against
    /// the compared file if there is one, otherwise against the file on disk.
    fn add_patch(&mut self, only_selection: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.doc.as_ref().is_none_or(|d| !d.is_file()) {
            self.message = "Patches can only be kept for files".into();
            return;
        }
        let selection = self.selection();
        if only_selection && selection.is_none() {
            self.message = "Select the bytes for the patch first".into();
            return;
        }
        if !self.prepare_patch() {
            return; // prepare_patch explains why
        }
        let mut changes = std::mem::take(&mut self.pending_patch);
        if let (true, Some((start, count))) = (only_selection, selection) {
            changes = patch::clip(&changes, start, start + count);
            if changes.is_empty() {
                self.message = "None of your edits are inside the selection".into();
                return;
            }
        }
        let typed = self.patch_name_input.read(cx).value().trim().to_string();
        let name = if typed.is_empty() {
            format!("Patch {}", self.patches.len() + 1)
        } else {
            typed
        };
        let bytes: usize = changes.iter().map(|c| c.new.len()).sum();
        self.message = format!(
            "Added \"{name}\": {} change(s), {bytes} byte(s)",
            changes.len()
        )
        .into();
        self.patches.push(patch::NamedPatch { name, changes });
        self.patch_name_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.save_patches();
    }

    fn patch_state(&mut self, i: usize) -> patch::State {
        let (Some(doc), Some(p)) = (self.doc.as_mut(), self.patches.get(i)) else {
            return patch::State::Mixed;
        };
        let mut read = |o: u64, n: usize| doc.read_range(o, n);
        patch::state(p, &mut read)
    }

    /// Switch a patch on (write its new bytes) or off (write the old ones back).
    fn toggle_patch(&mut self, i: usize) {
        let state = self.patch_state(i);
        let Some(p) = self.patches.get(i) else { return };
        let Some(doc) = self.doc.as_mut() else { return };
        if doc.is_read_only() {
            self.message = "This can't be changed (read-only)".into();
            return;
        }
        let turn_off = state == patch::State::On;
        if turn_off && p.changes.iter().any(|c| c.old.is_empty()) {
            self.message =
                "This patch doesn't know the original bytes, so it can't be switched off".into();
            return;
        }
        let edits: Vec<(u64, Vec<u8>)> = p
            .changes
            .iter()
            .map(|c| {
                (
                    c.offset,
                    if turn_off {
                        c.old.clone()
                    } else {
                        c.new.clone()
                    },
                )
            })
            .collect();
        doc.overwrite_many(&edits);
        self.message = format!(
            "\"{}\" switched {}. Save the file to keep it; Ctrl+Z undoes it.",
            p.name,
            if turn_off { "off" } else { "on" }
        )
        .into();
    }

    fn export_patches_rpcs3(&mut self, cx: &mut Context<Self>) {
        if self.patches.is_empty() {
            self.message = "No patches to export yet".into();
            return;
        }
        let segments = self.rpcs3_segments();
        if segments.is_empty() {
            self.message =
                "RPCS3 patches need an ELF file (decrypted EBOOT) to work out addresses".into();
            return;
        }
        let Some(doc) = &self.doc else { return };
        let name = doc
            .path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let list: Vec<(&str, &[patch::Change])> = self
            .patches
            .iter()
            .map(|p| (p.name.as_str(), p.changes.as_slice()))
            .collect();
        let content = match patch::to_rpcs3_set(&list, &segments, &name) {
            Ok(c) => c,
            Err(e) => {
                self.message = e.into();
                return;
            }
        };
        let dir = doc
            .path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let answer = cx.prompt_for_new_path(&dir, Some("patch.yml"));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                this.message = match std::fs::write(&path, &content) {
                    Ok(()) => format!("RPCS3 patches saved: {}", path.display()).into(),
                    Err(e) => format!("Couldn't save: {e}").into(),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn render_patches(&mut self, cx: &mut Context<Self>) -> Div {
        if self.doc.as_ref().is_none_or(|d| !d.is_file()) {
            return Self::panel_hint("Open a file to keep a list of patches for it.");
        }
        let has_selection = self.selection().is_some();
        let controls = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(10.))
            .font_family(UI_FONT)
            .text_size(px(12.))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .child(Input::new(&self.patch_name_input))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(6.))
                    .child(small_button(
                        "patch-add",
                        "Add from my edits",
                        cx,
                        |this, window, cx| this.add_patch(false, window, cx),
                    ))
                    .when(has_selection, |d| {
                        d.child(small_button(
                            "patch-add-sel",
                            "Add edits in selection",
                            cx,
                            |this, window, cx| this.add_patch(true, window, cx),
                        ))
                    }),
            )
            .child(div().text_color(rgb(FAINT())).child(
                "Edit some bytes (or assemble an instruction), name it, then add it. \
                 Click a switch to put the original bytes back or apply the patch again.",
            ));

        let mut list = div().flex().flex_col().py(px(4.));
        for i in 0..self.patches.len() {
            let state = self.patch_state(i);
            let p = &self.patches[i];
            let bytes: usize = p.changes.iter().map(|c| c.new.len()).sum();
            let first = p.changes.first().map(|c| (c.offset, c.new.len() as u64));
            let detail = format!(
                "{} change(s), {bytes} byte(s){}",
                p.changes.len(),
                if state == patch::State::Mixed {
                    " · partly applied"
                } else {
                    ""
                }
            );
            list = list.child(
                div()
                    .id(("patch", i))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .mx(px(6.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(5.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE())))
                    .font_family(UI_FONT)
                    .child(
                        div()
                            .flex_none()
                            .child(switch(("patch-on", i), state == patch::State::On, cx, move |this| {
                                this.toggle_patch(i)
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(div().whitespace_nowrap().child(p.name.clone()))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(if state == patch::State::Mixed {
                                        DIFF_FG()
                                    } else {
                                        DIM()
                                    }))
                                    .child(detail),
                            ),
                    )
                    .child(
                        div()
                            .id(("patch-delete", i))
                            .p(px(4.))
                            .rounded(px(4.))
                            .hover(|s| s.bg(rgb(HOVER())))
                            .child(svg().path("icons/delete.svg").size(px(12.)).text_color(rgb(DIM())))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    if i < this.patches.len() {
                                        let p = this.patches.remove(i);
                                        this.message = format!(
                                            "Removed \"{}\" from the list (the bytes weren't changed)",
                                            p.name
                                        )
                                        .into();
                                        this.save_patches();
                                    }
                                    cx.notify();
                                }),
                            ),
                    )
                    // Click the row: go to the patch's first change.
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                            if let Some((offset, len)) = first {
                                this.select(offset, len);
                            }
                            cx.notify();
                        }),
                    ),
            );
        }
        if self.patches.is_empty() {
            list = list.child(Self::panel_hint(
                "No patches yet. They're saved next to the file (as .patches), so they're \
                 here next time you open it.",
            ));
        }
        let footer = div()
            .flex()
            .flex_row()
            .gap(px(6.))
            .p(px(10.))
            .border_t_1()
            .border_color(rgb(BORDER()))
            .child(small_button(
                "patch-rpcs3",
                "Export all to RPCS3",
                cx,
                |this, _, cx| this.export_patches_rpcs3(cx),
            ));

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(controls)
            .child(
                div()
                    .id("patch-rows")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(list),
            )
            .child(footer)
    }

    /// After the Export dialog: ask where to save, then write the patch.
    fn save_patch_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(doc) = &self.doc else { return };
        let format = self.patch_format;
        let file_name = doc
            .path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let content: Result<Vec<u8>, String> = match format {
            patch::Format::Text => Ok(patch::to_text(&self.pending_patch, &file_name).into_bytes()),
            patch::Format::Ips => patch::to_ips(&self.pending_patch),
            patch::Format::Rpcs3 => {
                let segments = self.rpcs3_segments();
                if segments.is_empty() {
                    Err(
                        "RPCS3 patches need an ELF file (decrypted EBOOT) to work out addresses"
                            .into(),
                    )
                } else {
                    let Some(doc) = &self.doc else { return };
                    let name = doc
                        .path()
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    patch::to_rpcs3(&self.pending_patch, &segments, &name).map(String::into_bytes)
                }
            }
        };
        let content = match content {
            Ok(c) => c,
            Err(e) => {
                self.message = e.into();
                return;
            }
        };
        let Some(doc) = &self.doc else { return };
        let dir = doc
            .path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let stem = doc
            .path()
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let suggested = format!("{stem}.{}", format.extension());
        let answer = cx.prompt_for_new_path(&dir, Some(suggested.as_str()));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                this.message = match std::fs::write(&path, &content) {
                    Ok(()) => format!("Patch saved: {}", path.display()).into(),
                    Err(e) => format!("Couldn't save the patch: {e}").into(),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn import_patch_dialog(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Apply patch".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            this.update(cx, |this, cx| {
                this.apply_patch_file(&path);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn apply_patch_file(&mut self, path: &std::path::Path) {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                self.message = format!("Can't read the patch: {e}").into();
                return;
            }
        };
        let parsed = if data.starts_with(b"PATCH") {
            patch::parse_ips(&data)
        } else if String::from_utf8_lossy(&data).contains("Version:") {
            Err(
                "RPCS3 patches are applied by the emulator, not to the file. \
                 Use a Text or IPS patch here."
                    .into(),
            )
        } else {
            patch::parse_text(&String::from_utf8_lossy(&data))
        };
        let changes = match parsed {
            Ok(c) => c,
            Err(e) => {
                self.message = e.into();
                return;
            }
        };
        let Some(doc) = self.doc.as_mut() else { return };
        // Text patches record the old bytes: check them so a patch for a
        // different file (or one already applied) isn't applied by mistake.
        let mismatches = changes
            .iter()
            .filter(|c| !c.old.is_empty() && doc.read_range(c.offset, c.old.len()) != c.old)
            .count();
        if mismatches > 0 {
            self.message = format!(
                "{mismatches} change(s) don't match this file's current bytes (wrong file, or \
                 already applied?). Nothing was changed."
            )
            .into();
            return;
        }
        let edits: Vec<(u64, Vec<u8>)> =
            changes.iter().map(|c| (c.offset, c.new.clone())).collect();
        doc.overwrite_many(&edits);
        let first = changes[0].offset;
        self.anchor = None;
        self.select(first, changes[0].new.len() as u64);
        self.message = format!(
            "Applied {} change(s). Ctrl+Z undoes them all.",
            changes.len()
        )
        .into();
    }

    /// The settings as they are now; saved when they differ from last time.
    fn current_settings(&self) -> settings::Settings {
        settings::Settings {
            recent: self.recent.clone(),
            bytes_per_row: self.bytes_per_row,
            group_size: self.group_size,
            offsets_hex: self.offsets_hex,
            windows_1252: self.encoding == Encoding::Windows1252,
            show_offset_column: self.show_offset_column,
            show_hex_column: self.show_hex_column,
            show_text_column: self.show_text_column,
            side_panel: self.side_panel.map_or("", |p| p.label()).to_string(),
            big_endian: self.big_endian,
            hex_basis: self.hex_basis,
            show_minimap: self.show_minimap,
            window: self.window_rect,
            maximized: self.maximized,
            light_theme: theme::is_light(),
            accent: theme::accent_index(),
        }
    }

    // ---- Analysis ---------------------------------------------------------

    /// The selection, or else the whole file, plus a label saying which.
    fn analysis_range(&self) -> (u64, u64, String) {
        match self.selection() {
            Some((start, count)) => (start, count, format!("Selection ({count} bytes)")),
            None => (0, self.len(), format!("Whole file ({} bytes)", self.len())),
        }
    }

    /// Feed `count` bytes from `start` to `f`, one 1 MiB chunk at a time.
    fn for_each_chunk(&mut self, start: u64, count: u64, mut f: impl FnMut(&[u8])) {
        let Some(doc) = self.doc.as_mut() else { return };
        let mut buf = vec![0u8; 1024 * 1024];
        let mut pos = start;
        let end = start + count;
        while pos < end {
            let n = (buf.len() as u64).min(end - pos) as usize;
            let got = doc.read_into(pos, &mut buf[..n]);
            if got == 0 {
                break;
            }
            f(&buf[..got]);
            pos += got as u64;
        }
    }

    fn compute_checksums(&mut self) {
        let (start, count, scope) = self.analysis_range();
        let mut sum8: u8 = 0;
        let mut sum16: u16 = 0;
        let mut crc = analysis::Crc32::new();
        let mut md5 = md5::Md5::new();
        let mut sha1 = sha1::Sha1::new();
        let mut sha256 = sha2::Sha256::new();
        self.for_each_chunk(start, count, |chunk| {
            for &b in chunk {
                sum8 = sum8.wrapping_add(b);
                sum16 = sum16.wrapping_add(b as u16);
            }
            crc.update(chunk);
            md5.update(chunk);
            sha1.update(chunk);
            sha256.update(chunk);
        });
        self.analysis_scope = scope;
        self.checksums = vec![
            ("Checksum-8", format!("{sum8:02X}")),
            ("Checksum-16", format!("{sum16:04X}")),
            ("CRC-32", format!("{:08X}", crc.finish())),
            ("MD5", format!("{:X}", md5.finalize())),
            ("SHA-1", format!("{:X}", sha1.finalize())),
            ("SHA-256", format!("{:X}", sha256.finalize())),
        ];
    }

    fn compute_stats(&mut self) {
        let (start, count, scope) = self.analysis_range();
        let mut stats = analysis::Stats::new();
        self.for_each_chunk(start, count, |chunk| stats.add(chunk));
        self.analysis_scope = scope;
        self.stats = Some(stats);
    }

    /// Ask for a second file and start comparing against it.
    fn compare_dialog(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Compare".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            this.update(cx, |this, cx| {
                this.start_compare(path);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn start_compare(&mut self, path: PathBuf) {
        let mut other = match Document::open(&path) {
            Ok(d) => d,
            Err(e) => {
                self.message = format!("Can't open {}: {e}", path.display()).into();
                return;
            }
        };
        let Some(doc) = self.doc.as_mut() else { return };
        let count = document::count_differences(doc, &mut other);
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        self.message = if count == 0 {
            format!("Identical to {name}").into()
        } else {
            format!("{count} byte(s) differ from {name}. F6 = next difference").into()
        };
        self.compare = Some(other);
        self.compare_diff_count = count;
        if count > 0 {
            self.anchor = None;
            self.set_cursor(0);
            self.goto_difference(true);
        }
    }

    /// Select the next (or previous) run of bytes that differ from the compared file.
    fn goto_difference(&mut self, forward: bool) {
        let (sel_start, sel_end) = match self.selection() {
            Some((s, n)) => (s, s + n),
            None => (self.cursor, self.cursor),
        };
        let (Some(doc), Some(other)) = (self.doc.as_mut(), self.compare.as_mut()) else {
            return;
        };
        let found = if forward {
            document::next_difference(doc, other, sel_end)
        } else {
            document::prev_difference(doc, other, sel_start)
        };
        match found {
            Some((start, count)) => {
                // Differences past our end of file can't be selected; just jump there.
                let count = count.min(self.len().saturating_sub(start)).max(1);
                self.select(start, count);
                self.message = format!("Difference at {start:X}, {count} byte(s)").into();
            }
            None => self.message = "No more differences".into(),
        }
    }

    // ---- Tabs -------------------------------------------------------------

    /// Move the active tab's state out of the editor's fields.
    fn park_active(&mut self) -> TabState {
        TabState {
            doc: self.doc.take(),
            cursor: self.cursor,
            anchor: self.anchor.take(),
            low_nibble: self.low_nibble,
            pane: self.pane,
            scroll: std::mem::take(&mut self.scroll),
            compare: self.compare.take(),
            compare_diff_count: self.compare_diff_count,
            bookmarks: std::mem::take(&mut self.bookmarks),
            patches: std::mem::take(&mut self.patches),
        }
    }

    /// Move a tab's state into the editor's fields, making it the one you see.
    fn unpark(&mut self, tab: TabState) {
        self.doc = tab.doc;
        self.cursor = tab.cursor;
        self.anchor = tab.anchor;
        self.low_nibble = tab.low_nibble;
        self.pane = tab.pane;
        self.scroll = tab.scroll;
        self.compare = tab.compare;
        self.compare_diff_count = tab.compare_diff_count;
        self.bookmarks = tab.bookmarks;
        self.patches = tab.patches;
        self.drag_start = None;
        // Search results and strings belong to the file they came from.
        self.value_results.clear();
        self.value_status = "".into();
        self.strings_found.clear();
        self.strings_filtered.clear();
        self.strings_scanned = false;
        self.inspector_edit = None;
    }

    fn switch_tab(&mut self, index: usize) {
        if index == self.active_tab || index >= self.tabs.len() {
            return;
        }
        let current = self.park_active();
        self.tabs[self.active_tab] = current;
        let next = std::mem::take(&mut self.tabs[index]);
        self.unpark(next);
        self.active_tab = index;
        self.message = "".into();
    }

    /// Add an empty tab after the others and switch to it.
    fn new_tab(&mut self) {
        let current = self.park_active();
        self.tabs[self.active_tab] = current;
        self.tabs.push(TabState::default());
        self.active_tab = self.tabs.len() - 1;
        self.unpark(TabState::default());
    }

    fn close_tab(&mut self) {
        if !self.check_unsaved() {
            return;
        }
        if self.tabs.len() == 1 {
            self.unpark(TabState::default()); // last tab: just empty it
            return;
        }
        self.tabs.remove(self.active_tab);
        self.active_tab = self.active_tab.min(self.tabs.len() - 1);
        let next = std::mem::take(&mut self.tabs[self.active_tab]);
        self.unpark(next);
    }

    /// The document shown in tab `index` (active or parked).
    fn tab_doc(&self, index: usize) -> Option<&Document> {
        if index == self.active_tab {
            self.doc.as_ref()
        } else {
            self.tabs[index].doc.as_ref()
        }
    }

    fn first_dirty_tab(&self) -> Option<usize> {
        (0..self.tabs.len()).find(|&i| self.tab_doc(i).is_some_and(|d| d.is_dirty()))
    }

    /// Returns true if it's OK to throw the current document away.
    fn check_unsaved(&mut self) -> bool {
        if self.is_dirty() {
            self.message = "Unsaved changes: save them, or undo them, first".into();
            false
        } else {
            true
        }
    }

    // ---- Clipboard and editing --------------------------------------------

    /// Copy the selection (or byte under the cursor) using `fmt`. Returns true on success.
    fn copy(&mut self, cx: &mut Context<Self>, fmt: impl Fn(&[u8], Pane) -> String) -> bool {
        let Some((start, count)) = self.target() else {
            return false;
        };
        if count > MAX_CLIPBOARD {
            self.message = "Selection too large to copy (limit 16 MiB)".into();
            return false;
        }
        let Some(doc) = self.doc.as_mut() else {
            return false;
        };
        let bytes = doc.read_range(start, count as usize);
        cx.write_to_clipboard(ClipboardItem::new_string(fmt(&bytes, self.pane)));
        self.message = format!("Copied {count} byte(s)").into();
        true
    }

    fn delete_target(&mut self) {
        let Some((start, count)) = self.target() else {
            return;
        };
        if let Some(doc) = self.doc.as_mut() {
            doc.delete(start, count);
        }
        self.anchor = None;
        self.set_cursor(start);
    }

    /// Paste insert (overwrite = false) or paste write (overwrite = true).
    /// In the hex column, clipboard text that looks like hex is pasted as those bytes.
    fn paste(&mut self, overwrite: bool, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.message = "Clipboard is empty".into();
            return;
        };
        let data = match self.pane {
            Pane::Hex => format::parse_hex(&text).unwrap_or_else(|| text.clone().into_bytes()),
            Pane::Text => text.into_bytes(),
        };
        if data.is_empty() {
            return;
        }
        let selection = self.selection();
        let Some(doc) = self.doc.as_mut() else { return };
        let at = match (overwrite, selection) {
            (false, Some((start, count))) => {
                doc.replace(start, count, &data); // paste over the selection
                start
            }
            (false, None) => {
                doc.insert(self.cursor, &data);
                self.cursor
            }
            (true, sel) => {
                let at = sel.map_or(self.cursor, |s| s.0);
                doc.overwrite(at, &data);
                at
            }
        };
        self.anchor = None;
        self.set_cursor(at + data.len() as u64);
        self.message = format!("Pasted {} byte(s)", data.len()).into();
    }

    /// Typing at the cursor. Returns false if the key wasn't used.
    fn type_char(&mut self, ch: char) -> bool {
        let (cursor, low, pane) = (self.cursor, self.low_nibble, self.pane);
        let Some(doc) = self.doc.as_mut() else {
            return false;
        };
        let insert = self.insert_mode && doc.can_resize();
        let at_end = cursor >= doc.len();
        if doc.is_read_only() {
            self.message = "Opened read-only: this can't be edited".into();
            return true;
        }
        if at_end && !doc.can_resize() {
            self.message = "The size of a disk or memory region can't change".into();
            return true;
        }
        match pane {
            Pane::Hex => {
                let Some(d) = ch.to_digit(16) else {
                    return false;
                };
                let d = d as u8;
                if !low {
                    // First digit: new byte (insert mode / end of file) or replace the high nibble.
                    if insert || at_end {
                        doc.insert(cursor, &[d << 4]);
                    } else {
                        let cur = doc.get(cursor).unwrap_or(0);
                        doc.overwrite(cursor, &[(d << 4) | (cur & 0x0F)]);
                    }
                    self.anchor = None;
                    self.low_nibble = true;
                } else {
                    let cur = doc.get(cursor).unwrap_or(0);
                    doc.overwrite(cursor, &[(cur & 0xF0) | d]);
                    self.set_cursor(cursor + 1);
                }
            }
            Pane::Text => {
                if !(' '..='~').contains(&ch) {
                    return false; // printable ASCII only
                }
                if insert || at_end {
                    doc.insert(cursor, &[ch as u8]);
                } else {
                    doc.overwrite(cursor, &[ch as u8]);
                }
                self.anchor = None;
                self.set_cursor(cursor + 1);
            }
        }
        true
    }

    fn backspace(&mut self) {
        if self.selection().is_some() {
            return self.delete_target();
        }
        if self.cursor == 0 {
            return;
        }
        let prev = self.cursor - 1;
        if self.insert_mode {
            if let Some(doc) = self.doc.as_mut() {
                doc.delete(prev, 1);
            }
        }
        self.set_cursor(prev);
    }

    // ---- Search -----------------------------------------------------------

    /// Find the next (or previous) match of `last_search` and select it.
    fn find_next(&mut self, forward: bool) -> bool {
        let Some(pattern) = self.last_search.clone() else {
            return false;
        };
        let here = self.selection().map_or(self.cursor, |s| s.0);
        // When a match is already selected, step past it.
        let from = if forward && self.anchor.is_some() {
            here + 1
        } else {
            here
        };
        let Some(doc) = self.doc.as_mut() else {
            return false;
        };
        match doc.find(&pattern, from, forward) {
            Some(at) => {
                self.select(at, pattern.len() as u64);
                self.message = format!("Found at {at:X}").into();
                true
            }
            None => {
                self.message = "Not found".into();
                false
            }
        }
    }

    fn search_bytes(&self, text: &str, allow_empty: bool) -> Result<Vec<u8>, String> {
        if text.is_empty() {
            return if allow_empty {
                Ok(vec![])
            } else {
                Err("Enter something to search for".into())
            };
        }
        if self.search_hex {
            format::parse_hex(text).ok_or_else(|| "Not valid hex (use pairs like 7F 45 4C)".into())
        } else {
            Ok(text.as_bytes().to_vec())
        }
    }

    // ---- Dialogs ----------------------------------------------------------

    fn show_dialog(&mut self, kind: DialogKind, window: &mut Window, cx: &mut Context<Self>) {
        self.dialog = Some(kind);
        self.dialog_error = "".into();
        let editor = cx.entity();
        // The text box to type into first (info dialogs have none).
        let first_input = match kind {
            DialogKind::Find | DialogKind::Replace => Some(self.find_input.clone()),
            DialogKind::GoTo | DialogKind::SelectBlock => Some(self.offset_input.clone()),
            DialogKind::InsertBytes => Some(self.count_input.clone()),
            DialogKind::FillSelection => Some(self.pattern_input.clone()),
            DialogKind::AddBookmark => Some(self.name_input.clone()),
            DialogKind::ExportPatch => None,
            DialogKind::CommandPalette => Some(self.palette_input.clone()),
            DialogKind::OpenProcess => Some(self.process_filter_input.clone()),
            DialogKind::OpenDisk => None,
            DialogKind::Checksums
            | DialogKind::Statistics
            | DialogKind::About
            | DialogKind::Shortcuts => None,
        };
        // These dialogs start with an empty text box.
        let clear_first = matches!(
            kind,
            DialogKind::AddBookmark | DialogKind::CommandPalette | DialogKind::OpenProcess
        );

        // Open the dialog on the next tick, once this editor update has finished,
        // so building the dialog (which reads the editor) can never collide with it.
        window.defer(cx, move |window, cx| {
            window.open_dialog(cx, move |dialog, _window, cx| {
                let body = editor.read(cx).dialog_body(kind, &editor, cx);
                let on_ok = editor.clone();
                let on_close = editor.clone();
                let width = match kind {
                    DialogKind::Statistics => 620.,
                    DialogKind::About => 480.,
                    DialogKind::Shortcuts => 520.,
                    DialogKind::CommandPalette | DialogKind::OpenDisk => 560.,
                    DialogKind::OpenProcess => 680.,
                    _ => 440.,
                };
                let dialog = dialog.title(kind.title()).w(px(width)).child(body);
                // Info dialogs get just an OK button; the palette has none (Enter or
                // a click picks a command); the rest get OK and Cancel.
                let dialog = match kind {
                    // Pick lists: clicking a row (or Enter in the palette) chooses.
                    DialogKind::CommandPalette | DialogKind::OpenDisk | DialogKind::OpenProcess => {
                        dialog
                    }
                    k if k.is_info() => dialog.alert(),
                    _ => dialog.confirm(),
                };
                dialog
                    // Returning false keeps the dialog open (e.g. to show an error).
                    .on_ok(move |_, window, cx| on_ok.update(cx, |e, cx| e.dialog_ok(window, cx)))
                    .on_close(move |_, window, cx| {
                        on_close.update(cx, |e, cx| e.dialog_closed(window, cx))
                    })
            });
            if let Some(input) = first_input {
                input.update(cx, |input, cx| {
                    if clear_first {
                        input.set_value("", window, cx);
                    }
                    input.focus(window, cx)
                });
            }
        });
    }

    fn dialog_closed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.dialog = None;
        window.focus(&self.focus_handle);
        // A command picked in the palette runs now that the palette is gone
        // (it may open a dialog of its own).
        if let Some(cmd) = self.pending_command.take() {
            self.run(cmd, window, cx);
        }
        cx.notify();
    }

    /// Every command the palette can run: "Menu: Item", shortcut, command.
    fn palette_entries(&self) -> Vec<(String, &'static str, Command)> {
        let mut entries = Vec::new();
        for menu in MENUS {
            for item in menu.items {
                match item {
                    MenuItem::Action(label, shortcut, cmd) => entries.push((
                        format!("{}: {}", menu.title, label.trim_end_matches("...")),
                        *shortcut,
                        *cmd,
                    )),
                    MenuItem::Choices(label, options) => {
                        for &(choice, cmd) in options.iter() {
                            entries.push((format!("{}: {label} {choice}", menu.title), "", cmd));
                        }
                    }
                    MenuItem::RecentFiles => {
                        for (i, path) in self.recent.iter().enumerate() {
                            let name = path.file_name().unwrap_or_default().to_string_lossy();
                            entries.push((format!("Open recent: {name}"), "", C::OpenRecent(i)));
                        }
                    }
                    MenuItem::Heading(_) | MenuItem::Separator => {}
                }
            }
        }
        entries.retain(|(_, _, cmd)| self.is_enabled(*cmd) && *cmd != C::CommandPalette);
        entries
    }

    /// Palette entries matching what's typed, best first.
    fn palette_matches(&self, cx: &App) -> Vec<(String, &'static str, Command)> {
        let query = self.palette_input.read(cx).value().to_string();
        let mut scored: Vec<(i32, (String, &'static str, Command))> = self
            .palette_entries()
            .into_iter()
            .filter_map(|e| palette::score(&query, &e.0).map(|score| (score, e)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0)); // stable: ties keep menu order
        scored.into_iter().take(50).map(|(_, e)| e).collect()
    }

    fn dialog_body(&self, kind: DialogKind, editor: &Entity<Self>, cx: &App) -> Div {
        let field = |label: &'static str, input: &Entity<InputState>| {
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(label)
                .child(Input::new(input))
        };
        let search_type = || {
            div().flex().child(
                // Same segmented control as the inspector's byte order switch.
                div()
                    .flex()
                    .flex_row()
                    .p(px(2.))
                    .rounded(px(7.))
                    .bg(rgb(BG()))
                    .child(dialog_segment(
                        editor,
                        "type-text",
                        "Text",
                        !self.search_hex,
                        false,
                    ))
                    .child(dialog_segment(
                        editor,
                        "type-hex",
                        "Hex values",
                        self.search_hex,
                        true,
                    )),
            )
        };

        let mut body = div().flex().flex_col().gap(px(12.)).font_family(UI_FONT);
        body = match kind {
            DialogKind::Find => body
                .child(field("Search for", &self.find_input))
                .child(search_type())
                .child(
                    div()
                        .text_color(rgb(DIM()))
                        .child("Searches forward from the cursor. F3 finds the next match."),
                ),
            DialogKind::Replace => body
                .child(field("Search for", &self.find_input))
                .child(field(
                    "Replace with (may be a different length)",
                    &self.replace_input,
                ))
                .child(search_type())
                .child(
                    div()
                        .text_color(rgb(DIM()))
                        .child("Replaces every match in the file (one undo step)."),
                ),
            DialogKind::GoTo => body.child(field(
                "Offset (hex; #123 or 123d for decimal)",
                &self.offset_input,
            )),
            DialogKind::InsertBytes => body
                .child(field("Number of bytes", &self.count_input))
                .child(field(
                    "Fill with (hex pattern, repeated)",
                    &self.pattern_input,
                ))
                .child(
                    div()
                        .text_color(rgb(DIM()))
                        .child(format!("Inserts at offset {:X}.", self.cursor)),
                ),
            DialogKind::FillSelection => {
                let sel = self.selection().map_or(0, |s| s.1);
                body.child(field("Hex pattern (repeated)", &self.pattern_input))
                    .child(
                        div()
                            .text_color(rgb(DIM()))
                            .child(format!("Overwrites the {sel} selected byte(s).")),
                    )
            }
            DialogKind::SelectBlock => body
                .child(field(
                    "Start offset (hex; #123 for decimal)",
                    &self.offset_input,
                ))
                .child(field("Length", &self.count_input)),
            DialogKind::Checksums => body.child(self.checksums_body()),
            DialogKind::OpenDisk => {
                let mut list = div()
                    .id("disk-list")
                    .flex()
                    .flex_col()
                    .max_h(px(380.))
                    .overflow_y_scroll();
                if self.disks.is_empty() {
                    list = list.child(
                        div()
                            .text_color(rgb(DIM()))
                            .child("No disks found (Windows only)."),
                    );
                }
                for (i, d) in self.disks.iter().enumerate() {
                    let (path, label) = (d.path.clone(), d.label.clone());
                    let ed = editor.clone();
                    list = list.child(
                        pick_row(("disk", i))
                            .child(
                                svg()
                                    .path("icons/disk.svg")
                                    .size(px(14.))
                                    .text_color(rgb(DIM())),
                            )
                            .child(div().w(px(110.)).child(d.label.clone()))
                            .child(div().flex_1().text_color(rgb(DIM())).child(d.path.clone()))
                            .child(match d.size {
                                Some(n) => div().child(human_size(n)),
                                None => div().text_color(rgb(FAINT())).child("needs administrator"),
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_: &MouseDownEvent, window: &mut Window, cx: &mut App| {
                                    ed.update(cx, |e, _| e.open_disk(&path, &label));
                                    window.close_dialog(cx);
                                    ed.update(cx, |e, cx| e.dialog_closed(window, cx));
                                },
                            ),
                    );
                }
                body.child(
                    div()
                        .text_color(rgb(DIM()))
                        .child("Disks open read-only, so nothing can be damaged. Opening one needs Project HxD to be run as administrator."),
                )
                .child(list)
            }
            DialogKind::OpenProcess => {
                match &self.picked_process {
                    // Step 1: pick a process.
                    None => {
                        let filter = self.process_filter_input.read(cx).value().to_lowercase();
                        let mut list = div()
                            .id("process-list")
                            .flex()
                            .flex_col()
                            .max_h(px(380.))
                            .overflow_y_scroll();
                        for (i, p) in self
                            .processes
                            .iter()
                            .filter(|p| {
                                filter.is_empty()
                                    || p.name.to_lowercase().contains(&filter)
                                    || p.pid.to_string() == filter
                            })
                            .enumerate()
                            .take(500)
                        {
                            let (pid, name) = (p.pid, p.name.clone());
                            let ed = editor.clone();
                            list = list.child(
                                pick_row(("process", i))
                                    .child(div().flex_1().child(p.name.clone()))
                                    .child(
                                        div()
                                            .text_color(rgb(DIM()))
                                            .child(format!("PID {}", p.pid)),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| {
                                            ed.update(cx, |e, cx| {
                                                e.pick_process(pid, name.clone());
                                                cx.notify();
                                            });
                                        },
                                    ),
                            );
                        }
                        body.child(Input::new(&self.process_filter_input))
                            .child(list)
                    }
                    // Step 2: pick a memory region of that process.
                    Some((pid, name)) => {
                        let ed_back = editor.clone();
                        let mut list = div()
                            .id("region-list")
                            .flex()
                            .flex_col()
                            .max_h(px(380.))
                            .overflow_y_scroll();
                        for (i, r) in self.mem_regions.iter().enumerate().take(3000) {
                            let ed = editor.clone();
                            list = list.child(
                            pick_row(("region", i))
                                .font_family(MONO_FONT)
                                .text_size(px(12.))
                                .child(div().w(px(130.)).text_color(rgb(ACCENT())).child(format!("{:X}", r.base)))
                                .child(div().w(px(80.)).child(human_size(r.size)))
                                .child(div().w(px(80.)).text_color(rgb(if r.writable { FG() } else { DIM() })).child(r.protect))
                                .child(div().w(px(60.)).text_color(rgb(DIM())).child(r.kind))
                                .child(div().flex_1().overflow_hidden().whitespace_nowrap().child(r.module.clone()))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_: &MouseDownEvent, window: &mut Window, cx: &mut App| {
                                        ed.update(cx, |e, _| e.open_region(i));
                                        window.close_dialog(cx);
                                        ed.update(cx, |e, cx| e.dialog_closed(window, cx));
                                    },
                                ),
                        );
                        }
                        body.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(12.))
                            .child(
                                div()
                                    .id("back-to-processes")
                                    .px(px(8.))
                                    .py(px(2.))
                                    .rounded(px(5.))
                                    .cursor_pointer()
                                    .text_color(rgb(ACCENT()))
                                    .hover(|s| s.bg(rgb(HOVER())))
                                    .child("← Processes")
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| {
                                            ed_back.update(cx, |e, cx| {
                                                e.picked_process = None;
                                                cx.notify();
                                            });
                                        },
                                    ),
                            )
                            .child(format!("{name} (PID {pid}): {} readable regions", self.mem_regions.len())),
                    )
                    .child(div().text_color(rgb(DIM())).child(
                        "Image regions are the program's own code and data (exe/dll); large Private RW \
                         regions usually hold what it's working on. Writable regions can be edited and \
                         saved back with Ctrl+S.",
                    ))
                    .child(list)
                    }
                }
            }
            DialogKind::CommandPalette => {
                let matches = self.palette_matches(cx);
                let selected = self.palette_index.min(matches.len().saturating_sub(1));
                let mut list = div()
                    .id("palette-list")
                    .flex()
                    .flex_col()
                    .max_h(px(360.))
                    .overflow_y_scroll();
                for (i, (label, shortcut, cmd)) in matches.iter().enumerate() {
                    let cmd = *cmd;
                    let ed = editor.clone();
                    list = list.child(
                        div()
                            .id(("palette", i))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(10.))
                            .px(px(8.))
                            .py(px(5.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .when(i == selected, |d| d.bg(rgb(CURSOR_BG())))
                            .when(i != selected, |d| d.hover(|s| s.bg(rgb(HOVER()))))
                            .child(div().w(px(16.)).flex_none().when_some(
                                command_icon(cmd),
                                |d, path| {
                                    d.child(svg().path(path).size(px(14.)).text_color(rgb(DIM())))
                                },
                            ))
                            .child(div().flex_1().child(label.clone()))
                            .child(div().text_color(rgb(DIM())).child(*shortcut))
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_: &MouseDownEvent, window: &mut Window, cx: &mut App| {
                                    ed.update(cx, |e, _| e.pending_command = Some(cmd));
                                    window.close_dialog(cx);
                                    ed.update(cx, |e, cx| e.dialog_closed(window, cx));
                                },
                            ),
                    );
                }
                if matches.is_empty() {
                    list = list.child(
                        div()
                            .px(px(8.))
                            .py(px(6.))
                            .text_color(rgb(DIM()))
                            .child("No matching commands"),
                    );
                }
                // Up/Down move the highlight. "Capture" runs before the text box
                // sees the key, so it works while you're typing.
                let count = matches.len();
                let ed = editor.clone();
                body.child(Input::new(&self.palette_input))
                    .child(list)
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(DIM()))
                            .child("↑ ↓ to choose, Enter to run"),
                    )
                    .capture_key_down(move |ev: &KeyDownEvent, _: &mut Window, cx: &mut App| {
                        let delta: i64 = match ev.keystroke.key.as_str() {
                            "down" => 1,
                            "up" => -1,
                            _ => return,
                        };
                        cx.stop_propagation();
                        ed.update(cx, |e, cx| {
                            let last = count.saturating_sub(1) as i64;
                            e.palette_index =
                                (e.palette_index as i64 + delta).clamp(0, last) as usize;
                            cx.notify();
                        });
                    })
            }
            DialogKind::ExportPatch => {
                let bytes: usize = self.pending_patch.iter().map(|c| c.new.len()).sum();
                let mut formats = div()
                    .flex()
                    .flex_row()
                    .p(px(2.))
                    .rounded(px(7.))
                    .bg(rgb(BG()));
                for format in [
                    patch::Format::Text,
                    patch::Format::Ips,
                    patch::Format::Rpcs3,
                ] {
                    formats = formats.child(dialog_choice(
                        editor,
                        format.name(),
                        format.name(),
                        self.patch_format == format,
                        move |e| e.patch_format = format,
                    ));
                }
                let about = match self.patch_format {
                    patch::Format::Text => {
                        "A readable list of changes (offset: old -> new). Import patch checks \
                         the old bytes before applying, so it won't patch the wrong file."
                    }
                    patch::Format::Ips => {
                        "The classic binary patch format. Covers the first 16 MiB of a file."
                    }
                    patch::Format::Rpcs3 => {
                        "A patch.yml entry for the RPCS3 emulator, using memory addresses. \
                         Replace the PPU-000... line with your game's PPU hash (shown in \
                         RPCS3's log and Manage Game Patches), then add it to patch.yml."
                    }
                };
                body.child(format!(
                    "{} change(s), {bytes} byte(s): {}.",
                    self.pending_patch.len(),
                    self.patch_source
                ))
                .child(div().flex().child(formats))
                .child(div().text_color(rgb(DIM())).child(about))
            }
            DialogKind::AddBookmark => {
                let (start, count) = self.target().unwrap_or((self.cursor, 1));
                body.child(field("Name", &self.name_input)).child(
                    div().text_color(rgb(DIM())).child(format!(
                        "Bookmarks {count} byte(s) at offset {start:X}. Leave the name empty for a default."
                    )),
                )
            }
            DialogKind::Statistics => body.child(self.stats_body()),
            DialogKind::About => body.child(about_body()),
            DialogKind::Shortcuts => body.child(shortcuts_body(&self.dialog_scroll)),
        };
        let _ = cx;
        body.when(!self.dialog_error.is_empty(), |d| {
            d.child(
                div()
                    .text_color(rgb(ERROR_FG()))
                    .child(self.dialog_error.clone()),
            )
        })
    }

    /// Checksums dialog: one row per algorithm, each with a Copy button.
    fn checksums_body(&self) -> Div {
        let mut rows = div().flex().flex_col().gap(px(6.)).child(
            div()
                .text_color(rgb(DIM()))
                .child(self.analysis_scope.clone()),
        );
        for (i, (name, value)) in self.checksums.iter().enumerate() {
            let copy_value = value.clone();
            rows = rows.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(90.))
                            .flex_none()
                            .text_color(rgb(DIM()))
                            .child(*name),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .font_family(MONO_FONT)
                            .text_size(px(12.))
                            .overflow_hidden()
                            .child(value.clone()),
                    )
                    .child(
                        div()
                            .id(("copy-checksum", i))
                            .flex_none()
                            .px(px(6.))
                            .rounded(px(4.))
                            .text_size(px(12.))
                            .text_color(rgb(ACCENT()))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(HOVER())))
                            .child("Copy")
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_value.clone(),
                                    ));
                                },
                            ),
                    ),
            );
        }
        rows
    }

    /// Statistics dialog: a histogram of all 256 byte values plus a few numbers.
    fn stats_body(&self) -> Div {
        let Some(stats) = &self.stats else {
            return div();
        };
        let max = stats.counts.iter().copied().max().unwrap_or(0).max(1) as f64;

        // 256 thin bars. Heights use a square-root scale so rare values stay visible
        // next to very common ones (like 00).
        let mut histogram = div().flex().flex_row().items_end().h(px(120.));
        for (b, &count) in stats.counts.iter().enumerate() {
            let height = ((count as f64 / max).sqrt() * 120.0) as f32;
            let color = match b {
                0 => FAINT(),
                0x20..=0x7E => ACCENT(),
                _ => DIM(),
            };
            histogram = histogram.child(div().w(px(2.)).h(px(height)).bg(rgb(color)));
        }
        let axis = div()
            .flex()
            .flex_row()
            .justify_between()
            .w(px(512.))
            .text_size(px(11.))
            .text_color(rgb(DIM()))
            .child("00")
            .child("40")
            .child("80")
            .child("C0")
            .child("FF");

        let top = stats
            .top(5)
            .iter()
            .map(|&(b, c)| format!("{b:02X} ({:.1}%)", c as f64 * 100.0 / stats.total as f64))
            .collect::<Vec<_>>()
            .join(", ");
        let line = |label: &'static str, value: String| {
            div()
                .flex()
                .flex_row()
                .gap(px(10.))
                .child(
                    div()
                        .w(px(130.))
                        .flex_none()
                        .text_color(rgb(DIM()))
                        .child(label),
                )
                .child(value)
        };

        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_color(rgb(DIM()))
                    .child(self.analysis_scope.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .p(px(10.))
                    .rounded(px(8.))
                    .bg(rgb(BG()))
                    .child(histogram)
                    .child(axis),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(14.))
                    .text_size(px(11.))
                    .text_color(rgb(DIM()))
                    .child(div().text_color(rgb(ACCENT())).child("■ printable ASCII"))
                    .child(div().text_color(rgb(FAINT())).child("■ 00"))
                    .child(div().child("■ other")),
            )
            .child(line(
                "Entropy",
                format!("{:.3} bits/byte: {}", stats.entropy(), stats.describe()),
            ))
            .child(line(
                "Zero bytes",
                format!("{:.1}%", stats.percent(|b| b == 0)),
            ))
            .child(line(
                "Printable ASCII",
                format!("{:.1}%", stats.percent(|b| (0x20..0x7f).contains(&b))),
            ))
            .child(line("Most common", top))
    }

    /// OK pressed (or Enter). Returns true to close the dialog.
    fn dialog_ok(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> bool {
        let Some(kind) = self.dialog else { return true };
        let text = |input: &Entity<InputState>, cx: &Context<Self>| {
            input.read(cx).value().trim().to_string()
        };

        let result = (|| -> Result<(), String> {
            let len = self.len();
            match kind {
                DialogKind::Find => {
                    let pattern = self.search_bytes(&text(&self.find_input, cx), false)?;
                    self.last_search = Some(pattern);
                    self.anchor = None; // search from the cursor itself
                    if !self.find_next(true) {
                        return Err("Not found (searching forward from the cursor)".into());
                    }
                }
                DialogKind::Replace => {
                    let pattern = self.search_bytes(&text(&self.find_input, cx), false)?;
                    let with = self.search_bytes(&text(&self.replace_input, cx), true)?;
                    let doc = self.doc.as_mut().ok_or("No file")?;
                    let hits = doc.find_all(&pattern);
                    if hits.is_empty() {
                        return Err("Not found".into());
                    }
                    doc.replace_many(&hits, pattern.len() as u64, &with);
                    self.last_search = Some(pattern);
                    self.anchor = None;
                    self.set_cursor(hits[0]);
                    self.message = format!("Replaced {} match(es)", hits.len()).into();
                }
                DialogKind::GoTo => {
                    let at = format::parse_offset(&text(&self.offset_input, cx))
                        .ok_or("Not a valid offset")?;
                    // Memory regions: accept the real address as well as an offset.
                    let base = self.doc.as_ref().map_or(0, |d| d.base());
                    let at = if base > 0 && at >= base {
                        at - base
                    } else {
                        at
                    };
                    if at > len {
                        return Err(format!("Past the end of the file (size {len:X})"));
                    }
                    self.anchor = None;
                    self.set_cursor(at);
                }
                DialogKind::InsertBytes => {
                    let count = parse_count(&text(&self.count_input, cx))?;
                    let pattern = format::parse_hex(&text(&self.pattern_input, cx))
                        .ok_or("Fill pattern isn't valid hex")?;
                    let data: Vec<u8> = pattern
                        .iter()
                        .copied()
                        .cycle()
                        .take(count as usize)
                        .collect();
                    let at = self.cursor;
                    self.doc.as_mut().ok_or("No file")?.insert(at, &data);
                    self.select(at, count);
                }
                DialogKind::FillSelection => {
                    let (start, count) = self.selection().ok_or("Nothing selected")?;
                    if count > MAX_FILL {
                        return Err("Selection too large (limit 256 MiB)".into());
                    }
                    let pattern = format::parse_hex(&text(&self.pattern_input, cx))
                        .ok_or("Pattern isn't valid hex")?;
                    let data: Vec<u8> = pattern
                        .iter()
                        .copied()
                        .cycle()
                        .take(count as usize)
                        .collect();
                    self.doc.as_mut().ok_or("No file")?.overwrite(start, &data);
                }
                DialogKind::SelectBlock => {
                    let start = format::parse_offset(&text(&self.offset_input, cx))
                        .ok_or("Not a valid start offset")?;
                    let count = parse_count(&text(&self.count_input, cx))?;
                    if start >= len {
                        return Err("Start is past the end of the file".into());
                    }
                    self.select(start, count.min(len - start));
                }
                DialogKind::Checksums
                | DialogKind::Statistics
                | DialogKind::About
                | DialogKind::Shortcuts => {} // nothing to apply
                DialogKind::ExportPatch => self.save_patch_dialog(cx),
                DialogKind::OpenDisk | DialogKind::OpenProcess => {} // chosen by clicking
                DialogKind::CommandPalette => {
                    let matches = self.palette_matches(cx);
                    let pick = matches
                        .len()
                        .checked_sub(1)
                        .map(|last| matches[self.palette_index.min(last)].2);
                    self.pending_command = Some(pick.ok_or("No matching command")?);
                }
                DialogKind::AddBookmark => {
                    let (offset, count) = self.target().unwrap_or((self.cursor, 1));
                    let name = text(&self.name_input, cx);
                    let name = if name.is_empty() {
                        format!("Bookmark {}", self.bookmarks.len() + 1)
                    } else {
                        name
                    };
                    let color = self.bookmarks.len() % BOOKMARK_COLORS.len();
                    self.bookmarks.push(Bookmark {
                        offset,
                        len: count,
                        color,
                        name,
                    });
                    self.bookmarks.sort_by_key(|b| b.offset);
                    self.save_bookmarks();
                }
            }
            Ok(())
        })();

        match result {
            Ok(()) => {
                self.dialog_error = "".into();
                cx.notify();
                true
            }
            Err(e) => {
                self.dialog_error = e.into();
                cx.notify();
                false
            }
        }
    }

    // ---- Files ------------------------------------------------------------

    /// Open a file in a new tab (or switch to it if it's already open).
    fn open_path(&mut self, path: PathBuf) {
        if let Some(i) =
            (0..self.tabs.len()).find(|&i| self.tab_doc(i).is_some_and(|d| d.path() == path))
        {
            self.switch_tab(i);
            return;
        }
        match Document::open(&path) {
            Ok(doc) => {
                if self.doc.is_some() {
                    self.new_tab(); // keep the current file open in its own tab
                }
                self.doc = Some(doc);
                self.bookmarks = bookmarks::load(&path);
                self.patches = patch::load_set(&path);
                settings::add_recent(&mut self.recent, &path);
                self.pane = Pane::Hex;
                self.anchor = None;
                self.set_cursor(0);
                self.message = "".into();
            }
            Err(e) => self.message = format!("Can't open {}: {e}", path.display()).into(),
        }
    }

    /// Show the system "Open file" dialog. The dialog answers asynchronously,
    /// so we wait for it in a spawned task and update the editor when it returns.
    fn open_dialog(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true, // pick several files to open them all in tabs
            prompt: None,
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                for path in paths {
                    this.open_path(path);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn save_as_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(doc) = &self.doc else { return };
        let dir = doc
            .path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let name = doc
            .path()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let answer = cx.prompt_for_new_path(&dir, name.as_deref());
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                if let Some(doc) = this.doc.as_mut() {
                    this.message = match doc.save_as(&path) {
                        Ok(()) => format!("Saved as {}", path.display()).into(),
                        Err(e) => format!("Save failed: {e}").into(),
                    };
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ---- Keyboard ---------------------------------------------------------

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Keys typed into a dialog's text box bubble up to here too; ignore them.
        if !self.focus_handle.is_focused(window) {
            return;
        }
        let ks = &ev.keystroke;
        let m = &ks.modifiers;
        let key = ks.key.as_str();
        let ctrl = m.control || m.platform;

        if key == "escape" {
            if self.open_menu.take().is_some() || self.anchor.take().is_some() {
                cx.notify();
            }
            return;
        }

        // Navigation (Shift extends the selection)
        let row = self.bytes_per_row as i64;
        let len = self.len();
        let row_start = self.cursor - self.cursor % self.bytes_per_row;
        let target: Option<u64> = match (key, ctrl) {
            ("left", false) => Some(step(self.cursor, -1, len)),
            ("right", false) => Some(step(self.cursor, 1, len)),
            ("up", false) => Some(step(self.cursor, -row, len)),
            ("down", false) => Some(step(self.cursor, row, len)),
            ("pageup", false) => Some(step(self.cursor, -row * PAGE_ROWS, len)),
            ("pagedown", false) => Some(step(self.cursor, row * PAGE_ROWS, len)),
            ("home", false) => Some(row_start),
            ("end", false) => Some((row_start + self.bytes_per_row - 1).min(len)),
            ("home", true) => Some(0),
            ("end", true) => Some(len),
            _ => None,
        };
        if let Some(target) = target {
            if self.doc.is_none() {
                return;
            }
            if m.shift {
                self.anchor.get_or_insert(self.cursor);
            } else {
                self.anchor = None;
            }
            self.message = "".into();
            self.set_cursor(target);
            cx.notify();
            return;
        }

        // Commands
        let cmd = if ctrl {
            match key {
                "p" if m.shift => Some(C::CommandPalette),
                "a" if m.shift => Some(C::Assemble),
                "x" if m.shift => Some(C::FindReferences),
                "o" => Some(C::Open),
                "d" => Some(C::AddBookmark),
                "tab" if m.shift => Some(C::PrevTab),
                "tab" => Some(C::NextTab),
                "s" if m.shift => Some(C::SaveAs),
                "s" => Some(C::Save),
                "f4" | "w" => Some(C::Close),
                "q" => Some(C::Exit),
                "z" if m.shift => Some(C::Redo),
                "z" => Some(C::Undo),
                "y" => Some(C::Redo),
                "x" => Some(C::Cut),
                "c" => Some(C::Copy),
                "v" => Some(C::PasteInsert),
                "b" => Some(C::PasteWrite),
                "a" => Some(C::SelectAll),
                "e" => Some(C::SelectBlock),
                "f" => Some(C::Find),
                "r" => Some(C::Replace),
                "g" => Some(C::GoTo),
                "/" => Some(C::Shortcuts),
                _ => None,
            }
        } else if m.alt {
            (key == "insert").then_some(C::CopyOffset)
        } else {
            match key {
                "f1" => Some(C::CommandPalette),
                "f2" => Some(C::Panel(SidePanel::Inspector)),
                "f7" => Some(C::Panel(SidePanel::Structure)),
                "f8" => Some(C::Panel(SidePanel::ValueSearch)),
                "f9" => Some(C::Panel(SidePanel::Bookmarks)),
                "f10" => Some(C::Panel(SidePanel::Strings)),
                "f11" => Some(C::Panel(SidePanel::Code)),
                "f12" => Some(C::Panel(SidePanel::Patches)),
                "f3" if m.shift => Some(C::FindPrev),
                "f3" => Some(C::FindNext),
                "f6" if m.shift => Some(C::PrevDifference),
                "f6" => Some(C::NextDifference),
                "insert" => Some(C::ToggleInsertMode),
                "delete" => Some(C::Delete),
                _ => None,
            }
        };
        if let Some(cmd) = cmd {
            return self.run(cmd, window, cx);
        }
        if ctrl || m.alt || self.doc.is_none() {
            return;
        }

        self.message = "".into();
        match key {
            "tab" => {
                self.pane = match self.pane {
                    Pane::Hex => Pane::Text,
                    Pane::Text => Pane::Hex,
                };
                self.low_nibble = false;
            }
            "backspace" => self.backspace(),
            _ => {
                let Some(ch) = ks.key_char.as_deref().and_then(|s| s.chars().next()) else {
                    return;
                };
                if !self.type_char(ch) {
                    return;
                }
            }
        }
        cx.notify();
    }

    // ---- Rendering: hex view ----------------------------------------------

    /// (horizontal padding, right margin) for hex cell `i`.
    /// Bytes in a group sit tight together; groups and the two halves of a row
    /// are separated by a gap.
    fn hex_cell_spacing(&self, i: u64) -> (f32, f32) {
        let group = self.group_size;
        let pad = if group == 1 { 3. } else { 1. };
        let half = self.bytes_per_row >= 16 && i + 1 == self.bytes_per_row / 2;
        let group_end = (i + 1) % group == 0 && i + 1 < self.bytes_per_row;
        let margin = if half {
            10.
        } else if group > 1 && group_end {
            8.
        } else {
            0.
        };
        (pad, margin)
    }

    fn render_row(&mut self, row: usize, cx: &mut Context<Self>) -> Div {
        let (cursor, focused_pane) = (self.cursor, self.pane);
        let selection = self.selection();
        let bpr = self.bytes_per_row;
        let start = row as u64 * bpr;
        let spacing: Vec<(f32, f32)> = (0..bpr).map(|i| self.hex_cell_spacing(i)).collect();
        let (encoding, offsets_hex) = (self.encoding, self.offsets_hex);
        let (show_offset, show_hex, show_text) = (
            self.show_offset_column,
            self.show_hex_column,
            self.show_text_column,
        );
        // Coloured ranges (bookmarks, ELF tables) that touch this row.
        let row_end = start + bpr;
        let regions: Vec<(u64, u64, u32)> = self
            .regions
            .iter()
            .copied()
            .filter(|&(s, n, _)| s < row_end && s + n > start)
            .collect();
        // This row's bytes in the compared file, if comparing.
        let other = self
            .compare
            .as_mut()
            .map(|c| c.read_range(start, bpr as usize));
        let side_by_side = self.side_by_side && other.is_some();
        let Some(doc) = self.doc.as_mut() else {
            return div();
        };
        let len = doc.len();
        let base = doc.base(); // memory regions show real addresses
        let bytes = doc.read_range(start, bpr as usize);

        let mut hex = div().flex().flex_row();
        let mut text = div().flex().flex_row();

        for i in 0..bpr as usize {
            let offset = start + i as u64;
            let (pad, margin) = spacing[i];
            let selected = selection.is_some_and(|(s, n)| offset >= s && offset < s + n);
            // Later regions (bookmarks) win over earlier ones (ELF tables).
            let region = regions
                .iter()
                .rev()
                .find(|&&(s, n, _)| offset >= s && offset < s + n)
                .map(|r| r.2);
            let bg_for = |pane: Pane| match (offset == cursor, pane == focused_pane, selected) {
                (true, true, _) => Some(CURSOR_BG()),
                (true, false, _) => Some(CURSOR_GHOST_BG()),
                (false, _, true) => Some(SELECTION_BG()),
                _ => region,
            };

            let Some(&b) = bytes.get(i) else {
                // Past the data. The cell right at the end is where typing appends.
                let pad = cell("  ").px(px(pad)).mr(px(margin)).rounded(px(3.));
                if offset == len {
                    hex = hex.child(
                        pad.when_some(bg_for(Pane::Hex), |d, c| d.bg(rgb(c)))
                            .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Hex))
                            .on_mouse_move(drag(cx, offset)),
                    );
                    text = text.child(
                        cell(" ")
                            .when_some(bg_for(Pane::Text), |d, c| d.bg(rgb(c)))
                            .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Text)),
                    );
                } else {
                    hex = hex.child(pad);
                }
                continue;
            };
            let modified = doc.is_modified(offset);
            let differs = other.as_ref().is_some_and(|o| o.get(i) != Some(&b));
            // Edited bytes red, bytes that differ from the compared file amber,
            // zero bytes faded so the real data stands out.
            let color = match (modified, differs, b) {
                (true, _, _) => MODIFIED_FG(),
                (_, true, _) => DIFF_FG(),
                (_, _, 0) => FAINT(),
                _ => FG(),
            };

            hex = hex.child(
                cell(format!("{b:02X}"))
                    .px(px(pad))
                    .mr(px(margin))
                    .rounded(px(3.))
                    .text_color(rgb(color))
                    .when_some(bg_for(Pane::Hex), |d, c| d.bg(rgb(c)))
                    .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Hex))
                    .on_mouse_move(drag(cx, offset)),
            );

            let ch = format::display_char(b, encoding);
            let text_color = match (modified, differs, ch) {
                (true, _, _) => MODIFIED_FG(),
                (_, true, _) => DIFF_FG(),
                (_, _, None) => FAINT(),
                _ => FG(),
            };
            text = text.child(
                cell(ch.unwrap_or('.').to_string())
                    .rounded(px(2.))
                    .text_color(rgb(text_color))
                    .when_some(bg_for(Pane::Text), |d, c| d.bg(rgb(c)))
                    .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Text))
                    .on_mouse_move(drag(cx, offset)),
            );
        }

        // Side by side: the compared file's bytes for the same offsets.
        let compared = other.filter(|_| side_by_side).map(|other| {
            let mut o_hex = div().flex().flex_row();
            let mut o_text = div().flex().flex_row();
            for i in 0..bpr as usize {
                let offset = start + i as u64;
                let (pad, margin) = spacing[i];
                let Some(&b) = other.get(i) else {
                    o_hex = o_hex.child(cell("  ").px(px(pad)).mr(px(margin)));
                    continue;
                };
                let differs = bytes.get(i) != Some(&b);
                let color = match (differs, b) {
                    (true, _) => DIFF_FG(),
                    (_, 0) => FAINT(),
                    _ => DIM(),
                };
                let here = offset == cursor;
                o_hex = o_hex.child(
                    cell(format!("{b:02X}"))
                        .px(px(pad))
                        .mr(px(margin))
                        .rounded(px(3.))
                        .text_color(rgb(color))
                        .when(differs, |d| d.bg(rgb(tint(DIFF_FG(), 0.14))))
                        .when(here, |d| d.bg(rgb(CURSOR_GHOST_BG())))
                        .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Hex)),
                );
                if show_text {
                    let ch = format::display_char(b, encoding);
                    o_text = o_text.child(
                        cell(ch.unwrap_or('.').to_string())
                            .rounded(px(2.))
                            .text_color(rgb(if ch.is_none() && !differs {
                                FAINT()
                            } else {
                                color
                            }))
                            .when(here, |d| d.bg(rgb(CURSOR_GHOST_BG())))
                            .on_mouse_down(MouseButton::Left, click(cx, offset, Pane::Text)),
                    );
                }
            }
            div()
                .flex()
                .flex_row()
                .gap(px(20.))
                .pl(px(20.))
                .border_l_1()
                .border_color(rgb(BORDER()))
                .child(o_hex)
                .when(show_text, |d| d.child(o_text))
        });

        // The offset of the cursor's row is shown in the accent colour.
        let cursor_row = cursor / bpr == row as u64;
        div()
            .flex()
            .flex_row()
            .gap(px(20.))
            .px(px(16.))
            .py(px(1.))
            .when(show_offset, |d| {
                d.child(
                    cell(format::fmt_offset(base + start, offsets_hex))
                        .text_color(rgb(if cursor_row { ACCENT() } else { DIM() })),
                )
            })
            .when(show_hex, |d| d.child(hex))
            .when(show_text, |d| d.child(text))
            .children(compared)
    }

    fn render_header(&self) -> Div {
        let bpr = self.bytes_per_row;
        let group = self.group_size;
        // The column (or group) of the cursor is shown in the accent colour.
        let cursor_col = self.cursor % bpr;
        let cursor_group_start = cursor_col - cursor_col % group;
        let mut hex = div().flex().flex_row();
        for i in 0..bpr {
            let (pad, margin) = self.hex_cell_spacing(i);
            // With grouping, only the first byte of each group gets a label.
            let label = match (i % group == 0, self.offsets_hex) {
                (false, _) => "  ".to_string(),
                (true, true) => format!("{i:02X}"),
                (true, false) => format!("{i:02}"),
            };
            hex = hex.child(
                cell(label)
                    .px(px(pad))
                    .mr(px(margin))
                    .when(i == cursor_group_start, |d| d.text_color(rgb(ACCENT()))),
            );
        }
        // Side by side: the same column labels again, under the compared file's name.
        let compared = self
            .compare
            .as_ref()
            .filter(|_| self.side_by_side)
            .map(|other| {
                let name = other
                    .path()
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let mut labels = div().flex().flex_row();
                for i in 0..bpr {
                    let (pad, margin) = self.hex_cell_spacing(i);
                    let label = match (i % group == 0, self.offsets_hex) {
                        (false, _) => "  ".to_string(),
                        (true, true) => format!("{i:02X}"),
                        (true, false) => format!("{i:02}"),
                    };
                    labels = labels.child(cell(label).px(px(pad)).mr(px(margin)));
                }
                div()
                    .flex()
                    .flex_row()
                    .gap(px(20.))
                    .pl(px(20.))
                    .border_l_1()
                    .border_color(rgb(BORDER()))
                    .child(labels)
                    .when(self.show_text_column, |d| {
                        d.child(
                            div()
                                .font_family(UI_FONT)
                                .text_color(rgb(DIFF_FG()))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .max_w(px(260.))
                                .child(format!("Compared: {name}")),
                        )
                    })
            });
        let offset_label = if self.offsets_hex {
            "Offset  "
        } else {
            "Offset    "
        };
        div()
            .flex()
            .flex_row()
            .gap(px(20.))
            .px(px(16.))
            .pt(px(10.))
            .pb(px(6.))
            .mb(px(4.))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .text_color(rgb(DIM()))
            .when(self.show_offset_column, |d| d.child(cell(offset_label)))
            .when(self.show_hex_column, |d| d.child(hex))
            .when(self.show_text_column, |d| d.child(cell("Decoded text")))
            .children(compared)
    }

    fn render_hex_view(&mut self, cx: &mut Context<Self>) -> Div {
        let view = div().flex_1().h_full().flex().flex_col();
        if self.doc.is_none() {
            return view
                .items_center()
                .justify_center()
                .gap(px(6.))
                .font_family(UI_FONT)
                .child(
                    div()
                        .text_size(px(18.))
                        .text_color(rgb(FG()))
                        .child("No file open"),
                )
                .child(
                    div()
                        .text_color(rgb(DIM()))
                        .child("File > Open...  or  Ctrl+O"),
                );
        }
        let rows = self.row_count();
        let minimap = self.show_minimap.then(|| self.render_minimap(cx));
        let list_box =
            // A relative box holding the list, with the scrollbar overlaid on its right edge.
            div()
                .flex_1()
                .min_h(px(0.))
                .relative()
                .child(
                    // Only the visible rows are built each frame, so file size doesn't matter.
                    uniform_list(
                        "rows",
                        rows,
                        cx.processor(|this, range: Range<usize>, _window, cx| {
                            range
                                .map(|row| this.render_row(row, cx))
                                .collect::<Vec<_>>()
                        }),
                    )
                    .track_scroll(self.scroll.clone())
                    .size_full(),
                )
                .child(
                    // The Scrollbar is `position: absolute` with no top/left set, so on its own
                    // it lands *below* the list, out of sight. This overlay pins it to the
                    // list's box; it then draws its bar along the right edge.
                    div().absolute().top_0().left_0().size_full().child(
                        // gpui-component's scrollbar reads and sets the same scroll handle.
                        Scrollbar::vertical(&self.scroll).scrollbar_show(ScrollbarShow::Always),
                    ),
                );
        view.child(self.render_header()).child(
            div()
                .flex_1()
                .min_h(px(0.))
                .flex()
                .flex_row()
                .child(list_box)
                .children(minimap),
        )
    }

    /// Rebuild the minimap if the file has changed since it was last built.
    /// Each block is judged from a 4 KiB sample, so this stays fast on big files.
    fn update_minimap(&mut self) {
        const BLOCKS: u64 = 256;
        const SAMPLE: usize = 4096;
        let Some(doc) = self.doc.as_mut() else {
            self.minimap.clear();
            self.minimap_key = None;
            return;
        };
        let key = (doc.path().display().to_string(), doc.len(), doc.version());
        if self.minimap_key.as_ref() == Some(&key) {
            return;
        }
        let len = doc.len();
        let block = len.div_ceil(BLOCKS).max(1);
        self.minimap = (0..len.div_ceil(block))
            .map(|i| {
                analysis::classify_block(&doc.read_range(i * block, SAMPLE.min(block as usize)))
            })
            .collect();
        self.minimap_key = Some(key);
    }

    /// A strip showing the whole file: grey = empty/padding, green = text,
    /// blue = data or code, red = random-looking (compressed or encrypted).
    /// The accent line marks the cursor; click anywhere to jump there.
    fn render_minimap(&mut self, cx: &mut Context<Self>) -> Div {
        self.update_minimap();
        let len = self.len().max(1);
        let count = self.minimap.len().max(1) as u64;
        let block = len.div_ceil(count).max(1);
        let mut strip = div().flex().flex_col().size_full();
        for (i, kind) in self.minimap.iter().enumerate() {
            let color = match kind {
                analysis::BlockKind::Empty => theme::palette().minimap_empty,
                analysis::BlockKind::Text => 0x9ece6a,
                analysis::BlockKind::Data => theme::palette().minimap_data,
                analysis::BlockKind::Random => 0xf7768e,
            };
            let start = i as u64 * block;
            strip = strip.child(div().flex_1().bg(rgb(color)).on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                    this.anchor = None;
                    this.set_cursor(start);
                    cx.notify();
                }),
            ));
        }
        let cursor_at = (self.cursor as f32 / len as f32).clamp(0., 1.);
        div()
            .w(px(12.))
            .flex_none()
            .h_full()
            .py(px(2.))
            .mr(px(4.))
            .child(
                div()
                    .relative()
                    .size_full()
                    .rounded(px(3.))
                    .overflow_hidden()
                    .child(strip)
                    .child(
                        div()
                            .absolute()
                            .left_0()
                            .top(relative(cursor_at))
                            .w_full()
                            .h(px(2.))
                            .bg(rgb(FG())),
                    ),
            )
    }

    // ---- Rendering: tab bar -----------------------------------------------

    /// One tab per open file: name, a dot if unsaved, and a close button.
    fn render_tab_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .flex_row()
            .gap(px(2.))
            .px(px(8.))
            .pt(px(6.))
            .bg(rgb(PANEL_BG()))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .font_family(UI_FONT)
            .text_size(px(13.));

        for i in 0..self.tabs.len() {
            let active = i == self.active_tab;
            let (name, dirty) = match self.tab_doc(i) {
                Some(d) => (d.title().to_string(), d.is_dirty()),
                None => ("Untitled".to_string(), false),
            };
            let tab = div()
                .id(("tab", i))
                .group("tab")
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .pl(px(12.))
                .pr(px(6.))
                .py(px(5.))
                .rounded_t(px(7.))
                .cursor_pointer()
                .text_color(rgb(if active { FG() } else { DIM() }))
                // The active tab joins up with the hex view below it.
                .when(active, |d| {
                    d.bg(rgb(BG())).border_t_2().border_color(rgb(ACCENT()))
                })
                .when(!active, |d| {
                    d.hover(|s| s.bg(rgb(SURFACE())).text_color(rgb(FG())))
                })
                .child(name)
                .child(
                    // Close button: shows a dot instead when there are unsaved changes,
                    // and on hover becomes an ×.
                    div()
                        .id(("tab-close", i))
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(18.))
                        .rounded(px(4.))
                        .hover(|s| s.bg(rgb(HOVER())))
                        .when(dirty, |d| {
                            d.child(div().text_color(rgb(MODIFIED_FG())).child("●"))
                        })
                        .when(!dirty, |d| {
                            d.child(
                                svg()
                                    .path("icons/close.svg")
                                    .size(px(12.))
                                    .text_color(rgb(if active { DIM() } else { FAINT() })),
                            )
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.switch_tab(i);
                                this.close_tab();
                                cx.notify();
                            }),
                        ),
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                        this.switch_tab(i);
                        cx.notify();
                    }),
                )
                // Middle-click closes a tab, like in a web browser.
                .on_mouse_down(
                    MouseButton::Middle,
                    cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                        this.switch_tab(i);
                        this.close_tab();
                        cx.notify();
                    }),
                );
            bar = bar.child(tab);
        }
        bar
    }

    // ---- Rendering: menu bar ----------------------------------------------

    fn render_menu_bar(&self, max_height: Pixels, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .flex_row()
            .gap(px(2.))
            .px(px(8.))
            .py(px(4.))
            .bg(rgb(PANEL_BG()))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .font_family(UI_FONT)
            .text_size(px(13.))
            .text_color(rgb(DIM()));

        for (mi, menu) in MENUS.iter().enumerate() {
            let open = self.open_menu == Some(mi);
            let title = div()
                .id(("menu", mi))
                .relative()
                .px(px(10.))
                .py(px(3.))
                .rounded(px(6.))
                .when(open, |d| d.bg(rgb(SURFACE())).text_color(rgb(FG())))
                .hover(|s| s.bg(rgb(SURFACE())).text_color(rgb(FG())))
                .child(menu.title)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                        this.open_menu = if this.open_menu == Some(mi) {
                            None
                        } else {
                            Some(mi)
                        };
                        cx.stop_propagation(); // don't let the root's "close menus" handler run
                        cx.notify();
                    }),
                )
                // While a menu is open, hovering another title switches to it.
                .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                    if *hovered && this.open_menu.is_some() && this.open_menu != Some(mi) {
                        this.open_menu = Some(mi);
                        cx.notify();
                    }
                }))
                // `deferred` paints the dropdown after everything else, so it sits on top.
                .when(open, |d| {
                    d.child(
                        deferred(self.render_dropdown(mi, menu, max_height, cx)).with_priority(1),
                    )
                });
            bar = bar.child(title);
        }
        bar
    }

    fn render_dropdown(
        &self,
        menu_index: usize,
        menu: &'static Menu,
        max_height: Pixels,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let mut list = div()
            .id("dropdown")
            .max_h(max_height)
            .overflow_y_scroll()
            .absolute()
            .top(px(30.))
            .left(px(0.))
            .min_w(px(260.))
            .p(px(4.))
            .flex()
            .flex_col()
            .bg(rgb(SURFACE()))
            .border_1()
            .border_color(rgb(HOVER()))
            .rounded(px(8.))
            .shadow_lg()
            .occlude(); // stop clicks/hover going through to the hex view underneath

        for (ii, item) in menu.items.iter().enumerate() {
            let element = match item {
                MenuItem::Separator => div()
                    .mx(px(6.))
                    .my(px(4.))
                    .h(px(1.))
                    .bg(rgb(HOVER()))
                    .into_any_element(),
                MenuItem::Heading(text) => div()
                    .px(px(8.))
                    .pt(px(if ii == 0 { 2. } else { 8. }))
                    .pb(px(2.))
                    .text_size(px(11.))
                    .text_color(rgb(DIM()))
                    .child(*text)
                    .into_any_element(),
                MenuItem::Action(label, shortcut, cmd) => {
                    self.render_menu_item(ii, (*label).into(), (*shortcut).into(), *cmd, cx)
                }
                MenuItem::Choices(label, options) => {
                    let mut pills = div()
                        .flex()
                        .flex_row()
                        .p(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(BG()));
                    for (pi, &(text, cmd)) in options.iter().enumerate() {
                        let active = self.is_checked(cmd);
                        let enabled = self.is_enabled(cmd);
                        pills = pills.child(
                            div()
                                .id(("choice", ii * 16 + pi))
                                .px(px(9.))
                                .py(px(2.))
                                .rounded(px(4.))
                                .text_color(rgb(match (active, enabled) {
                                    (true, _) => FG(),
                                    (false, true) => DIM(),
                                    (false, false) => FAINT(),
                                }))
                                .when(active, |d| d.bg(rgb(CURSOR_BG())))
                                .when(enabled && !active, |d| {
                                    d.cursor_pointer()
                                        .hover(|s| s.bg(rgb(HOVER())).text_color(rgb(FG())))
                                })
                                .when(enabled, |d| {
                                    d.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                                            cx.stop_propagation();
                                            this.run(cmd, window, cx);
                                            this.open_menu = Some(menu_index); // stay open
                                        }),
                                    )
                                })
                                .child(text),
                        );
                    }
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(16.))
                        .pl(px(32.))
                        .pr(px(6.))
                        .py(px(3.))
                        .child(div().text_color(rgb(DIM())).child(*label))
                        .child(pills)
                        .into_any_element()
                }
                MenuItem::RecentFiles => {
                    // One item per recent file: the name, with its folder in grey.
                    let mut items = div().flex().flex_col();
                    if self.recent.is_empty() {
                        items = items.child(
                            div()
                                .px(px(32.))
                                .py(px(4.))
                                .text_color(rgb(FAINT()))
                                .child("No recent files"),
                        );
                    }
                    for (i, path) in self.recent.iter().enumerate() {
                        let name = path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        let folder = path
                            .parent()
                            .and_then(|p| p.file_name())
                            .map(|f| f.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        items = items.child(self.render_menu_item(
                            1000 + i,
                            name.into(),
                            folder.into(),
                            C::OpenRecent(i),
                            cx,
                        ));
                    }
                    items.into_any_element()
                }
            };
            list = list.child(element);
        }
        list
    }

    /// One clickable menu row: icon (or tick), label, and shortcut on the right.
    fn render_menu_item(
        &self,
        id: usize,
        label: SharedString,
        shortcut: SharedString,
        cmd: Command,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let enabled = self.is_enabled(cmd);
        // Icon column: a tick for options that are on, otherwise the item's icon.
        let icon = if self.is_checked(cmd) {
            Some(("icons/check.svg", ACCENT()))
        } else {
            command_icon(cmd).map(|path| (path, if enabled { DIM() } else { FAINT() }))
        };
        div()
            .id(("item", id))
            .flex()
            .flex_row()
            .gap(px(8.))
            .px(px(8.))
            .py(px(5.))
            .rounded(px(5.))
            .text_color(rgb(if enabled { FG() } else { FAINT() }))
            .items_center()
            .child(
                div()
                    .w(px(16.))
                    .flex_none()
                    .when_some(icon, |d, (path, color)| {
                        // GPUI draws an SVG as a single-colour shape, tinted by text_color.
                        d.child(svg().path(path).size(px(15.)).text_color(rgb(color)))
                    }),
            )
            .child(div().flex_1().child(label))
            .child(
                div()
                    .pl(px(24.))
                    .text_color(rgb(if enabled { DIM() } else { FAINT() }))
                    .child(shortcut),
            )
            .when(enabled, |d| {
                d.hover(|s| s.bg(rgb(CURSOR_BG()))).on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                        cx.stop_propagation();
                        this.run(cmd, window, cx);
                    }),
                )
            })
            .into_any_element()
    }

    // ---- Rendering: data inspector ----------------------------------------

    fn render_inspector(&mut self, cx: &mut Context<Self>) -> Div {
        let len = self.len();
        let cursor = self.cursor;
        let bytes = self
            .doc
            .as_mut()
            .map(|d| d.read_range(cursor, 16))
            .unwrap_or_default();
        let rows = inspector::inspect(&bytes, self.big_endian, self.hex_basis);

        let mut table = div().flex().flex_col().py(px(4.));
        for (i, row) in rows.into_iter().enumerate() {
            let goto = row.goto.filter(|&t| t < len); // only offer jumps inside the file
            // Number rows can be edited: click the value, type, press Enter.
            let edit_type = inspector_type(row.name);
            let editing = edit_type.is_some() && self.inspector_edit == edit_type;
            let value: AnyElement = if row.name == "Binary (8 bit)" && !bytes.is_empty() {
                // Bit editor: click a bit to flip it (bit 7 on the left).
                let byte = bytes[0];
                let mut bits = div().flex_1().flex().flex_row().gap(px(2.));
                for bit in (0..8u8).rev() {
                    let on = byte & (1 << bit) != 0;
                    bits = bits.child(
                        div()
                            .id(("bit", bit as usize))
                            .w(px(16.))
                            .flex()
                            .justify_center()
                            .rounded(px(3.))
                            .cursor_pointer()
                            .when(bit == 3, |d| d.mr(px(4.))) // gap between the two nibbles
                            .bg(rgb(if on { CURSOR_BG() } else { BG() }))
                            .text_color(rgb(if on { FG() } else { DIM() }))
                            .hover(|s| s.bg(rgb(HOVER())))
                            .child(if on { "1" } else { "0" })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    let at = this.cursor;
                                    if let Some(doc) = this.doc.as_mut() {
                                        if doc.is_read_only() {
                                            this.message =
                                                "This can't be edited (read-only)".into();
                                        } else if let Some(v) = doc.get(at) {
                                            doc.overwrite(at, &[v ^ (1 << bit)]);
                                        }
                                    }
                                    cx.notify();
                                }),
                            ),
                    );
                }
                bits.into_any_element()
            } else if editing {
                div()
                    .flex_1()
                    .child(Input::new(&self.inspector_input))
                    .into_any_element()
            } else {
                let editable = edit_type.zip(row.value.clone());
                match row.value {
                    Some(v) => div().text_color(rgb(FG())).child(v),
                    None => div().text_color(rgb(FAINT())).child("—"),
                }
                .id(("inspector-value", i))
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .when_some(editable, |d, (ty, current)| {
                    d.cursor_pointer()
                        .hover(|s| s.text_color(rgb(ACCENT())))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                                this.edit_inspector_row(ty, current.clone(), window, cx);
                                cx.notify();
                            }),
                        )
                })
                .into_any_element()
            };
            table = table.child(
                div()
                    .id(("inspector-row", i))
                    .flex()
                    .flex_row()
                    .items_center()
                    .mx(px(6.))
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(5.))
                    .hover(|s| s.bg(rgb(SURFACE())))
                    .child(
                        div()
                            .w(px(150.))
                            .flex_none()
                            .font_family(UI_FONT)
                            .text_color(rgb(DIM()))
                            .child(row.name),
                    )
                    .child(value)
                    .when_some(goto, |d, target| {
                        d.child(
                            div()
                                .id(("goto", i))
                                .flex_none()
                                .px(px(6.))
                                .rounded(px(4.))
                                .text_size(px(12.))
                                .text_color(rgb(ACCENT()))
                                .font_family(UI_FONT)
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(HOVER())))
                                .child("go to")
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                        this.anchor = None;
                                        this.set_cursor(target);
                                        cx.notify();
                                    }),
                                ),
                        )
                    }),
            );
        }

        let big = self.big_endian;
        let options = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(14.))
            .border_t_1()
            .border_color(rgb(BORDER()))
            .font_family(UI_FONT)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_color(rgb(DIM())).child("Byte order"))
                    .child(
                        // Segmented control: two pills in a rounded track.
                        div()
                            .flex()
                            .flex_row()
                            .p(px(2.))
                            .rounded(px(7.))
                            .bg(rgb(BG()))
                            .child(segment("little", "Little", !big, cx, |this| {
                                this.big_endian = false
                            }))
                            .child(segment("big", "Big", big, cx, |this| {
                                this.big_endian = true
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_color(rgb(DIM())).child("Show integers in hex"))
                    .child(switch("hexbasis", self.hex_basis, cx, |this| {
                        this.hex_basis = !this.hex_basis
                    })),
            );

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .id("inspector-rows")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(table),
            )
            .child(options)
    }

    // ---- Rendering: side panel --------------------------------------------

    /// The right-hand panel: a row of tabs, then the chosen panel's contents.
    fn render_side_panel(&mut self, panel: SidePanel, cx: &mut Context<Self>) -> Div {
        let mut tabs = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(2.))
            .p(px(6.))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .font_family(UI_FONT)
            .text_size(px(12.));
        for p in SidePanel::ALL {
            // Narrower pills than usual so all six tabs fit.
            tabs = tabs.child(
                segment(p.label(), p.short_label(), p == panel, cx, move |this| {
                    this.side_panel = Some(p)
                })
                .px(px(4.)),
            );
        }
        tabs = tabs.child(div().flex_1()).child(
            div()
                .id("close-panel")
                .p(px(4.))
                .rounded(px(4.))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(HOVER())))
                .child(
                    svg()
                        .path("icons/close.svg")
                        .size(px(12.))
                        .text_color(rgb(DIM())),
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| {
                        this.side_panel = None;
                        cx.notify();
                    }),
                ),
        );

        let body = match panel {
            SidePanel::Inspector => self.render_inspector(cx),
            SidePanel::Structure => self.render_structure(cx),
            SidePanel::ValueSearch => self.render_value_search(cx),
            SidePanel::Bookmarks => self.render_bookmarks(cx),
            SidePanel::Strings => self.render_strings(cx),
            SidePanel::Code => self.render_code(cx),
            SidePanel::Patches => self.render_patches(cx),
        };

        div()
            .w(px(410.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(PANEL_BG()))
            .border_l_1()
            .border_color(rgb(BORDER()))
            .text_size(px(13.))
            .child(tabs)
            .child(body)
    }

    /// Grey hint text shown when a panel has nothing to show.
    fn panel_hint(text: impl Into<SharedString>) -> Div {
        div()
            .p(px(14.))
            .font_family(UI_FONT)
            .text_color(rgb(DIM()))
            .child(text.into())
    }

    // ---- Structure panel (ELF template) ----

    // ---- Structure panel: templates ----

    /// Folder holding your templates (*.hxt). Created with an example the
    /// first time it's needed.
    fn templates_dir() -> Option<PathBuf> {
        let dir = settings::config_dir()?.join("templates");
        if !dir.exists() {
            std::fs::create_dir_all(&dir).ok()?;
            let _ = std::fs::write(dir.join("example.hxt"), templates::EXAMPLE_TEMPLATE);
        }
        Some(dir)
    }

    fn refresh_template_files(&mut self) {
        let mut names: Vec<String> = Self::templates_dir()
            .and_then(|d| std::fs::read_dir(d).ok())
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension().is_some_and(|x| {
                            x.eq_ignore_ascii_case("hxt") || x.eq_ignore_ascii_case("txt")
                        })
                    })
                    .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
                    .collect()
            })
            .unwrap_or_default();
        names.sort_by_key(|n| n.to_lowercase());
        self.template_files = names;
    }

    /// Decode the file (or apply your template) unless that's already done
    /// for this version of the file.
    fn ensure_structure(&mut self) {
        let Some(doc) = self.doc.as_ref() else {
            self.structure = None;
            return;
        };
        let key: StructKey = (
            doc.title().to_string(),
            doc.version(),
            doc.len(),
            self.template_choice.clone(),
        );
        if self.structure.as_ref().is_some_and(|(k, _)| *k == key) {
            return;
        }
        let len = key.2;
        let result = match &key.3 {
            None => {
                let doc = self.doc.as_mut().unwrap();
                let mut read = |o: u64, n: usize| doc.read_range(o, n);
                templates::detect(&mut read, len).ok_or_else(|| {
                    "Not a file type I know. Built in: ELF, PS3 SELF/SPRX, PNG, ZIP and \
                     Windows EXE/DLL. Pick one of your templates above to decode other data."
                        .to_string()
                })
            }
            Some((file, at)) => {
                let path = Self::templates_dir().map(|d| d.join(file));
                match path.map(std::fs::read_to_string) {
                    Some(Ok(text)) => templates::parse_definition(&text)
                        .map_err(|e| format!("{file}: {e}"))
                        .and_then(|def| {
                            let doc = self.doc.as_mut().unwrap();
                            let mut read = |o: u64, n: usize| doc.read_range(o, n);
                            templates::apply(&def, file, &mut read, len, *at)
                        }),
                    Some(Err(e)) => Err(format!("Can't read {file}: {e}")),
                    None => Err("No settings folder for templates".into()),
                }
            }
        };
        self.structure = Some((key, result));
    }

    /// Use one of your templates, starting at the cursor.
    fn apply_template(&mut self, file: String) {
        self.template_choice = Some((file, self.cursor));
        self.expanded.insert("0".into());
    }

    fn open_templates_folder(&mut self) {
        let Some(dir) = Self::templates_dir() else {
            return;
        };
        let opener = if cfg!(windows) {
            "explorer"
        } else {
            "xdg-open"
        };
        if let Err(e) = std::process::Command::new(opener).arg(&dir).spawn() {
            self.message = format!("Couldn't open {}: {e}", dir.display()).into();
        }
    }

    fn render_structure(&mut self, cx: &mut Context<Self>) -> Div {
        if self.doc.is_none() {
            return Self::panel_hint("Open a file to see its structure.");
        }
        if self.template_files.is_empty() {
            self.refresh_template_files();
        }
        self.ensure_structure();

        // Template picker: Auto, then your templates.
        let choice = self.template_choice.as_ref().map(|(f, _)| f.clone());
        let mut picker = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap(px(2.))
            .p(px(2.))
            .rounded(px(7.))
            .bg(rgb(BG()))
            .child(segment("tpl-auto", "Auto", choice.is_none(), cx, |this| {
                this.template_choice = None
            }));
        for (i, file) in self.template_files.iter().enumerate() {
            let label = file
                .trim_end_matches(".hxt")
                .trim_end_matches(".txt")
                .to_string();
            let active = choice.as_deref() == Some(file.as_str());
            let file = file.clone();
            picker = picker.child(
                div()
                    .id(("tpl", i))
                    .px(px(10.))
                    .py(px(3.))
                    .rounded(px(5.))
                    .cursor_pointer()
                    .text_color(rgb(if active { FG() } else { DIM() }))
                    .when(active, |d| d.bg(rgb(SURFACE())))
                    .when(!active, |d| d.hover(|s| s.text_color(rgb(FG()))))
                    .child(label)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                            this.apply_template(file.clone());
                            cx.notify();
                        }),
                    ),
            );
        }
        let mut buttons = div()
            .flex()
            .flex_row()
            .gap(px(6.))
            .child(small_button(
                "tpl-folder",
                "Templates folder",
                cx,
                |this, _, _| this.open_templates_folder(),
            ))
            .child(small_button("tpl-reload", "Reload", cx, |this, _, _| {
                this.refresh_template_files();
                this.structure = None; // re-read the template file too
            }));
        if let Some((file, at)) = self.template_choice.clone() {
            let cursor = self.cursor;
            buttons = buttons.child(small_button(
                "tpl-here",
                "Apply at cursor",
                cx,
                move |this, _, _| {
                    this.template_choice = Some((file.clone(), cursor));
                },
            ));
            buttons = buttons.child(div().text_color(rgb(FAINT())).child(format!("at 0x{at:X}")));
        }
        let summary = match &self.structure {
            Some((_, Ok(p))) => div().text_color(rgb(DIM())).child(p.summary.clone()),
            Some((_, Err(e))) => div().text_color(rgb(ERROR_FG())).child(e.clone()),
            None => div(),
        };
        let controls = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(10.))
            .font_family(UI_FONT)
            .text_size(px(12.))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .child(picker)
            .child(buttons)
            .child(summary);

        // Flatten the expanded part of the tree into rows.
        let cursor = self.cursor;
        let mut list = div().flex().flex_col().py(px(4.));
        let mut rows = 0;
        if let Some((_, Ok(parsed))) = &self.structure {
            // (node, path, depth, colour)
            let mut stack: Vec<(&templates::Node, String, u32, Option<u32>)> = parsed
                .nodes
                .iter()
                .enumerate()
                .rev()
                .map(|(i, n)| {
                    (
                        n,
                        i.to_string(),
                        0,
                        Some(STRUCT_COLORS[i % STRUCT_COLORS.len()]),
                    )
                })
                .collect();
            let mut out = Vec::new();
            while let Some((node, path, depth, color)) = stack.pop() {
                rows += 1;
                if rows > MAX_STRUCT_ROWS {
                    break;
                }
                let open = self.expanded.contains(&path);
                out.push(structure_row(
                    node,
                    path.clone(),
                    depth,
                    color,
                    open,
                    cursor,
                    cx,
                ));
                if node.children.is_empty() || !open {
                    continue;
                }
                if let Some(data) = node.data {
                    out.push(contents_row(&path, data, depth + 1, cx));
                }
                for (i, child) in node.children.iter().enumerate().rev() {
                    stack.push((child, format!("{path}.{i}"), depth + 1, None));
                }
            }
            list = list.children(out);
            if rows > MAX_STRUCT_ROWS {
                list = list.child(Self::panel_hint(
                    "Too many rows to show; collapse some groups.",
                ));
            }
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(controls)
            .child(
                div()
                    .id("structure-rows")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(list),
            )
    }

    // ---- Value search panel ----

    fn render_value_search(&mut self, cx: &mut Context<Self>) -> Div {
        // Type picker: two rows of pills.
        let mut type_rows = div().flex().flex_col().gap(px(4.));
        for row in ValueType::ALL.chunks(5) {
            let mut r = div()
                .flex()
                .flex_row()
                .gap(px(2.))
                .p(px(2.))
                .rounded(px(7.))
                .bg(rgb(BG()));
            for &ty in row {
                r = r.child(segment(
                    ty.name(),
                    ty.name(),
                    self.value_type == ty,
                    cx,
                    move |this| this.value_type = ty,
                ));
            }
            type_rows = type_rows.child(r);
        }
        let be = self.value_big_endian;
        let options = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .p(px(2.))
                    .rounded(px(7.))
                    .bg(rgb(BG()))
                    .child(segment("v-little", "Little", !be, cx, |this| {
                        this.value_big_endian = false
                    }))
                    .child(segment("v-big", "Big endian", be, cx, |this| {
                        this.value_big_endian = true
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .text_color(rgb(DIM()))
                    .child("Aligned")
                    .child(switch("v-aligned", self.value_aligned, cx, |this| {
                        this.value_aligned = !this.value_aligned
                    })),
            );
        let search_row = div()
            .flex()
            .flex_row()
            .gap(px(6.))
            .child(div().flex_1().child(Input::new(&self.value_input)))
            .child(
                div()
                    .id("value-search-go")
                    .flex()
                    .items_center()
                    .px(px(12.))
                    .rounded(px(6.))
                    .bg(rgb(CURSOR_BG()))
                    .text_color(rgb(FG()))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(ACCENT())))
                    .child("Search")
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseDownEvent, _, cx| {
                            this.run_value_search(cx);
                            cx.notify();
                        }),
                    ),
            );

        let controls = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(12.))
            .font_family(UI_FONT)
            .border_b_1()
            .border_color(rgb(BORDER()))
            .child(type_rows)
            .child(options)
            .child(search_row)
            .child(div().text_size(px(12.)).text_color(rgb(DIM())).child(
                if self.value_status.is_empty() {
                    SharedString::from("Floats match nearby values: 1.5 finds 1.45 to 1.55.")
                } else {
                    self.value_status.clone()
                },
            ));

        // Results: virtualised like the hex view, so 10,000 rows stay fast.
        let count = self.value_results.len();
        let results = uniform_list(
            "value-results",
            count,
            cx.processor(|this, range: Range<usize>, _window, cx| {
                let (ty, be) = (this.value_type, this.value_big_endian);
                range
                    .map(|i| {
                        let offset = this.value_results[i];
                        let current = this
                            .doc
                            .as_mut()
                            .map(|d| d.read_range(offset, ty.size()))
                            .and_then(|b| values::decode(ty, &b, be))
                            .unwrap_or_default();
                        let here = this.cursor == offset;
                        div()
                            .id(("value-result", i))
                            .flex()
                            .flex_row()
                            .gap(px(16.))
                            .mx(px(6.))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .when(here, |d| d.bg(rgb(SELECTION_BG())))
                            .hover(|s| s.bg(rgb(SURFACE())))
                            .child(
                                div()
                                    .w(px(90.))
                                    .text_color(rgb(ACCENT()))
                                    .child(format!("{offset:08X}")),
                            )
                            .child(current)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    this.select(offset, ty.size() as u64);
                                    cx.notify();
                                }),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(self.value_scroll.clone())
        .size_full();

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(controls)
            .child(div().flex_1().min_h(px(0.)).py(px(4.)).child(results))
    }

    // ---- Strings panel ----

    fn render_strings(&mut self, cx: &mut Context<Self>) -> Div {
        if self.doc.is_none() {
            return Self::panel_hint("Open a file to list the text inside it.");
        }
        let min = self.strings_min_len;
        let mut lengths = div()
            .flex()
            .flex_row()
            .p(px(2.))
            .rounded(px(7.))
            .bg(rgb(BG()));
        for (id, n) in [
            ("min-4", 4usize),
            ("min-6", 6),
            ("min-8", 8),
            ("min-16", 16),
        ] {
            let label: &'static str = match n {
                4 => "4+",
                6 => "6+",
                8 => "8+",
                _ => "16+",
            };
            lengths = lengths.child(segment(id, label, min == n, cx, move |this| {
                this.strings_min_len = n;
                this.strings_scanned = false; // rescan with the new length
            }));
        }
        let scan_label = if self.strings_scanned {
            "Rescan"
        } else {
            "Scan file"
        };
        let controls = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(12.))
            .font_family(UI_FONT)
            .border_b_1()
            .border_color(rgb(BORDER()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_color(rgb(DIM())).child("Minimum length"))
                    .child(lengths),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(6.))
                    .child(div().flex_1().child(Input::new(&self.strings_filter_input)))
                    .child(
                        div()
                            .id("strings-scan")
                            .flex()
                            .items_center()
                            .px(px(12.))
                            .rounded(px(6.))
                            .bg(rgb(CURSOR_BG()))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT())))
                            .child(scan_label)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _: &MouseDownEvent, _, cx| {
                                    this.scan_strings(cx);
                                    cx.notify();
                                }),
                            ),
                    ),
            )
            .child(div().text_size(px(12.)).text_color(rgb(DIM())).child(
                if !self.strings_scanned {
                    "Lists readable text (ASCII) found in the file.".to_string()
                } else if self.strings_filtered.len() == self.strings_found.len() {
                    format!("{} string(s)", self.strings_found.len())
                } else {
                    format!(
                        "{} of {} string(s) match",
                        self.strings_filtered.len(),
                        self.strings_found.len()
                    )
                },
            ));

        let count = self.strings_filtered.len();
        let list = uniform_list(
            "strings",
            count,
            cx.processor(|this, range: Range<usize>, _window, cx| {
                range
                    .map(|row| {
                        let found = &this.strings_found[this.strings_filtered[row]];
                        let (offset, len) = (found.offset, found.text.len() as u64);
                        let here = this.cursor >= offset && this.cursor < offset + len;
                        div()
                            .id(("string", row))
                            .flex()
                            .flex_row()
                            .gap(px(12.))
                            .mx(px(6.))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .when(here, |d| d.bg(rgb(SELECTION_BG())))
                            .hover(|s| s.bg(rgb(SURFACE())))
                            .child(
                                div()
                                    .w(px(80.))
                                    .flex_none()
                                    .text_color(rgb(ACCENT()))
                                    .child(format!("{offset:08X}")),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(found.text.clone()),
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    this.select(offset, len);
                                    cx.notify();
                                }),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(self.strings_scroll.clone())
        .size_full();

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(controls)
            .child(div().flex_1().min_h(px(0.)).py(px(4.)).child(list))
    }

    // ---- Code panel (PowerPC disassembly) ----

    /// Memory address of file offset `off`: via the ELF program headers if
    /// there are any, else the document's base address (memory regions).
    fn code_address(&self, off: u64) -> u64 {
        for &(file_off, size, vaddr) in &self.code_segments {
            if off >= file_off && off < file_off + size {
                return vaddr + (off - file_off);
            }
        }
        self.doc.as_ref().map_or(0, |d| d.base()) + off
    }

    /// The reverse: which file offset holds memory address `addr`, if any.
    fn code_offset(&self, addr: u64) -> Option<u64> {
        for &(file_off, size, vaddr) in &self.code_segments {
            if addr >= vaddr && addr < vaddr + size {
                return Some(file_off + (addr - vaddr));
            }
        }
        let base = self.doc.as_ref().map_or(0, |d| d.base());
        let off = addr.checked_sub(base)?;
        (off < self.len()).then_some(off)
    }

    /// Start editing the instruction at `off` in the Code panel.
    fn start_asm_edit(&mut self, off: u64, window: &mut Window, cx: &mut Context<Self>) {
        if self.doc.as_ref().is_none_or(|d| d.is_read_only()) {
            self.message = "This can't be edited (read-only)".into();
            return;
        }
        let addr = self.code_address(off);
        let bytes = self
            .doc
            .as_mut()
            .map(|d| d.read_range(off, 4))
            .unwrap_or_default();
        let Ok(word) = <[u8; 4]>::try_from(bytes.as_slice()).map(u32::from_be_bytes) else {
            return; // fewer than 4 bytes left
        };
        let insn = ppc::decode(word, addr);
        let current = if insn.operands.is_empty() {
            insn.mnemonic
        } else {
            format!("{} {}", insn.mnemonic, insn.operands)
        };
        self.asm_edit = Some(off);
        self.anchor = None;
        self.set_cursor(off);
        self.asm_input.update(cx, |input, cx| {
            input.set_value(current, window, cx);
            input.focus(window, cx);
        });
    }

    /// Enter pressed while editing an instruction: assemble it, write the
    /// 4 bytes, and move on to the next instruction (handy for patching runs).
    fn commit_asm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(off) = self.asm_edit else { return };
        let text = self.asm_input.read(cx).value().to_string();
        let addr = self.code_address(off);
        match ppc::assemble(&self.resolve_names(&text), addr) {
            Ok(word) => {
                if let Some(doc) = self.doc.as_mut() {
                    doc.overwrite(off, &word.to_be_bytes());
                }
                self.message = format!("{addr:X}: {text}  =  {word:08X}").into();
                if off + 8 <= self.len() {
                    self.start_asm_edit(off + 4, window, cx);
                } else {
                    self.asm_edit = None;
                    window.focus(&self.focus_handle);
                }
            }
            // Keep editing so the mistake can be fixed.
            Err(e) => self.message = format!("Can't assemble: {e}").into(),
        }
    }

    // ---- Code analysis: functions, names, references ----

    /// Build the code index for the current file if it isn't built yet.
    fn ensure_code_index(&mut self) {
        // Address mapping from the ELF program headers (empty for other files).
        self.code_segments = self
            .parse_elf()
            .map(|elf| {
                elf.program_headers
                    .iter()
                    .filter_map(|g| g.data.map(|(off, size)| (off, size, g.addr)))
                    .filter(|&(_, _, addr)| addr != 0)
                    .collect()
            })
            .unwrap_or_default();

        let Some(doc) = self.doc.as_ref() else {
            self.code_index = None;
            return;
        };
        let key = (doc.title().to_string(), doc.len());
        if self.code_index.as_ref().is_some_and(|i| i.key == key) {
            return;
        }
        self.code_index = Some(self.build_code_index(key));
        // Results from another file no longer apply.
        self.refs.clear();
        self.refs_target = None;
        self.rename_target = None;
    }

    fn build_code_index(&mut self, key: (String, u64)) -> CodeIndex {
        const MAX_LOADED: u64 = 128 << 20; // don't analyse more than 128 MiB
        let elf = self.parse_elf();
        let mut segments = Vec::new();
        let mut libstub = None;
        let mut loaded = 0;
        if let Some(elf) = &elf {
            for g in &elf.program_headers {
                let Some((off, size)) = g.data else { continue };
                if g.kind == 1 && g.addr != 0 && loaded + size <= MAX_LOADED {
                    loaded += size;
                    let data = self.read_bytes(off, size as usize);
                    segments.push(code::Segment {
                        file_offset: off,
                        vaddr: g.addr,
                        exec: g.flags & 1 != 0,
                        data,
                    });
                }
                // PRX parameters: where the import tables are.
                if g.kind == 0x6000_0002 && size >= 0x20 {
                    let p = self.read_bytes(off, 0x20);
                    let be = |i: usize| u32::from_be_bytes(p[i..i + 4].try_into().unwrap()) as u64;
                    if be(4) == 0x1B43_4CEC {
                        libstub = Some((be(0x18), be(0x1C)));
                    }
                }
            }
        }
        // Not an ELF (or one without loadable code): treat the whole thing as code.
        if segments.is_empty() && key.1 <= MAX_LOADED {
            let base = self.doc.as_ref().map_or(0, |d| d.base());
            let data = self.read_bytes(0, key.1 as usize);
            segments.push(code::Segment {
                file_offset: 0,
                vaddr: base,
                exec: true,
                data,
            });
        }
        let image = code::Image { segments };

        let mut functions = code::find_functions(&image);
        let mut names = HashMap::new();
        let (mut imports_found, mut named) = (0, 0);
        if let Some(range) = libstub {
            let table = load_nid_table();
            let mut imports = code::parse_imports(&image, range, &table);
            code::find_import_stubs(&image, &mut imports);
            imports_found = imports.len();
            named = imports.iter().filter(|i| i.name.is_some()).count();
            for im in &imports {
                if let Some(stub) = im.stub {
                    names.insert(stub, im.display_name());
                    functions.push(stub);
                }
            }
            functions.sort_unstable();
            functions.dedup();
        }
        // Your own names win.
        self.user_names = self.load_function_names();
        names.extend(self.user_names.clone());
        CodeIndex {
            key,
            image,
            functions,
            names,
            imports: imports_found,
            named_imports: named,
        }
    }

    fn read_bytes(&mut self, off: u64, len: usize) -> Vec<u8> {
        self.doc
            .as_mut()
            .map(|d| d.read_range(off, len))
            .unwrap_or_default()
    }

    /// Name of the function at `addr`: an import, your name, or sub_XXXXXXXX.
    fn function_name(&self, addr: u64) -> Option<String> {
        let index = self.code_index.as_ref()?;
        if let Some(n) = index.names.get(&addr) {
            return Some(n.clone());
        }
        index
            .functions
            .binary_search(&addr)
            .is_ok()
            .then(|| format!("sub_{addr:X}"))
    }

    /// "name" or "name+0x1C" for any address inside a known function.
    fn describe_address(&self, addr: u64) -> String {
        let start = self
            .code_index
            .as_ref()
            .and_then(|i| code::function_containing(&i.functions, addr));
        match start.and_then(|s| Some((s, self.function_name(s)?))) {
            Some((s, name)) if s == addr => name,
            Some((s, name)) => format!("{name}+0x{:X}", addr - s),
            None => format!("{addr:X}"),
        }
    }

    /// Function names you gave, saved next to the file as `<file>.names`.
    fn names_path(&self) -> Option<std::path::PathBuf> {
        let doc = self.doc.as_ref()?;
        if !doc.is_file() {
            return None;
        }
        let mut p = doc.path().as_os_str().to_owned();
        p.push(".names");
        Some(p.into())
    }

    fn load_function_names(&self) -> HashMap<u64, String> {
        let Some(text) = self
            .names_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
        else {
            return HashMap::new();
        };
        text.lines()
            .filter_map(|line| {
                let (addr, name) = line.split_once('\t')?;
                let addr = u64::from_str_radix(addr.trim().trim_start_matches("0x"), 16).ok()?;
                Some((addr, name.trim().to_string()))
            })
            .filter(|(_, n)| !n.is_empty())
            .collect()
    }

    fn save_function_names(&mut self) {
        let Some(path) = self.names_path() else {
            return;
        };
        let mut lines: Vec<String> = self
            .user_names
            .iter()
            .map(|(a, n)| format!("{a:X}\t{n}"))
            .collect();
        lines.sort();
        let text = if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n") + "\n"
        };
        if let Err(e) = std::fs::write(&path, text) {
            self.message = format!("Couldn't save names: {e}").into();
        }
    }

    fn commit_rename(&mut self, cx: &mut Context<Self>) {
        let Some(addr) = self.rename_target.take() else {
            return;
        };
        let name = self.rename_input.read(cx).value().trim().to_string();
        if name
            .chars()
            .any(|c| c.is_whitespace() || c == ',' || c == '(' || c == ')')
        {
            self.message = "Names can't contain spaces, commas or brackets".into();
            return;
        }
        let Some(index) = self.code_index.as_mut() else {
            return;
        };
        if name.is_empty() {
            index.names.remove(&addr);
            self.user_names.remove(&addr);
        } else {
            index.names.insert(addr, name.clone());
            self.user_names.insert(addr, name);
        }
        self.save_function_names();
    }

    fn start_rename(&mut self, addr: u64, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.function_name(addr).unwrap_or_default();
        self.rename_target = Some(addr);
        self.rename_input.update(cx, |input, cx| {
            input.set_value(current, window, cx);
            input.focus(window, cx);
        });
    }

    /// Fill the References view with everything that points at `target`.
    fn show_references(&mut self, target: u64) {
        self.ensure_code_index();
        let Some(index) = &self.code_index else {
            return;
        };
        self.refs = code::find_xrefs(&index.image, target);
        self.refs_target = Some(target);
        self.code_view = CodeView::References;
        self.refs_scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.message = format!(
            "{} reference(s) to {}",
            self.refs.len(),
            self.describe_address(target)
        )
        .into();
    }

    /// Let the assembler understand function names: `bl cellPadGetData`.
    fn resolve_names(&self, text: &str) -> String {
        let Some(index) = &self.code_index else {
            return text.to_string();
        };
        let text = text.trim();
        let (mnemonic, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let lookup = |word: &str| -> Option<u64> {
            if let Some((&a, _)) = index.names.iter().find(|(_, n)| n.as_str() == word) {
                return Some(a);
            }
            u64::from_str_radix(word.strip_prefix("sub_")?, 16).ok()
        };
        let mut out = format!("{mnemonic} ");
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut String| {
            match lookup(word.as_str()) {
                Some(a) => out.push_str(&format!("0x{a:X}")),
                None => out.push_str(word),
            }
            word.clear();
        };
        for c in rest.chars() {
            if c.is_alphanumeric() || matches!(c, '_' | '.' | '@' | '$' | '?') {
                word.push(c);
            } else {
                flush(&mut word, &mut out);
                out.push(c);
            }
        }
        flush(&mut word, &mut out);
        out
    }

    fn save_selection_dialog(&mut self, cx: &mut Context<Self>) {
        let Some((start, count)) = self.target() else {
            return;
        };
        let Some(doc) = &self.doc else { return };
        let dir = doc
            .path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let name = format!("selection_{start:X}.bin");
        let answer = cx.prompt_for_new_path(&dir, Some(name.as_str()));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                let result = std::fs::File::create(&path).and_then(|mut file| {
                    use std::io::Write;
                    let mut result = Ok(());
                    this.for_each_chunk(start, count, |chunk| {
                        if result.is_ok() {
                            result = file.write_all(chunk);
                        }
                    });
                    result
                });
                this.message = match result {
                    Ok(()) => format!("Saved {count} byte(s) to {}", path.display()).into(),
                    Err(e) => format!("Couldn't save: {e}").into(),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn insert_file_dialog(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Insert".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            this.update(cx, |this, cx| {
                this.insert_file(&path);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Insert a file's bytes at the cursor (or overwrite, for disks/memory).
    fn insert_file(&mut self, path: &std::path::Path) {
        match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_FILL => {
                self.message = "That file is too big to insert (limit 256 MiB)".into();
                return;
            }
            Err(e) => {
                self.message = format!("Can't read {}: {e}", path.display()).into();
                return;
            }
            _ => {}
        }
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                self.message = format!("Can't read {}: {e}", path.display()).into();
                return;
            }
        };
        let at = self.cursor;
        let Some(doc) = self.doc.as_mut() else { return };
        let verb = if doc.can_resize() {
            doc.insert(at, &data);
            "Inserted"
        } else {
            doc.overwrite(at, &data); // size can't change: write over instead
            "Wrote"
        };
        self.select(at, data.len() as u64);
        self.message = format!("{verb} {} byte(s) from {}", data.len(), path.display()).into();
    }

    fn render_code_listing(&mut self, cx: &mut Context<Self>) -> Div {
        const ROWS: u64 = 4096; // instructions listed around the cursor
        if self.doc.is_none() {
            return Self::panel_hint("Open a file to see its code.");
        }
        // Keep the listing still while the cursor stays inside it; re-centre otherwise.
        let len = self.len();
        let at = self.cursor & !3; // instructions are 4-byte aligned
        if at < self.code_anchor || at >= self.code_anchor + ROWS * 4 {
            self.code_anchor = at.saturating_sub(64);
        }
        if self.code_last_cursor != Some(at) {
            self.code_last_cursor = Some(at);
            let row = ((at - self.code_anchor) / 4) as usize;
            self.code_scroll
                .scroll_to_item(row.saturating_sub(4), ScrollStrategy::Top);
        }
        let count = (len.saturating_sub(self.code_anchor) / 4).min(ROWS) as usize;

        let list = uniform_list(
            "code",
            count,
            cx.processor(|this, range: Range<usize>, _window, cx| {
                range
                    .map(|row| {
                        let off = this.code_anchor + row as u64 * 4;
                        let bytes = this
                            .doc
                            .as_mut()
                            .map(|d| d.read_range(off, 4))
                            .unwrap_or_default();
                        let word = <[u8; 4]>::try_from(bytes.as_slice())
                            .map(u32::from_be_bytes)
                            .unwrap_or(0);
                        let addr = this.code_address(off);
                        let mut insn = ppc::decode(word, addr);
                        let jump = insn.target.and_then(|t| this.code_offset(t));
                        // Show calls by name: "bl cellPadGetData".
                        if let Some(name) = insn.target.and_then(|t| this.function_name(t)) {
                            let t = insn.target.unwrap_or(0);
                            insn.operands = insn.operands.replace(&format!("0x{t:X}"), &name);
                        }
                        let label = this
                            .code_index
                            .as_ref()
                            .filter(|i| i.functions.binary_search(&addr).is_ok())
                            .and_then(|_| this.function_name(addr));
                        let here = this.cursor & !3 == off;
                        let faded = insn.mnemonic.starts_with('.');
                        let editing = this.asm_edit == Some(off);
                        // While editing, the instruction columns become a text box.
                        let editor = editing.then(|| {
                            // A fixed width: the row has no width of its own to share out,
                            // and a small box so the row keeps its height.
                            div()
                                .w(px(300.))
                                .flex_none()
                                .child(Input::new(&this.asm_input).xsmall())
                                // Escape cancels the edit.
                                .capture_key_down(cx.listener(
                                    |this, ev: &KeyDownEvent, window, cx| {
                                        if ev.keystroke.key == "escape" {
                                            this.asm_edit = None;
                                            window.focus(&this.focus_handle);
                                            cx.notify();
                                        }
                                    },
                                ))
                        });
                        div()
                            .id(("code-row", row))
                            .flex()
                            .flex_row()
                            .gap(px(10.))
                            .mx(px(6.))
                            .px(px(6.))
                            .rounded(px(4.))
                            .cursor_pointer()
                            .when(here, |d| d.bg(rgb(SELECTION_BG())))
                            .hover(|s| s.bg(rgb(SURFACE())))
                            .child(
                                div()
                                    .w(px(78.))
                                    .flex_none()
                                    .text_color(rgb(if here { ACCENT() } else { DIM() }))
                                    .child(format!("{addr:08X}")),
                            )
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_none()
                                    .text_color(rgb(FAINT()))
                                    .child(format!("{word:08X}")),
                            )
                            .children(editor)
                            .when(!editing, |d| {
                                d.child(
                                    div()
                                        .w(px(62.))
                                        .flex_none()
                                        .text_color(rgb(if faded { FAINT() } else { FG() }))
                                        .child(insn.mnemonic.clone()),
                                )
                            })
                            .when(!editing, |d| {
                                d.child(
                                    div()
                                        .id(("code-operands", row))
                                        .flex_1()
                                        .min_w(px(0.))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(if jump.is_some() {
                                            ACCENT()
                                        } else if faded {
                                            FAINT()
                                        } else {
                                            DIM()
                                        }))
                                        .child(insn.operands.clone())
                                        // Branch targets are links: click to follow the jump.
                                        .when_some(jump, |d, target| {
                                            d.hover(|s| s.text_color(rgb(FG()))).on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(
                                                    move |this, _: &MouseDownEvent, _, cx| {
                                                        cx.stop_propagation();
                                                        this.anchor = None;
                                                        this.set_cursor(target);
                                                        cx.notify();
                                                    },
                                                ),
                                            )
                                        }),
                                )
                            })
                            // Function starts get their name on the right.
                            .when_some(label.filter(|_| !editing), |d, name| {
                                d.child(
                                    div()
                                        .flex_none()
                                        .max_w(px(160.))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(if name.starts_with("sub_") {
                                            DIM()
                                        } else {
                                            DIFF_FG() // PS3 system functions: orange
                                        }))
                                        .child(format!("◆ {name}")),
                                )
                            })
                            // Click selects the instruction; double-click edits it.
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                                    if ev.click_count >= 2 {
                                        this.start_asm_edit(off, window, cx);
                                    } else if this.asm_edit != Some(off) {
                                        this.select(off, 4);
                                    }
                                    cx.notify();
                                }),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(self.code_scroll.clone())
        .size_full();

        let at_addr = self.code_address(at);
        let here = self.describe_address(at_addr);
        let start = self
            .code_index
            .as_ref()
            .and_then(|i| code::function_containing(&i.functions, at_addr));
        let actions = div()
            .flex()
            .flex_row()
            .gap(px(6.))
            .child(small_button(
                "code-refs",
                "References",
                cx,
                move |this, _, _| this.show_references(at_addr),
            ))
            .when_some(start, |d, start| {
                d.child(small_button(
                    "code-rename",
                    "Rename function",
                    cx,
                    move |this, window, cx| {
                        this.code_view = CodeView::Functions;
                        this.start_rename(start, window, cx);
                    },
                ))
            });
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px(px(12.))
                    .py(px(6.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .font_family(UI_FONT)
                    .text_size(px(12.))
                    .border_b_1()
                    .border_color(rgb(BORDER()))
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(rgb(DIM()))
                            .child(format!("At {here}")),
                    )
                    .child(actions),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .py(px(4.))
                    .text_size(px(12.))
                    .child(list),
            )
    }

    fn render_code(&mut self, cx: &mut Context<Self>) -> Div {
        if self.doc.is_none() {
            return Self::panel_hint("Open a file to see its code.");
        }
        // Encrypted PS3 executables have no readable code until decrypted.
        if self.read_bytes(0, 4) == b"SCE\0" {
            return Self::panel_hint(
                "This is an encrypted PS3 executable (SELF), so its code can't be read yet. \
                 Decrypt it first: in RPCS3, Utilities > Decrypt PS3 Binaries, then open the \
                 .elf it makes. The Structure panel (F7) shows this file's headers.",
            );
        }
        // The disassembler reads PowerPC (PS3) code. Other ELF programs (PS4,
        // PC) would just show nonsense, so say what the file is instead.
        if let Some(summary) = self.parse_elf().map(|e| e.summary) {
            if !summary.contains("PowerPC") {
                return Self::panel_hint(format!(
                    "This is a {summary}. The Code panel reads PowerPC code \
                     (PS3 EBOOTs and SPRX modules), so it can't show this one."
                ));
            }
        }
        self.ensure_code_index();
        let view = self.code_view;
        let tabs = div()
            .flex()
            .flex_row()
            .gap(px(2.))
            .p(px(2.))
            .rounded(px(7.))
            .bg(rgb(BG()))
            .child(segment(
                "code-listing",
                "Listing",
                view == CodeView::Listing,
                cx,
                |this| this.code_view = CodeView::Listing,
            ))
            .child(segment(
                "code-functions",
                "Functions",
                view == CodeView::Functions,
                cx,
                |this| this.code_view = CodeView::Functions,
            ))
            .child(segment(
                "code-references",
                "References",
                view == CodeView::References,
                cx,
                |this| this.code_view = CodeView::References,
            ));
        let summary = match &self.code_index {
            Some(i) if i.imports > 0 => format!(
                "{} functions · {} of {} imports named",
                i.functions.len(),
                i.named_imports,
                i.imports
            ),
            Some(i) => format!("{} functions", i.functions.len()),
            None => String::new(),
        };
        // Tabs and Re-analyse on one line, the counts underneath.
        let header = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px(px(10.))
            .py(px(8.))
            .font_family(UI_FONT)
            .text_size(px(12.))
            .border_b_1()
            .border_color(rgb(BORDER()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(tabs)
                    .child(div().flex_1())
                    .child(small_button(
                        "code-reanalyse",
                        "Re-analyse",
                        cx,
                        |this, _, _| {
                            this.code_index = None;
                            this.ensure_code_index();
                            this.message = "Code analysed again".into();
                        },
                    )),
            )
            .child(div().text_color(rgb(FAINT())).child(summary));
        let body = match view {
            CodeView::Listing => self.render_code_listing(cx),
            CodeView::Functions => self.render_functions(cx),
            CodeView::References => self.render_references(cx),
        };
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(header)
            .child(body)
    }

    fn render_functions(&mut self, cx: &mut Context<Self>) -> Div {
        let filter = self.fn_filter_input.read(cx).value().to_lowercase();
        let rows: Vec<(u64, String)> = self
            .code_index
            .as_ref()
            .map(|i| {
                i.functions
                    .iter()
                    .filter_map(|&a| {
                        let name = self.function_name(a)?;
                        (filter.is_empty()
                            || name.to_lowercase().contains(&filter)
                            || format!("{a:x}").contains(&filter))
                        .then_some((a, name))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let cursor_fn = self
            .code_index
            .as_ref()
            .and_then(|i| code::function_containing(&i.functions, self.code_address(self.cursor)));
        let count = rows.len();
        let list = uniform_list(
            "functions",
            count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                range
                    .map(|row| {
                        let (addr, name) = rows[row].clone();
                        let renaming = this.rename_target == Some(addr);
                        let imported =
                            !name.starts_with("sub_") && !this.user_names.contains_key(&addr);
                        div()
                            .id(("function", row))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(10.))
                            .mx(px(6.))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .when(cursor_fn == Some(addr), |d| d.bg(rgb(SELECTION_BG())))
                            .hover(|s| s.bg(rgb(SURFACE())))
                            .child(
                                div()
                                    .w(px(80.))
                                    .flex_none()
                                    .text_color(rgb(ACCENT()))
                                    .child(format!("{addr:08X}")),
                            )
                            .when(renaming, |d| {
                                d.child(
                                    div()
                                        .w(px(240.))
                                        .flex_none()
                                        .child(Input::new(&this.rename_input).xsmall())
                                        .capture_key_down(cx.listener(
                                            |this, ev: &KeyDownEvent, window, cx| {
                                                if ev.keystroke.key == "escape" {
                                                    this.rename_target = None;
                                                    window.focus(&this.focus_handle);
                                                    cx.notify();
                                                }
                                            },
                                        )),
                                )
                            })
                            .when(!renaming, |d| {
                                d.child(
                                    div()
                                        .flex_1()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(rgb(if imported { DIFF_FG() } else { FG() }))
                                        .child(name),
                                )
                            })
                            // Click: go there. Double-click: rename.
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                                    if this.rename_target == Some(addr) {
                                        return;
                                    }
                                    if ev.click_count >= 2 {
                                        this.start_rename(addr, window, cx);
                                    } else if let Some(off) = this.code_offset(addr) {
                                        this.select(off, 4);
                                    }
                                    cx.notify();
                                }),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(self.fn_scroll.clone())
        .size_full();

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px(px(10.))
                    .pt(px(8.))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .font_family(UI_FONT)
                    .text_size(px(12.))
                    .child(Input::new(&self.fn_filter_input))
                    .child(div().text_color(rgb(FAINT())).child(
                        "Click to go to a function, double-click to rename it. \
                         Orange names are PS3 system functions.",
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .py(px(4.))
                    .text_size(px(12.))
                    .child(list),
            )
    }

    fn render_references(&mut self, cx: &mut Context<Self>) -> Div {
        let Some(target) = self.refs_target else {
            return Self::panel_hint(
                "Put the cursor on an instruction or a function and press Ctrl+Shift+X \
                 (or the References button in the listing) to see everything that calls \
                 or points at it.",
            );
        };
        let title = format!(
            "{} reference(s) to {}",
            self.refs.len(),
            self.describe_address(target)
        );
        // Work out each row's text once.
        let rows: Vec<(u64, String, String, &'static str)> = self
            .refs
            .clone()
            .iter()
            .map(|r| {
                let word = self
                    .code_index
                    .as_ref()
                    .and_then(|i| i.image.u32_at(r.from))
                    .unwrap_or(0);
                let mut insn = ppc::decode(word, r.from);
                // Show the called function by name, as in the listing.
                if let Some(t) = insn.target {
                    if let Some(name) = self.function_name(t) {
                        insn.operands = insn.operands.replace(&format!("0x{t:X}"), &name);
                    }
                }
                let text = format!("{} {}", insn.mnemonic, insn.operands);
                let kind = match r.kind {
                    code::RefKind::Call => "call",
                    code::RefKind::Jump => "jump",
                    code::RefKind::Data => "data",
                };
                (r.from, self.describe_address(r.from), text, kind)
            })
            .collect();
        let count = rows.len();
        let list = uniform_list(
            "references",
            count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                range
                    .map(|row| {
                        let (from, place, text, kind) = rows[row].clone();
                        let here = this.code_address(this.cursor & !3) == from;
                        div()
                            .id(("reference", row))
                            .flex()
                            .flex_row()
                            .gap(px(10.))
                            .mx(px(6.))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .when(here, |d| d.bg(rgb(SELECTION_BG())))
                            .hover(|s| s.bg(rgb(SURFACE())))
                            .child(
                                div()
                                    .w(px(34.))
                                    .flex_none()
                                    .text_color(rgb(FAINT()))
                                    .child(kind),
                            )
                            .child(
                                div()
                                    .w(px(150.))
                                    .flex_none()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(rgb(ACCENT()))
                                    .child(place),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(rgb(DIM()))
                                    .child(text),
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                    if let Some(off) = this.code_offset(from) {
                                        this.select(off, 4);
                                        if ev.click_count >= 2 {
                                            this.code_view = CodeView::Listing;
                                        }
                                    }
                                    cx.notify();
                                }),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(self.refs_scroll.clone())
        .size_full();
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .px(px(12.))
                    .py(px(6.))
                    .font_family(UI_FONT)
                    .text_size(px(12.))
                    .text_color(rgb(DIM()))
                    .child(title)
                    .child(
                        div()
                            .text_color(rgb(FAINT()))
                            .child("Click to select, double-click to see it in the listing."),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .py(px(4.))
                    .text_size(px(12.))
                    .child(list),
            )
    }

    // ---- Bookmarks panel ----

    fn render_bookmarks(&mut self, cx: &mut Context<Self>) -> Div {
        let add = div()
            .id("add-bookmark")
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.))
            .m(px(10.))
            .px(px(10.))
            .py(px(5.))
            .rounded(px(6.))
            .bg(rgb(SURFACE()))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(HOVER())))
            .font_family(UI_FONT)
            .child(
                svg()
                    .path("icons/bookmark-plus.svg")
                    .size(px(14.))
                    .text_color(rgb(ACCENT())),
            )
            .child("Add bookmark")
            .child(div().flex_1())
            .child(div().text_color(rgb(DIM())).child("Ctrl+D"))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, window, cx| {
                    this.run(C::AddBookmark, window, cx)
                }),
            );
        if self.doc.is_none() {
            return div().child(Self::panel_hint("Open a file to add bookmarks."));
        }
        if self.bookmarks.is_empty() {
            return div().child(add).child(Self::panel_hint(
                "No bookmarks yet. Select some bytes (or put the cursor on one), then press Ctrl+D \
                 to name it. Bookmarks are saved next to the file.",
            ));
        }

        let cursor = self.cursor;
        let mut list = div().flex().flex_col().pb(px(6.));
        for (i, b) in self.bookmarks.iter().enumerate() {
            let (offset, len) = (b.offset, b.len.max(1));
            let color = BOOKMARK_COLORS[b.color % BOOKMARK_COLORS.len()];
            let here = cursor >= offset && cursor < offset + len;
            list = list.child(
                div()
                    .id(("bookmark", i))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .mx(px(6.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(5.))
                    .cursor_pointer()
                    .when(here, |d| d.bg(rgb(SELECTION_BG())))
                    .hover(|s| s.bg(rgb(SURFACE())))
                    .font_family(UI_FONT)
                    .child(
                        // Colour dot: click to change colour.
                        div()
                            .id(("bookmark-color", i))
                            .size(px(12.))
                            .rounded_full()
                            .bg(rgb(color))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    if let Some(b) = this.bookmarks.get_mut(i) {
                                        b.color = (b.color + 1) % BOOKMARK_COLORS.len();
                                    }
                                    this.save_bookmarks();
                                    cx.notify();
                                }),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .child(b.name.clone())
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(DIM()))
                                    .font_family(MONO_FONT)
                                    .child(if len > 1 {
                                        format!("{offset:X}  ({len} bytes)")
                                    } else {
                                        format!("{offset:X}")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id(("bookmark-delete", i))
                            .p(px(4.))
                            .rounded(px(4.))
                            .hover(|s| s.bg(rgb(HOVER())))
                            .child(
                                svg()
                                    .path("icons/close.svg")
                                    .size(px(11.))
                                    .text_color(rgb(DIM())),
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    if i < this.bookmarks.len() {
                                        this.bookmarks.remove(i);
                                    }
                                    this.save_bookmarks();
                                    cx.notify();
                                }),
                            ),
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                            this.select(offset, len);
                            cx.notify();
                        }),
                    ),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(add)
            .child(
                div()
                    .id("bookmark-rows")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(list),
            )
    }

    // ---- Rendering: status bar --------------------------------------------

    fn render_status(&mut self) -> Div {
        let bar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(18.))
            .px(px(14.))
            .py(px(5.))
            .bg(rgb(PANEL_BG()))
            .border_t_1()
            .border_color(rgb(BORDER()))
            .font_family(UI_FONT)
            .text_size(px(12.))
            .text_color(rgb(DIM()));
        let message = div()
            .flex_1()
            .flex()
            .justify_end()
            .text_color(rgb(FG()))
            .child(self.message.clone());

        let cursor = self.cursor;
        let selection = self.selection();
        let mode = if self.insert_mode { "INS" } else { "OVR" };
        let pane = match self.pane {
            Pane::Hex => "HEX",
            Pane::Text => "TEXT",
        };
        let version = div().text_color(rgb(FAINT())).child(format!("v{VERSION}"));
        let Some(doc) = self.doc.as_mut() else {
            return bar.child("No file").child(message).child(version);
        };
        let value = doc
            .get(cursor)
            .map(|b| format!("{b} (0x{b:02X})"))
            .unwrap_or_else(|| "end of file".into());
        let size = doc.len();
        let dirty = doc.is_dirty();
        let read_only = doc.is_read_only();
        // Offsets follow the View > Offsets setting (and are addresses for memory).
        let hex = self.offsets_hex;
        let base = doc.base();
        let off = move |o: u64| {
            let o = o + base;
            if hex { format!("{o:X}") } else { o.to_string() }
        };
        let comparing = self.compare.is_some().then_some(self.compare_diff_count);
        bar.child(stat("Offset", off(cursor)))
            .when_some(selection, |d, (s, n)| {
                d.child(stat(
                    "Selection",
                    format!("{}–{} ({n} bytes)", off(s), off(s + n - 1)),
                ))
            })
            .child(stat("Value", value))
            .child(stat("Size", format!("{size} bytes")))
            .child(pill(pane))
            .child(pill(mode))
            .when(read_only, |d| d.child(pill("READ-ONLY")))
            .when(dirty, |d| {
                d.child(div().text_color(rgb(MODIFIED_FG())).child("● Modified"))
            })
            .when_some(comparing, |d, n| {
                d.child(
                    div()
                        .text_color(rgb(DIFF_FG()))
                        .child(format!("● Comparing: {n} byte(s) differ")),
                )
            })
            .child(message)
            .child(version)
    }
}

/// Open a file or folder with whatever Windows (or the desktop) normally uses.
fn open_in_system(path: &std::path::Path) {
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(path).spawn();
    let _ = result;
}

/// Help > About.
fn about_body() -> Stateful<Div> {
    let link = |id: &'static str, text: String, url: &'static str| {
        div()
            .id(id)
            .text_color(rgb(ACCENT()))
            .cursor_pointer()
            .hover(|s| s.text_color(rgb(FG())))
            .child(text)
            .on_mouse_down(
                MouseButton::Left,
                move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| cx.open_url(url),
            )
    };
    let libraries = [
        (
            "gpui",
            "Apache-2.0",
            "the UI framework, from the Zed editor",
        ),
        (
            "gpui-component",
            "Apache-2.0",
            "dialogs, text boxes, scrollbars",
        ),
        ("md-5, sha1, sha2", "MIT or Apache-2.0", "checksums"),
        (
            "windows-sys",
            "MIT or Apache-2.0",
            "disks and process memory",
        ),
    ];
    // Two lines per library: name and licence, then what it's used for.
    let mut libs = div().flex().flex_col().gap(px(6.));
    for (name, licence, what) in libraries {
        libs = libs.child(
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .gap(px(12.))
                        .child(div().text_color(rgb(FG())).child(name))
                        .child(div().flex_none().text_color(rgb(DIM())).child(licence)),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(FAINT()))
                        .child(what),
                ),
        );
    }
    div()
        .id("about")
        .flex()
        .flex_col()
        .gap(px(12.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_end()
                .gap(px(10.))
                .child(
                    div().font_family(MONO_FONT).text_size(px(28.)).child(
                        div()
                            .flex()
                            .flex_row()
                            .child(div().text_color(rgb(DIM())).child("0"))
                            .child(div().text_color(rgb(ACCENT())).child("x")),
                    ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(18.))
                                .text_color(rgb(FG()))
                                .child(APP_NAME),
                        )
                        .child(
                            div()
                                .text_color(rgb(DIM()))
                                .child(format!("Version {VERSION}")),
                        ),
                ),
        )
        .child(div().text_color(rgb(DIM())).child(
            "A fast hex editor for Windows, with tools for PS3 modding: PowerPC \
             disassembly and assembly, function names, patches and RPCS3 export.",
        ))
        .child(link(
            "about-home",
            REPO_URL.trim_start_matches("https://").to_string(),
            REPO_URL,
        ))
        .child(
            div()
                .text_color(rgb(FG()))
                .child("Built with open-source libraries"),
        )
        .child(libs)
        .child(
            div()
                .id("about-licences")
                .text_color(rgb(ACCENT()))
                .cursor_pointer()
                .hover(|s| s.text_color(rgb(FG())))
                .child("Show licence texts")
                .on_mouse_down(
                    MouseButton::Left,
                    |_: &MouseDownEvent, _: &mut Window, _: &mut App| {
                        // Written next to the settings, then opened in the usual text viewer.
                        if let Some(dir) = settings::config_dir() {
                            let path = dir.join("THIRD_PARTY_LICENSES.txt");
                            if std::fs::create_dir_all(&dir).is_ok()
                                && std::fs::write(&path, THIRD_PARTY_LICENSES).is_ok()
                            {
                                open_in_system(&path);
                            }
                        }
                    },
                ),
        )
}

/// Help > Keyboard shortcuts: everything in the menus that has a key, plus
/// the keys that aren't menu items.
fn shortcuts_body(scroll: &ScrollHandle) -> Div {
    let row = |keys: &str, what: &str| {
        div()
            .flex()
            .flex_row()
            .gap(px(12.))
            .py(px(1.))
            .child(
                div()
                    .w(px(150.))
                    .flex_none()
                    .font_family(MONO_FONT)
                    .text_color(rgb(ACCENT()))
                    .child(keys.to_string()),
            )
            .child(div().text_color(rgb(FG())).child(what.to_string()))
    };
    let heading = |title: &str| {
        div()
            .pt(px(8.))
            .pb(px(2.))
            .text_size(px(11.))
            .text_color(rgb(DIM()))
            .child(title.to_uppercase())
    };
    let mut list = div().flex().flex_col();
    for menu in MENUS {
        let keyed: Vec<_> = menu
            .items
            .iter()
            .filter_map(|item| match item {
                MenuItem::Action(label, keys, _) if !keys.is_empty() => Some((*keys, *label)),
                _ => None,
            })
            .collect();
        if keyed.is_empty() {
            continue;
        }
        list = list.child(heading(menu.title));
        for (keys, label) in keyed {
            list = list.child(row(keys, label.trim_end_matches("...")));
        }
    }
    list = list.child(heading("Hex view"));
    for (keys, what) in [
        ("0-9 A-F", "Type over (or insert) bytes in the hex column"),
        ("Tab", "Switch between the hex and text columns"),
        ("Arrows, PgUp/PgDn", "Move the cursor"),
        ("Shift + move/click", "Select bytes"),
        ("Backspace / Del", "Delete bytes (insert mode)"),
        ("Alt+Ins", "Copy the cursor's offset"),
        ("F1", "Command palette"),
    ] {
        list = list.child(row(keys, what));
    }
    list = list.child(heading("Code panel"));
    for (keys, what) in [
        ("Double-click", "Edit an instruction"),
        ("Enter", "Write it and edit the next one"),
        ("Esc", "Stop editing"),
    ] {
        list = list.child(row(keys, what));
    }
    // A scrolling box with a scrollbar laid over its right edge.
    div()
        .relative()
        .h(px(460.))
        .child(
            div()
                .id("shortcuts")
                .size_full()
                .overflow_y_scroll()
                .track_scroll(scroll)
                .pr(px(16.))
                .text_size(px(12.))
                .child(list),
        )
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .child(Scrollbar::vertical(scroll).scrollbar_show(ScrollbarShow::Always)),
        )
}

/// Write panics to crash.log in the settings folder, so a crash leaves
/// something to put in a bug report (release builds have no console).
fn install_crash_log() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(dir) = settings::config_dir() {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let backtrace = std::backtrace::Backtrace::force_capture();
            let thread = std::thread::current();
            let report = format!(
                "==== {APP_NAME} {VERSION} crashed at {} ====\n\
                 OS: {} ({})\nThread: {}\n{info}\n\nBacktrace:\n{backtrace}\n\n",
                templates::unix_time(secs),
                std::env::consts::OS,
                std::env::consts::ARCH,
                thread.name().unwrap_or("unnamed"),
            );
            if std::fs::create_dir_all(&dir).is_ok() {
                use std::io::Write;
                let log = dir.join("crash.log");
                // Keep the log from growing forever: start over past 1 MiB.
                let append = std::fs::metadata(&log).is_ok_and(|m| m.len() < 1 << 20);
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(append)
                    .write(true)
                    .truncate(!append)
                    .open(&log)
                {
                    let _ = f.write_all(report.as_bytes());
                }
                let _ = std::fs::write(dir.join("crashed.flag"), VERSION);
            }
        }
        default_hook(info);
    }));
}

/// If the last run crashed, say so once (and where the details are).
fn crash_notice() -> Option<String> {
    let dir = settings::config_dir()?;
    let flag = dir.join("crashed.flag");
    if !flag.exists() {
        return None;
    }
    let _ = std::fs::remove_file(&flag);
    Some(format!(
        "{APP_NAME} closed unexpectedly last time. Details are in {} (Help > Open data folder).",
        dir.join("crash.log").display()
    ))
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// "11.2 MB", "512 KB", "37 bytes".
fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} bytes")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

/// A clickable row in a pick list (disks, processes, memory regions).
fn pick_row(id: impl Into<gpui::ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .px(px(8.))
        .py(px(4.))
        .rounded(px(5.))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(HOVER())))
}

/// Data inspector rows that can be edited, and the type each one writes.
fn inspector_type(row_name: &str) -> Option<ValueType> {
    Some(match row_name {
        "Int8" => ValueType::I8,
        "UInt8" => ValueType::U8,
        "Int16" => ValueType::I16,
        "UInt16" => ValueType::U16,
        "Int32" => ValueType::I32,
        "UInt32" => ValueType::U32,
        "Int64" => ValueType::I64,
        "UInt64" => ValueType::U64,
        "Single (float32)" => ValueType::F32,
        "Double (float64)" => ValueType::F64,
        _ => return None,
    })
}

/// The icon shown next to a command in the menus (files in assets/icons/).
fn command_icon(cmd: Command) -> Option<&'static str> {
    Some(match cmd {
        C::Open => "icons/open.svg",
        C::Close => "icons/close.svg",
        C::Save => "icons/save.svg",
        C::SaveAs => "icons/save-as.svg",
        C::Exit => "icons/exit.svg",
        C::Undo => "icons/undo.svg",
        C::Redo => "icons/redo.svg",
        C::Cut => "icons/cut.svg",
        C::Copy => "icons/copy.svg",
        C::PasteInsert => "icons/paste.svg",
        C::PasteWrite => "icons/paste-write.svg",
        C::Delete => "icons/delete.svg",
        C::CopyAsHex => "icons/hash.svg",
        C::CopyAsC => "icons/code.svg",
        C::CopyAsRust => "icons/braces.svg",
        C::InsertBytes => "icons/insert.svg",
        C::FillSelection => "icons/fill.svg",
        C::SelectBlock => "icons/select.svg",
        C::SelectAll => "icons/select-all.svg",
        C::CopyOffset => "icons/locate.svg",
        C::ToggleInsertMode => "icons/text-cursor.svg",
        C::Find => "icons/search.svg",
        C::Replace => "icons/replace.svg",
        C::FindNext => "icons/arrow-down.svg",
        C::FindPrev => "icons/arrow-up.svg",
        C::GoTo => "icons/goto.svg",
        C::GoToStart => "icons/to-start.svg",
        C::GoToEnd => "icons/to-end.svg",
        C::Panel(SidePanel::Inspector) => "icons/panel-right.svg",
        C::Panel(SidePanel::Structure) => "icons/structure.svg",
        C::Panel(SidePanel::ValueSearch) => "icons/value-search.svg",
        C::Panel(SidePanel::Bookmarks) => "icons/bookmark.svg",
        C::AddBookmark => "icons/bookmark-plus.svg",
        C::Panel(SidePanel::Strings) => "icons/strings.svg",
        C::Panel(SidePanel::Code) => "icons/code.svg",
        C::Panel(SidePanel::Patches) => "icons/patch-import.svg",
        C::ExportPatch => "icons/patch-export.svg",
        C::ImportPatch => "icons/patch-import.svg",
        C::OpenDisk => "icons/disk.svg",
        C::SaveSelection => "icons/patch-export.svg",
        C::InsertFile => "icons/patch-import.svg",
        C::Assemble => "icons/pencil.svg",
        C::FindReferences => "icons/search.svg",
        C::OpenProcess => "icons/memory.svg",
        C::OpenRecent(_) => "icons/clock.svg",
        C::ClearRecent => "icons/delete.svg",
        C::Checksums => "icons/checksum.svg",
        C::Statistics => "icons/chart.svg",
        C::CompareWith => "icons/compare.svg",
        C::NextDifference => "icons/chevron-down.svg",
        C::PrevDifference => "icons/chevron-up.svg",
        C::StopComparing => "icons/stop.svg",
        C::NextTab => "icons/chevron-right.svg",
        C::CommandPalette => "icons/command.svg",
        C::ToggleMinimap => "icons/minimap.svg",
        C::ToggleSideBySide => "icons/compare.svg",
        C::About => "icons/info.svg",
        C::Shortcuts => "icons/keyboard.svg",
        C::OpenDataFolder => "icons/folder.svg",
        C::PrevTab => "icons/chevron-left.svg",
        // View options are choices: they show a tick when selected instead.
        C::Theme(_)
        | C::Accent(_)
        | C::BytesPerRow(_)
        | C::GroupSize(_)
        | C::OffsetsHex(_)
        | C::TextEncoding(_)
        | C::ToggleOffsetColumn
        | C::ToggleHexColumn
        | C::ToggleTextColumn => return None,
    })
}

/// Move `cursor` by `delta`, staying within 0..=len.
fn step(cursor: u64, delta: i64, len: u64) -> u64 {
    (cursor as i64 + delta).clamp(0, len as i64) as u64
}

/// "1024" (decimal) or "0x400" (hex) -> count, with a sanity limit.
fn parse_count(s: &str) -> Result<u64, String> {
    let n = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
    .ok_or("Not a valid number")?;
    if n == 0 || n > MAX_FILL {
        return Err("Number must be between 1 and 268435456".into());
    }
    Ok(n)
}

/// A plain text cell.
fn cell(text: impl Into<SharedString>) -> Div {
    div().child(text.into())
}

type MouseDownHandler = Box<dyn Fn(&MouseDownEvent, &mut Window, &mut App)>;
type MouseMoveHandler = Box<dyn Fn(&MouseMoveEvent, &mut Window, &mut App)>;

/// Clicking a byte: move the cursor there (Shift+click extends the selection).
fn click(cx: &mut Context<HexEditor>, offset: u64, pane: Pane) -> MouseDownHandler {
    Box::new(cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
        if ev.modifiers.shift {
            this.anchor.get_or_insert(this.cursor);
        } else {
            this.anchor = None;
        }
        this.drag_start = Some(this.anchor.unwrap_or(offset));
        this.cursor = offset.min(this.len());
        this.low_nibble = false;
        this.pane = pane;
        this.message = "".into();
        window.focus(&this.focus_handle);
        cx.notify();
    }))
}

/// Dragging over a byte with the button held: extend the selection to it.
fn drag(cx: &mut Context<HexEditor>, offset: u64) -> MouseMoveHandler {
    Box::new(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
        let Some(start) = this.drag_start else { return };
        if ev.pressed_button != Some(MouseButton::Left) {
            this.drag_start = None;
            return;
        }
        let offset = offset.min(this.len());
        if this.cursor != offset {
            this.anchor.get_or_insert(start);
            this.cursor = offset;
            cx.notify();
        }
    }))
}

/// One pill of a segmented control; the active one is raised.
fn segment_pill(id: &'static str, label: &'static str, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(12.))
        .py(px(3.))
        .rounded(px(5.))
        .cursor_pointer()
        .font_family(UI_FONT)
        .text_color(rgb(if active { FG() } else { DIM() }))
        .when(active, |d| d.bg(rgb(SURFACE())))
        .when(!active, |d| d.hover(|s| s.text_color(rgb(FG()))))
        .child(label)
}

/// One row of the Structure tree: a heading (click to open/close) or a
/// "name  value" field. Clicking either selects its bytes.
fn structure_row(
    node: &templates::Node,
    key: String,
    depth: u32,
    color: Option<u32>,
    open: bool,
    cursor: u64,
    cx: &mut Context<HexEditor>,
) -> Stateful<Div> {
    let (offset, size) = (node.offset, node.size);
    let is_group = !node.children.is_empty();
    let here = !is_group && size > 0 && cursor >= offset && cursor < offset + size;
    let row = div()
        .id(SharedString::from(format!("s-{key}")))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .mx(px(6.))
        .pl(px(6. + depth as f32 * 14.))
        .pr(px(8.))
        .py(px(if is_group { 3. } else { 2. }))
        .rounded(px(5.))
        .cursor_pointer()
        .when(here, |d| d.bg(rgb(SELECTION_BG())))
        .hover(|s| s.bg(rgb(SURFACE())));
    let row = if is_group {
        row.font_family(UI_FONT)
            .child(
                svg()
                    .path(if open {
                        "icons/chevron-down.svg"
                    } else {
                        "icons/chevron-right.svg"
                    })
                    .size(px(12.))
                    .text_color(rgb(DIM())),
            )
            .when_some(color, |d, c| {
                d.child(div().size(px(8.)).rounded_full().bg(rgb(c)))
            })
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(node.name.clone()),
            )
    } else {
        row.child(div().w(px(12.)).flex_none())
            .when_some(color, |d, c| {
                d.child(div().size(px(8.)).rounded_full().bg(rgb(c)))
            })
            .child(
                div()
                    .w(px(150.))
                    .flex_none()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(UI_FONT)
                    .text_color(rgb(DIM()))
                    .child(node.name.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(node.value.clone()),
            )
    };
    row.on_mouse_down(
        MouseButton::Left,
        cx.listener(move |this, _: &MouseDownEvent, _, cx| {
            if is_group && !this.expanded.remove(&key) {
                this.expanded.insert(key.clone());
            }
            if size > 0 {
                this.select(offset, size);
            }
            cx.notify();
        }),
    )
}

/// "Select contents" row: selects the data an entry describes.
fn contents_row(
    key: &str,
    (offset, size): (u64, u64),
    depth: u32,
    cx: &mut Context<HexEditor>,
) -> Stateful<Div> {
    div()
        .id(SharedString::from(format!("c-{key}")))
        .flex()
        .flex_row()
        .gap(px(8.))
        .mx(px(6.))
        .pl(px(26. + depth as f32 * 14.))
        .pr(px(8.))
        .py(px(2.))
        .rounded(px(5.))
        .cursor_pointer()
        .text_color(rgb(ACCENT()))
        .hover(|s| s.bg(rgb(SURFACE())))
        .font_family(UI_FONT)
        .child(format!("Select contents: 0x{offset:X}, {size} bytes"))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                this.select(offset, size);
                cx.notify();
            }),
        )
}

/// A small text button in a panel header.
fn small_button(
    id: &'static str,
    label: &'static str,
    cx: &mut Context<HexEditor>,
    on_click: impl Fn(&mut HexEditor, &mut Window, &mut Context<HexEditor>) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .px(px(8.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(rgb(SURFACE()))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(HOVER())))
        .font_family(UI_FONT)
        .text_size(px(12.))
        .text_color(rgb(FG()))
        .child(label)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                on_click(this, window, cx);
                cx.notify();
            }),
        )
}

/// A segmented-control pill that changes editor state when clicked.
fn segment(
    id: &'static str,
    label: &'static str,
    active: bool,
    cx: &mut Context<HexEditor>,
    on_click: impl Fn(&mut HexEditor) + 'static,
) -> Stateful<Div> {
    segment_pill(id, label, active).on_mouse_down(
        MouseButton::Left,
        cx.listener(move |this, _: &MouseDownEvent, _, cx| {
            on_click(this);
            cx.notify();
        }),
    )
}

/// An on/off switch: a rounded track with a white knob that slides to the right when on.
fn switch(
    id: impl Into<gpui::ElementId>,
    on: bool,
    cx: &mut Context<HexEditor>,
    on_click: impl Fn(&mut HexEditor) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .w(px(32.))
        .h(px(18.))
        .p(px(2.))
        .rounded_full()
        .cursor_pointer()
        .bg(rgb(if on { ACCENT() } else { HOVER() }))
        .when(on, |d| d.justify_end())
        .child(div().size(px(14.)).rounded_full().bg(rgb(0xffffff)))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                on_click(this);
                cx.notify();
            }),
        )
}

/// "Label value" pair in the status bar.
fn stat(label: &'static str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_row()
        .gap(px(6.))
        .child(label)
        .child(div().text_color(rgb(FG())).child(value.into()))
}

/// NID -> name: the built-in list plus nids.txt in the settings folder.
/// Each line of nids.txt is either a function name, or a NID and a name
/// (e.g. `8B72CDA1 cellPadGetData`) for names that don't hash normally.
fn load_nid_table() -> HashMap<u32, String> {
    let text = settings::config_dir()
        .and_then(|d| std::fs::read_to_string(d.join("nids.txt")).ok())
        .unwrap_or_default();
    let mut extra = Vec::new();
    let mut explicit = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once(char::is_whitespace) {
            Some((nid, name)) if nid.len() == 8 => {
                if let Ok(nid) = u32::from_str_radix(nid, 16) {
                    explicit.push((nid, name.trim().to_string()));
                }
            }
            _ => extra.push(line.to_string()),
        }
    }
    let mut table = code::name_table(&extra);
    table.extend(explicit);
    table
}

/// Small tag in the status bar, e.g. "HEX" or "OVR".
fn pill(text: &'static str) -> Div {
    div()
        .px(px(6.))
        .rounded(px(4.))
        .bg(rgb(SURFACE()))
        .text_size(px(11.))
        .text_color(rgb(FG()))
        .child(text)
}

/// A choice pill inside a dialog that sets something on the editor.
/// Dialog content only gets `&mut App`, so it updates the editor through its Entity.
fn dialog_choice(
    editor: &Entity<HexEditor>,
    id: &'static str,
    label: &'static str,
    active: bool,
    set: impl Fn(&mut HexEditor) + 'static,
) -> Stateful<Div> {
    let editor = editor.clone();
    segment_pill(id, label, active).on_mouse_down(
        MouseButton::Left,
        move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| {
            editor.update(cx, |e, cx| {
                set(e);
                cx.notify();
            });
        },
    )
}

/// Text / Hex values pill inside the Find and Replace dialogs.
/// Dialog content only gets `&mut App`, so it updates the editor through its Entity.
fn dialog_segment(
    editor: &Entity<HexEditor>,
    id: &'static str,
    label: &'static str,
    active: bool,
    hex: bool,
) -> Stateful<Div> {
    let editor = editor.clone();
    segment_pill(id, label, active).on_mouse_down(
        MouseButton::Left,
        move |_: &MouseDownEvent, _: &mut Window, cx: &mut App| {
            editor.update(cx, |e, cx| {
                e.search_hex = hex;
                cx.notify();
            });
        },
    )
}

// ---------------------------------------------------------------------------
// GPUI glue
// ---------------------------------------------------------------------------

impl Focusable for HexEditor {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for HexEditor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Keep the window title in sync: "Project HxD — file.bin *" (the * means unsaved)
        let title = match &self.doc {
            Some(d) => format!(
                "{APP_NAME} — {}{}",
                d.title(),
                if d.is_dirty() { " *" } else { "" }
            ),
            None => APP_NAME.to_string(),
        };
        if title != self.window_title {
            window.set_window_title(&title);
            self.window_title = title;
        }

        // Menus taller than this scroll instead of running off the window.
        let max_menu_height = window.viewport_size().height - px(48.);
        let menu_bar = self.render_menu_bar(max_menu_height, cx);
        // Only show tabs once something is open.
        let tab_bar = (self.doc.is_some() || self.tabs.len() > 1).then(|| self.render_tab_bar(cx));
        let hex_view = self.render_hex_view(cx);
        self.build_regions();
        // Remember the window's size and position (saved with the settings).
        let bounds = window.window_bounds();
        self.maximized = matches!(
            bounds,
            WindowBounds::Maximized(_) | WindowBounds::Fullscreen(_)
        );
        let b = bounds.get_bounds();
        self.window_rect = Some((
            f32::from(b.origin.x),
            f32::from(b.origin.y),
            f32::from(b.size.width),
            f32::from(b.size.height),
        ));
        // Save view options / recent files whenever they change.
        let now = self.current_settings();
        if now != self.saved_settings {
            settings::save(&now).ok();
            self.saved_settings = now;
        }
        let inspector = self
            .side_panel
            .map(|panel| self.render_side_panel(panel, cx));
        let status = self.render_status();

        div()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key))
            // Clicking anywhere outside a menu closes it.
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, _, cx| {
                    if this.open_menu.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _, _| this.drag_start = None),
            )
            // Drop files from Explorer onto the window to open them in tabs.
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                for path in paths.paths() {
                    this.open_path(path.clone());
                }
                cx.notify();
            }))
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG()))
            .text_color(rgb(FG()))
            .font_family(MONO_FONT)
            .text_size(px(14.))
            .child(menu_bar)
            .children(tab_bar)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_hidden()
                    .flex()
                    .flex_row()
                    .child(hex_view)
                    .children(inspector),
            )
            .child(status)
    }
}

/// The window's top-level view: the editor, plus gpui-component's dialog layer
/// drawn on top of it.
///
/// The dialogs live here rather than inside `HexEditor::render` because a dialog's
/// contents are built by reading the editor (`editor.read(cx)`), and GPUI panics
/// if you read a view while that same view is in the middle of rendering.
struct AppView {
    editor: Entity<HexEditor>,
    _observe_editor: Subscription,
}

impl AppView {
    fn new(editor: Entity<HexEditor>, cx: &mut Context<Self>) -> Self {
        // Re-render (and so rebuild any open dialog) whenever the editor changes,
        // e.g. to show an error message or a new Text/Hex choice.
        let _observe_editor = cx.observe(&editor, |_, _, cx| cx.notify());
        Self {
            editor,
            _observe_editor,
        }
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .child(self.editor.clone())
            // gpui-component draws its dialogs here, on top of everything.
            .children(Root::render_dialog_layer(window, cx))
    }
}

fn main() {
    install_crash_log();
    let path = std::env::args_os().nth(1).map(PathBuf::from);

    // with_assets: lets svg().path("icons/...") find the icons embedded in assets.rs
    Application::new()
        .with_assets(assets::Assets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            let saved = settings::load();
            theme::set(saved.light_theme, saved.accent);
            let mode = if saved.light_theme {
                ThemeMode::Light
            } else {
                ThemeMode::Dark
            };
            Theme::change(mode, None, cx);

            // Reopen where the window was last time; otherwise centre it at a size
            // wide enough for 32 bytes per row plus the side panel.
            let bounds = match saved.window {
                Some((x, y, w, h)) => Bounds {
                    origin: point(px(x), px(y)),
                    size: size(px(w), px(h)),
                },
                None => Bounds::centered(None, size(px(1520.), px(752.)), cx),
            };
            let window_bounds = if saved.maximized {
                WindowBounds::Maximized(bounds)
            } else {
                WindowBounds::Windowed(bounds)
            };
            let options = WindowOptions {
                window_bounds: Some(window_bounds),
                titlebar: Some(TitlebarOptions {
                    title: Some(APP_NAME.into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            cx.open_window(options, |window, cx| {
                let editor = cx.new(|cx| {
                    let mut editor = HexEditor::new(window, cx);
                    if let Some(path) = path {
                        editor.open_path(path);
                    }
                    editor
                });
                window.focus(&editor.read(cx).focus_handle);
                let app = cx.new(|cx| AppView::new(editor, cx));
                // gpui-component needs its Root as the window's top view (for dialogs).
                cx.new(|cx| Root::new(app, window, cx))
            })
            .expect("failed to open window");
            cx.activate(true);
        });
}
