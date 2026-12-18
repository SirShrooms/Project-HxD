//! File access for the hex editor. GPUI-free so it can be unit tested on its own.
//!
//! ## How it works: a piece table
//!
//! The original file is never loaded whole and never changed until you save.
//! Bytes you type go into an append-only `added` buffer. The document is
//! described by a list of *pieces*, each pointing at a span of either the
//! original file or the `added` buffer:
//!
//! ```text
//! original: [A B C D E F]        added: [x y]
//! pieces:   (Orig 0..2) (Add 0..2) (Orig 3..6)
//! document: A B x y D E F        <- "C" overwritten with "x", "y" inserted
//! ```
//!
//! Insert, delete and overwrite only split and rearrange pieces, so they are
//! instant even on huge files. Undo is a saved copy of the (small) piece list.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const PAGE_SIZE: u64 = 64 * 1024;
const MAX_CACHED_PAGES: usize = 64; // 4 MiB of cache
const CHUNK: usize = 1024 * 1024; // block size for saving and searching

#[derive(Clone, Copy, PartialEq, Debug)]
enum Source {
    Original,
    Added,
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Piece {
    source: Source,
    start: u64, // offset within the source
    len: u64,
}

#[derive(Clone)]
struct Snapshot {
    pieces: Vec<Piece>,
    state: u64,
    cursor_hint: u64,
}

/// Where a document's original bytes come from, other than a normal file:
/// a whole disk, or a block of another program's memory (see platform.rs).
pub trait RawSource {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
}

pub struct Document {
    path: PathBuf,
    title: String,                   // shown on the tab and in the title bar
    file: Option<File>,              // None for raw sources (and briefly while saving)
    raw: Option<Box<dyn RawSource>>, // disk or process memory instead of a file
    read_only: bool,                 // nothing can be changed (e.g. disks)
    fixed_size: bool,                // overwrite only: no insert/delete (disks, memory)
    base: u64,                       // address shown for offset 0 (memory regions)
    original_len: u64,
    pages: Vec<(u64, Vec<u8>)>, // (page index, bytes), oldest first
    added: Vec<u8>,
    pieces: Vec<Piece>,
    starts: Vec<u64>, // document offset where each piece starts
    len: u64,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    state: u64,       // id of the current edit state
    next_state: u64,  // next id to hand out
    saved_state: u64, // id of the state that matches the file on disk
}

impl Document {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        let title = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let mut doc = Self {
            path,
            title,
            file: Some(file),
            raw: None,
            read_only: false,
            fixed_size: false,
            base: 0,
            original_len: len,
            pages: Vec::new(),
            added: Vec::new(),
            pieces: Vec::new(),
            starts: Vec::new(),
            len: 0,
            undo: Vec::new(),
            redo: Vec::new(),
            state: 0,
            next_state: 1,
            saved_state: 0,
        };
        doc.reset_pieces();
        Ok(doc)
    }

    /// A disk or memory region: `len` bytes read through `source`.
    /// Its size never changes; `read_only` blocks all edits.
    pub fn from_raw(
        title: String,
        len: u64,
        base: u64,
        source: Box<dyn RawSource>,
        read_only: bool,
    ) -> Self {
        let mut doc = Self {
            path: PathBuf::new(),
            title,
            file: None,
            raw: Some(source),
            read_only,
            fixed_size: true,
            base,
            original_len: len,
            pages: Vec::new(),
            added: Vec::new(),
            pieces: Vec::new(),
            starts: Vec::new(),
            len: 0,
            undo: Vec::new(),
            redo: Vec::new(),
            state: 0,
            next_state: 1,
            saved_state: 0,
        };
        doc.reset_pieces();
        doc
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    /// True for normal files (false for disks and process memory).
    pub fn is_file(&self) -> bool {
        self.raw.is_none()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Whether bytes can be inserted or deleted (not just overwritten).
    pub fn can_resize(&self) -> bool {
        !self.fixed_size && !self.read_only
    }

    /// The address shown for offset 0 (non-zero for memory regions).
    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    #[allow(dead_code)] // only used by tests for now
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_dirty(&self) -> bool {
        self.state != self.saved_state
    }

    /// Changes after every edit, undo and redo; lets views cache work.
    pub fn version(&self) -> u64 {
        self.state
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    // ---- Reading ----------------------------------------------------------

    pub fn get(&mut self, offset: u64) -> Option<u8> {
        let mut b = [0u8];
        (self.read_into(offset, &mut b) == 1).then_some(b[0])
    }

    /// Up to `count` bytes starting at `offset`.
    pub fn read_range(&mut self, offset: u64, count: usize) -> Vec<u8> {
        let n = (count as u64).min(self.len.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; n];
        let got = self.read_into(offset, &mut buf);
        buf.truncate(got);
        buf
    }

    /// True if the byte at `offset` was typed/pasted rather than from the file.
    pub fn is_modified(&self, offset: u64) -> bool {
        self.piece_at(offset)
            .is_some_and(|i| self.pieces[i].source == Source::Added)
    }

    /// Fill `buf` from `offset`. Returns how many bytes were read.
    pub fn read_into(&mut self, offset: u64, buf: &mut [u8]) -> usize {
        let Some(mut i) = self.piece_at(offset) else {
            return 0;
        };
        let mut done = 0;
        let mut pos = offset;
        while done < buf.len() && i < self.pieces.len() {
            let p = self.pieces[i];
            let within = pos - self.starts[i];
            let n = ((p.len - within) as usize).min(buf.len() - done);
            let src = p.start + within;
            let out = &mut buf[done..done + n];
            match p.source {
                Source::Added => out.copy_from_slice(&self.added[src as usize..src as usize + n]),
                Source::Original => {
                    if self.read_original(src, out).is_err() {
                        return done;
                    }
                }
            }
            done += n;
            pos += n as u64;
            i += 1;
        }
        done
    }

    // ---- Editing ----------------------------------------------------------
    // Every public edit is one undo step. `cursor_hint` is where undo puts the cursor.

    pub fn insert(&mut self, offset: u64, data: &[u8]) {
        if data.is_empty() || offset > self.len || !self.can_resize() {
            return;
        }
        self.checkpoint(offset);
        self.insert_raw(offset, data);
    }

    pub fn delete(&mut self, offset: u64, count: u64) {
        let count = count.min(self.len.saturating_sub(offset));
        if count == 0 || !self.can_resize() {
            return;
        }
        self.checkpoint(offset);
        self.delete_raw(offset, count);
    }

    /// Overwrite bytes; anything past the end of the file is appended
    /// (or cut off, for disks and memory, whose size can't change).
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) {
        if self.read_only || offset > self.len {
            return;
        }
        let data = if self.fixed_size {
            &data[..data.len().min((self.len - offset) as usize)]
        } else {
            data
        };
        if data.is_empty() {
            return;
        }
        self.checkpoint(offset);
        let existing = (data.len() as u64).min(self.len - offset);
        self.delete_raw(offset, existing);
        self.insert_raw(offset, data);
    }

    /// Replace `count` bytes at `offset` with `data` (lengths may differ).
    pub fn replace(&mut self, offset: u64, count: u64, data: &[u8]) {
        if !self.can_resize() {
            return;
        }
        self.checkpoint(offset);
        self.delete_raw(offset, count.min(self.len.saturating_sub(offset)));
        self.insert_raw(offset, data);
    }

    /// Several replacements as a single undo step (used by Replace all).
    /// `spans` must be sorted by offset and not overlap.
    pub fn replace_many(&mut self, spans: &[u64], count: u64, data: &[u8]) {
        if spans.is_empty() || !self.can_resize() {
            return;
        }
        self.checkpoint(spans[0]);
        // Work backwards so earlier offsets stay valid.
        for &off in spans.iter().rev() {
            self.delete_raw(off, count);
            self.insert_raw(off, data);
        }
    }

    /// Several overwrites as a single undo step (used to apply patches).
    /// An offset past the end of the file pads the gap with zeros first.
    pub fn overwrite_many(&mut self, edits: &[(u64, Vec<u8>)]) {
        let Some(first) = edits.first() else { return };
        if self.read_only {
            return;
        }
        self.checkpoint(first.0);
        for (offset, data) in edits {
            // Fixed-size documents: skip anything past the end, trim what overlaps it.
            let data = if self.fixed_size {
                if *offset >= self.len {
                    continue;
                }
                &data[..data.len().min((self.len - offset) as usize)]
            } else {
                &data[..]
            };
            if *offset > self.len {
                let gap = vec![0u8; (*offset - self.len) as usize];
                let end = self.len;
                self.insert_raw(end, &gap);
            }
            let existing = (data.len() as u64).min(self.len - offset);
            self.delete_raw(*offset, existing);
            self.insert_raw(*offset, data);
        }
    }

    /// Undo. Returns where to put the cursor.
    pub fn undo(&mut self) -> Option<u64> {
        let snap = self.undo.pop()?;
        let hint = snap.cursor_hint;
        let current = self.snapshot(hint);
        self.redo.push(current);
        self.restore(snap);
        Some(hint)
    }

    pub fn redo(&mut self) -> Option<u64> {
        let snap = self.redo.pop()?;
        let hint = snap.cursor_hint;
        let current = self.snapshot(hint);
        self.undo.push(current);
        self.restore(snap);
        Some(hint)
    }

    fn snapshot(&self, cursor_hint: u64) -> Snapshot {
        Snapshot {
            pieces: self.pieces.clone(),
            state: self.state,
            cursor_hint,
        }
    }

    fn restore(&mut self, snap: Snapshot) {
        self.pieces = snap.pieces;
        self.state = snap.state;
        self.rebuild_index();
    }

    fn checkpoint(&mut self, cursor_hint: u64) {
        let snap = self.snapshot(cursor_hint);
        self.undo.push(snap);
        self.redo.clear();
        self.state = self.next_state;
        self.next_state += 1;
    }

    fn insert_raw(&mut self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let add_start = self.added.len() as u64;
        self.added.extend_from_slice(data);
        let new = Piece {
            source: Source::Added,
            start: add_start,
            len: data.len() as u64,
        };

        let i = self.split_at(offset);
        // Typing byte after byte: grow the previous piece instead of adding one per byte.
        if i > 0 {
            let prev = &mut self.pieces[i - 1];
            if prev.source == Source::Added && prev.start + prev.len == add_start {
                prev.len += new.len;
                self.rebuild_index();
                return;
            }
        }
        self.pieces.insert(i, new);
        self.rebuild_index();
    }

    fn delete_raw(&mut self, offset: u64, count: u64) {
        if count == 0 {
            return;
        }
        let first = self.split_at(offset);
        let last = self.split_at(offset + count);
        self.pieces.drain(first..last);
        self.rebuild_index();
    }

    /// Make sure a piece boundary exists at `offset`; returns the index of the
    /// piece that starts there (or pieces.len() if `offset` is the end).
    fn split_at(&mut self, offset: u64) -> usize {
        if offset >= self.len {
            return self.pieces.len();
        }
        let i = self.piece_at(offset).unwrap();
        let within = offset - self.starts[i];
        if within == 0 {
            return i;
        }
        let p = self.pieces[i];
        self.pieces[i].len = within;
        self.pieces.insert(
            i + 1,
            Piece {
                source: p.source,
                start: p.start + within,
                len: p.len - within,
            },
        );
        self.rebuild_index();
        i + 1
    }

    fn piece_at(&self, offset: u64) -> Option<usize> {
        if offset >= self.len {
            return None;
        }
        // Last piece whose start <= offset (binary search).
        Some(self.starts.partition_point(|&s| s <= offset) - 1)
    }

    fn rebuild_index(&mut self) {
        self.pieces.retain(|p| p.len > 0);
        self.starts.clear();
        let mut pos = 0;
        for p in &self.pieces {
            self.starts.push(pos);
            pos += p.len;
        }
        self.len = pos;
    }

    fn reset_pieces(&mut self) {
        self.pieces = vec![Piece {
            source: Source::Original,
            start: 0,
            len: self.original_len,
        }];
        self.added.clear();
        self.pages.clear();
        self.rebuild_index();
    }

    // ---- Searching --------------------------------------------------------

    /// Find `pattern` starting at `from` (forward) or before `from` (backward).
    pub fn find(&mut self, pattern: &[u8], from: u64, forward: bool) -> Option<u64> {
        let m = pattern.len();
        if m == 0 || (m as u64) > self.len {
            return None;
        }
        let overlap = m - 1; // so matches that cross a chunk boundary aren't missed
        if forward {
            let mut pos = from;
            while pos < self.len {
                let block = self.read_range(pos, CHUNK + overlap);
                if let Some(i) = find_in(&block, pattern) {
                    return Some(pos + i as u64);
                }
                if block.len() < m {
                    break;
                }
                pos += (block.len() - overlap) as u64;
            }
        } else {
            let mut end = from.min(self.len); // search [.., end) with matches starting before `from`
            loop {
                let start = end.saturating_sub(CHUNK as u64);
                let block = self.read_range(start, (end - start) as usize + overlap);
                if let Some(i) = rfind_in(&block, pattern, (end - start) as usize) {
                    return Some(start + i as u64);
                }
                if start == 0 {
                    return None;
                }
                end = start;
            }
        }
        None
    }

    /// Offsets of every non-overlapping match (for Replace all).
    pub fn find_all(&mut self, pattern: &[u8]) -> Vec<u64> {
        let mut hits = Vec::new();
        let mut pos = 0;
        while let Some(at) = self.find(pattern, pos, true) {
            hits.push(at);
            pos = at + pattern.len() as u64;
        }
        hits
    }

    // ---- Saving -----------------------------------------------------------

    /// Save to the current file.
    pub fn save(&mut self) -> io::Result<()> {
        if let Some(raw) = self.raw.as_mut() {
            // Disks and memory: write only the changed bytes back, in place.
            if self.read_only {
                return Err(io::Error::other("opened read-only"));
            }
            for (p, &s) in self.pieces.iter().zip(&self.starts) {
                if p.source == Source::Added {
                    raw.write_at(s, &self.added[p.start as usize..(p.start + p.len) as usize])?;
                }
            }
            self.after_save();
            return Ok(());
        }
        if self.in_place_possible() {
            self.save_in_place()?;
        } else {
            // Size or layout changed: write a temp file next to it, then swap.
            let tmp = self.path.with_extension("hexed-tmp");
            self.write_all_to(&tmp)?;
            self.file = None; // Windows can't replace a file that's still open
            if let Err(e) = std::fs::rename(&tmp, &self.path) {
                self.file = Some(File::open(&self.path)?);
                std::fs::remove_file(&tmp).ok();
                return Err(e);
            }
            self.file = Some(File::open(&self.path)?);
        }
        self.after_save();
        Ok(())
    }

    /// Write the document to a new file and switch to editing that file.
    pub fn save_as(&mut self, new_path: impl AsRef<Path>) -> io::Result<()> {
        let new_path = new_path.as_ref();
        if new_path == self.path {
            return self.save();
        }
        self.write_all_to(new_path)?;
        // From now on this is a normal file (e.g. a saved memory dump).
        self.path = new_path.to_path_buf();
        self.title = new_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        self.file = Some(File::open(new_path)?);
        self.raw = None;
        self.read_only = false;
        self.fixed_size = false;
        self.base = 0;
        self.after_save();
        Ok(())
    }

    /// Same size, and every original byte is still at its original offset,
    /// so only the changed bytes need writing.
    fn in_place_possible(&self) -> bool {
        self.len == self.original_len
            && self
                .pieces
                .iter()
                .zip(&self.starts)
                .all(|(p, &s)| p.source == Source::Added || p.start == s)
    }

    fn save_in_place(&mut self) -> io::Result<()> {
        let mut out = OpenOptions::new().write(true).open(&self.path)?;
        for (p, &s) in self.pieces.iter().zip(&self.starts) {
            if p.source == Source::Added {
                out.seek(SeekFrom::Start(s))?;
                out.write_all(&self.added[p.start as usize..(p.start + p.len) as usize])?;
            }
        }
        out.sync_all()
    }

    fn write_all_to(&mut self, path: &Path) -> io::Result<()> {
        let mut out = BufWriter::new(File::create(path)?);
        let mut buf = vec![0u8; CHUNK];
        let mut pos = 0;
        while pos < self.len {
            let n = self.read_into(pos, &mut buf);
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read failed"));
            }
            out.write_all(&buf[..n])?;
            pos += n as u64;
        }
        out.into_inner().map_err(|e| e.into_error())?.sync_all()
    }

    fn after_save(&mut self) {
        self.original_len = self.len;
        self.reset_pieces();
        self.undo.clear();
        self.redo.clear();
        self.saved_state = self.state;
    }

    // ---- Original file access (paged) -------------------------------------

    fn read_original(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            let pos = offset + done as u64;
            let page = self.page(pos / PAGE_SIZE)?;
            let within = (pos % PAGE_SIZE) as usize;
            let n = (page.len() - within).min(out.len() - done);
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "past end"));
            }
            out[done..done + n].copy_from_slice(&page[within..within + n]);
            done += n;
        }
        Ok(())
    }

    fn page(&mut self, page: u64) -> io::Result<&Vec<u8>> {
        if let Some(i) = self.pages.iter().position(|(p, _)| *p == page) {
            return Ok(&self.pages[i].1);
        }
        let start = page * PAGE_SIZE;
        let size = PAGE_SIZE.min(self.original_len.saturating_sub(start)) as usize;
        let mut buf = vec![0u8; size];
        if let Some(raw) = self.raw.as_mut() {
            raw.read_at(start, &mut buf)?;
        } else {
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| io::Error::other("file closed"))?;
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut buf)?;
        }
        if self.pages.len() >= MAX_CACHED_PAGES {
            self.pages.remove(0);
        }
        self.pages.push((page, buf));
        Ok(&self.pages.last().unwrap().1)
    }
}

// ---- Comparing two documents ------------------------------------------------
// Bytes past the end of the shorter file count as different.

/// The first run of differing bytes at or after `from`: (start, length).
pub fn next_difference(a: &mut Document, b: &mut Document, from: u64) -> Option<(u64, u64)> {
    let end = a.len().max(b.len());
    let (mut buf_a, mut buf_b) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let mut run_start = None;
    let mut pos = from;
    while pos < end {
        let n = (CHUNK as u64).min(end - pos) as usize;
        let got_a = a.read_into(pos, &mut buf_a[..n]);
        let got_b = b.read_into(pos, &mut buf_b[..n]);
        for i in 0..n {
            let differ = i >= got_a || i >= got_b || buf_a[i] != buf_b[i];
            match (run_start, differ) {
                (None, true) => run_start = Some(pos + i as u64),
                (Some(s), false) => return Some((s, pos + i as u64 - s)),
                _ => {}
            }
        }
        pos += n as u64;
    }
    run_start.map(|s| (s, end - s))
}

/// The last run of differing bytes that starts before `before`: (start, length).
pub fn prev_difference(a: &mut Document, b: &mut Document, before: u64) -> Option<(u64, u64)> {
    let differs = |a: &mut Document, b: &mut Document, o: u64| a.get(o) != b.get(o);
    // Scan backwards for the last differing byte before `before`.
    let mut o = before.min(a.len().max(b.len()));
    let last = loop {
        if o == 0 {
            return None;
        }
        o -= 1;
        if differs(a, b, o) {
            break o;
        }
    };
    // Walk back to the start of that run, then measure it forwards.
    let mut start = last;
    while start > 0 && differs(a, b, start - 1) {
        start -= 1;
    }
    next_difference(a, b, start)
}

/// Total number of differing bytes.
pub fn count_differences(a: &mut Document, b: &mut Document) -> u64 {
    let end = a.len().max(b.len());
    let (mut buf_a, mut buf_b) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let mut count = 0;
    let mut pos = 0;
    while pos < end {
        let n = (CHUNK as u64).min(end - pos) as usize;
        let got_a = a.read_into(pos, &mut buf_a[..n]);
        let got_b = b.read_into(pos, &mut buf_b[..n]);
        count += (0..n)
            .filter(|&i| i >= got_a || i >= got_b || buf_a[i] != buf_b[i])
            .count() as u64;
        pos += n as u64;
    }
    count
}

fn find_in(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    (0..=hay.len() - needle.len()).find(|&i| hay[i] == first && &hay[i..i + needle.len()] == needle)
}

/// Last match that starts before `limit`.
fn rfind_in(hay: &[u8], needle: &[u8], limit: usize) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    let last_start = (hay.len() - needle.len()).min(limit.checked_sub(1)?);
    (0..=last_start)
        .rev()
        .find(|&i| &hay[i..i + needle.len()] == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, data: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hexed_test_{}_{}", std::process::id(), name));
        std::fs::write(&p, data).unwrap();
        p
    }

    fn all(d: &mut Document) -> Vec<u8> {
        let n = d.len() as usize;
        d.read_range(0, n)
    }

    #[test]
    fn reads_across_pages() {
        let data: Vec<u8> = (0..(PAGE_SIZE * 3 + 10)).map(|i| (i % 251) as u8).collect();
        let p = temp_file("pages", &data);
        let mut d = Document::open(&p).unwrap();
        let off = PAGE_SIZE - 4;
        assert_eq!(d.read_range(off, 8), data[off as usize..off as usize + 8]);
        assert_eq!(d.get(d.len()), None);
        let last = d.len() - 3;
        assert_eq!(d.read_range(last, 16).len(), 3);
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn insert_delete_overwrite_undo() {
        let p = temp_file("edit", b"Hello, world!");
        let mut d = Document::open(&p).unwrap();
        d.overwrite(0, b"J");
        d.insert(5, b"!!!");
        assert_eq!(all(&mut d), b"Jello!!!, world!");
        assert!(d.is_modified(0) && d.is_modified(6) && !d.is_modified(1));
        d.delete(8, 2);
        assert_eq!(all(&mut d), b"Jello!!!world!");
        d.overwrite(13, b"??"); // runs past the end: appends
        assert_eq!(all(&mut d), b"Jello!!!world??");

        assert_eq!(d.undo(), Some(13));
        assert_eq!(all(&mut d), b"Jello!!!world!");
        d.undo();
        d.undo();
        assert_eq!(d.undo(), Some(0));
        assert_eq!(all(&mut d), b"Hello, world!");
        assert!(!d.is_dirty());
        d.redo();
        assert_eq!(all(&mut d), b"Jello, world!");
        assert!(d.is_dirty());
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn typing_merges_pieces() {
        let p = temp_file("typing", b"0123456789");
        let mut d = Document::open(&p).unwrap();
        for (i, c) in b"abcde".iter().enumerate() {
            d.insert(2 + i as u64, &[*c]);
        }
        assert_eq!(all(&mut d), b"01abcde23456789");
        assert_eq!(d.pieces.len(), 3);
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn save_in_place_and_resized() {
        let p = temp_file("save", b"abcdef");
        let mut d = Document::open(&p).unwrap();
        d.overwrite(2, b"XY");
        assert!(d.in_place_possible());
        d.save().unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"abXYef");
        assert!(!d.is_dirty());

        d.insert(0, b">>");
        d.delete(7, 1);
        assert!(!d.in_place_possible());
        d.save().unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b">>abXYe");
        assert_eq!(all(&mut d), b">>abXYe");
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn save_as_leaves_original() {
        let p = temp_file("orig", b"abcdef");
        let q = temp_file("copy", b"");
        let mut d = Document::open(&p).unwrap();
        d.insert(3, b"+");
        d.save_as(&q).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"abcdef");
        assert_eq!(std::fs::read(&q).unwrap(), b"abc+def");
        assert_eq!(d.path(), q.as_path());
        std::fs::remove_file(p).ok();
        std::fs::remove_file(q).ok();
    }

    #[test]
    fn search_across_chunks() {
        let mut data = vec![0u8; CHUNK * 2 + 100];
        let at = CHUNK - 2; // straddles the first chunk boundary
        data[at..at + 4].copy_from_slice(b"FIND");
        data[CHUNK * 2 + 50..CHUNK * 2 + 54].copy_from_slice(b"FIND");
        let p = temp_file("search", &data);
        let mut d = Document::open(&p).unwrap();
        assert_eq!(d.find(b"FIND", 0, true), Some(at as u64));
        assert_eq!(
            d.find(b"FIND", at as u64 + 1, true),
            Some((CHUNK * 2 + 50) as u64)
        );
        assert_eq!(
            d.find(b"FIND", d.len(), false),
            Some((CHUNK * 2 + 50) as u64)
        );
        assert_eq!(
            d.find(b"FIND", (CHUNK * 2 + 50) as u64, false),
            Some(at as u64)
        );
        assert_eq!(d.find(b"FIND", at as u64, false), None);
        assert_eq!(d.find_all(b"FIND").len(), 2);
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn overwrite_many_is_one_undo_step() {
        let p = temp_file("many", b"0123456789");
        let mut d = Document::open(&p).unwrap();
        d.overwrite_many(&[
            (1, b"AB".to_vec()),
            (8, b"XYZ".to_vec()),
            (13, b"!".to_vec()),
        ]);
        assert_eq!(all(&mut d), b"0AB34567XYZ\0\0!");
        d.undo();
        assert_eq!(all(&mut d), b"0123456789");
        std::fs::remove_file(p).ok();
    }

    /// A pretend disk or memory region, held in a Vec.
    struct MemSource(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl RawSource for MemSource {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let data = self.0.borrow();
            let src = data
                .get(offset as usize..offset as usize + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
            self.0.borrow_mut()[offset as usize..offset as usize + bytes.len()]
                .copy_from_slice(bytes);
            Ok(())
        }
    }

    #[test]
    fn raw_sources_are_fixed_size() {
        let mem = std::rc::Rc::new(std::cell::RefCell::new(b"0123456789".to_vec()));
        let mut d = Document::from_raw(
            "memory".into(),
            10,
            0x1000,
            Box::new(MemSource(mem.clone())),
            false,
        );
        assert!(!d.is_file() && !d.can_resize());
        assert_eq!(d.base(), 0x1000);
        d.insert(0, b"no");
        d.delete(0, 1);
        assert_eq!(all(&mut d), b"0123456789"); // size can't change
        d.overwrite(8, b"ABCD"); // trimmed at the end
        assert_eq!(all(&mut d), b"01234567AB");
        d.save().unwrap();
        assert_eq!(&*mem.borrow(), b"01234567AB");
        assert!(!d.is_dirty());

        let mut ro =
            Document::from_raw("disk".into(), 10, 0, Box::new(MemSource(mem.clone())), true);
        ro.overwrite(0, b"X");
        assert_eq!(ro.get(0), Some(b'0'));
        assert!(ro.save().is_err());
    }

    #[test]
    fn replace_all() {
        let p = temp_file("replace", b"aXbXcX");
        let mut d = Document::open(&p).unwrap();
        let hits = d.find_all(b"X");
        d.replace_many(&hits, 1, b"--");
        assert_eq!(all(&mut d), b"a--b--c--");
        d.undo();
        assert_eq!(all(&mut d), b"aXbXcX");
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn compare() {
        let p = temp_file("cmp_a", b"same...DIFF...sameX");
        let q = temp_file("cmp_b", b"same...diff...same");
        let mut a = Document::open(&p).unwrap();
        let mut b = Document::open(&q).unwrap();
        assert_eq!(next_difference(&mut a, &mut b, 0), Some((7, 4)));
        assert_eq!(next_difference(&mut a, &mut b, 11), Some((18, 1))); // extra byte at the end
        assert_eq!(prev_difference(&mut a, &mut b, 18), Some((7, 4)));
        assert_eq!(prev_difference(&mut a, &mut b, 7), None);
        assert_eq!(count_differences(&mut a, &mut b), 5);
        std::fs::remove_file(p).ok();
        std::fs::remove_file(q).ok();
    }

    #[test]
    fn empty_file() {
        let p = temp_file("empty", b"");
        let mut d = Document::open(&p).unwrap();
        assert!(d.is_empty());
        assert_eq!(d.get(0), None);
        d.insert(0, b"hi");
        assert_eq!(all(&mut d), b"hi");
        std::fs::remove_file(p).ok();
    }
}
