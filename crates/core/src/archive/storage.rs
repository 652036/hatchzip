//! The archive's bytes, whether one file or a split set (`.001`, `.002`, ...,
//! RAR volumes, or a native split ZIP's `.z01`, ..., `.zip`), and the only
//! code allowed to shrink them.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};

use crate::platform;

#[derive(Clone, Debug)]
pub struct Part {
    pub path: PathBuf,
    /// Where this part begins in the joined archive.
    pub start: u64,
    /// The part's length before extraction started.
    pub len: u64,
}

/// Bytes from the end of the archive saved to a side file, served back at
/// their original offsets once the real ones are truncated away.
pub struct Tail {
    pub start: u64,
    pub bytes: Vec<u8>,
}

pub struct Storage {
    parts: Arc<[Part]>,
    /// The first part stays open and locked for the whole run, so two runs
    /// can't eat the same archive.
    first: File,
    /// Set for an extraction that keeps the archive. Every method that
    /// changes the archive's bytes refuses from then on, so a bug elsewhere
    /// can't cost the user an archive they asked to keep.
    whole: AtomicBool,
    reads: Arc<Reads>,
    sfv_checked: AtomicBool,
}

/// How much of the archive its readers have read. Opening a compressed tar
/// decodes all of it before anything else, which takes minutes for a large
/// one, so front ends show this from another thread while an archive opens.
#[derive(Debug, Default)]
pub struct Reads {
    pub done: AtomicU64,
    /// How much the current pass reads in all: the archive's length, or
    /// less when a resumed compressed tar is read from its resume point.
    pub total: AtomicU64,
}

impl Reads {
    pub fn reset(&self) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
    }

    /// The share of the pass read so far, if a pass is under way.
    pub fn fraction(&self) -> Option<f64> {
        let total = self.total.load(Ordering::Relaxed);
        let done = self.done.load(Ordering::Relaxed);
        (total > 0).then(|| (done as f64 / total as f64).min(1.0))
    }
}

impl Storage {
    /// Opens `path`, plus its sibling volumes if it is part of a split set.
    pub fn open(path: &Path, writable: bool) -> Result<Self> {
        let paths = volume_set(path)?;
        let mut parts = Vec::with_capacity(paths.len());
        let mut start = 0;
        for p in paths {
            let len = fs::metadata(&p)
                .with_context(|| format!("reading {}", p.display()))?
                .len();
            parts.push(Part {
                path: p,
                start,
                len,
            });
            start += len;
        }
        Self::with_parts(parts, writable)
    }

    /// Reopens a set whose original layout was recorded in the journal.
    pub fn from_parts(recorded: &[(PathBuf, u64)], writable: bool) -> Result<Self> {
        let mut parts = Vec::with_capacity(recorded.len());
        let mut start = 0;
        for (path, len) in recorded {
            parts.push(Part {
                path: path.clone(),
                start,
                len: *len,
            });
            start += len;
        }
        Self::with_parts(parts, writable)
    }

    fn with_parts(parts: Vec<Part>, writable: bool) -> Result<Self> {
        // Extracting in place shrinks and deletes the volumes. Through a
        // link, that would happen to whatever file it points to, which need
        // not be an archive at all.
        if writable {
            for p in &parts {
                if fs::symlink_metadata(&p.path).is_ok_and(|m| m.is_symlink()) {
                    bail!(
                        "{} is a link. HatchZip changes the archive file itself, so open the file \
                         the link points to instead. Nothing was modified",
                        p.path.display()
                    );
                }
            }
        }
        let path = &parts[0].path;
        let first = if writable {
            platform::open_exclusive(path).map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => {
                    anyhow!(
                        "{} is in use by another program or HatchZip process",
                        path.display()
                    )
                }
                _ => anyhow!(e).context(format!(
                    "opening {} for reading and writing",
                    path.display()
                )),
            })?
        } else {
            File::open(path).with_context(|| format!("opening {}", path.display()))?
        };
        Ok(Self {
            parts: parts.into(),
            first,
            whole: AtomicBool::new(false),
            reads: Arc::default(),
            sfv_checked: AtomicBool::new(false),
        })
    }

    /// Whether this storage has already been verified against an .sfv file.
    pub fn sfv_checked(&self) -> bool {
        self.sfv_checked.load(Ordering::Relaxed)
    }

    pub fn mark_sfv_checked(&self) {
        self.sfv_checked.store(true, Ordering::Relaxed);
    }

    /// From now on nothing may shrink, punch, write to or delete the
    /// archive.
    pub fn protect(&self) {
        self.whole.store(true, Ordering::Relaxed);
    }

    pub fn protected(&self) -> bool {
        self.whole.load(Ordering::Relaxed)
    }

    fn may_change(&self) -> Result<()> {
        if self.protected() {
            bail!(
                "refusing to modify {}: this extraction keeps the archive",
                self.primary().display()
            );
        }
        Ok(())
    }

    /// The first volume that has another name, if any. Shrinking a file
    /// shrinks it under every name it has, so extracting in place would
    /// empty a hard link that may be the only copy someone meant to keep.
    pub fn hard_linked(&self) -> Option<&Path> {
        self.parts
            .iter()
            .find(|p| platform::link_count(&p.path).is_ok_and(|n| n > 1))
            .map(|p| p.path.as_path())
    }

    pub fn primary(&self) -> &Path {
        &self.parts[0].path
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    pub fn record(&self) -> Vec<(PathBuf, u64)> {
        self.parts.iter().map(|p| (p.path.clone(), p.len)).collect()
    }

    /// The archive's original length.
    pub fn original_len(&self) -> u64 {
        self.parts.last().map_or(0, |p| p.start + p.len)
    }

    /// How much of the archive is still on disk, checking that what is left
    /// is an untouched prefix of the original.
    pub fn current_len(&self) -> Result<u64> {
        let mut end = 0;
        for (i, p) in self.parts.iter().enumerate() {
            let actual = match fs::metadata(&p.path) {
                Ok(m) => m.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound && i > 0 => 0,
                Err(e) => return Err(e).with_context(|| format!("reading {}", p.path.display())),
            };
            if actual > p.len {
                bail!(
                    "{} has grown since extraction started and will not be modified",
                    p.path.display()
                );
            }
            if actual == 0 && i > 0 {
                break;
            }
            if end != p.start {
                bail!(
                    "{} is missing a piece before {}",
                    self.primary().display(),
                    p.path.display()
                );
            }
            end = p.start + actual;
            if actual < p.len {
                break;
            }
        }
        Ok(end)
    }

    /// Shrinks the archive to its first `len` bytes: whole volumes past that
    /// point are deleted, the one it falls in is truncated.
    pub fn set_len(&self, len: u64) -> Result<()> {
        self.may_change()?;
        for (i, p) in self.parts.iter().enumerate().rev() {
            if p.start + p.len <= len {
                break;
            }
            if i == 0 {
                platform::set_len_now(&self.first, len)?;
            } else if p.start >= len {
                match fs::remove_file(&p.path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        return Err(e).with_context(|| format!("deleting {}", p.path.display()));
                    }
                    _ => {}
                }
            } else {
                let f = OpenOptions::new().write(true).open(&p.path)?;
                if f.metadata()?.len() > len - p.start {
                    platform::set_len_now(&f, len - p.start)?;
                }
            }
        }
        Ok(())
    }

    /// Gives back the disk space of the bytes in `[from, to)` while every
    /// offset stays where it was; they read as zeros afterwards. Returns
    /// false if the filesystem can't. Filesystems free whole blocks only, so
    /// up to a block at each end may stay allocated until truncation.
    pub fn punch(&self, from: u64, to: u64) -> Result<bool> {
        self.may_change()?;
        for (i, p) in self.parts.iter().enumerate() {
            let (start, end) = (from.max(p.start), to.min(p.start + p.len));
            if start >= end {
                continue;
            }
            let (offset, len) = (start - p.start, end - start);
            let punched = if i == 0 {
                platform::punch_hole(&self.first, offset, len)
            } else {
                OpenOptions::new()
                    .write(true)
                    .open(&p.path)
                    .and_then(|f| platform::punch_hole(&f, offset, len))
            };
            if !punched.with_context(|| format!("freeing space in {}", p.path.display()))? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Like [`set_len`](Self::set_len), but also cuts volumes that grew past
    /// their original length. Only for undoing an interrupted restore, which
    /// is the one thing that appends to an archive: the volume it appended to
    /// may have been whole, and `set_len` never touches whole volumes.
    pub fn cut_to(&self, len: u64) -> Result<()> {
        self.may_change()?;
        for (i, p) in self.parts.iter().enumerate().rev() {
            let keep = len.saturating_sub(p.start).min(p.len);
            if i > 0 && keep == 0 {
                match fs::remove_file(&p.path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        return Err(e).with_context(|| format!("deleting {}", p.path.display()));
                    }
                    _ => {}
                }
                continue;
            }
            let shrink = |f: &File| -> io::Result<()> {
                if f.metadata()?.len() > keep {
                    platform::set_len_now(f, keep)?;
                    f.sync_all()?;
                }
                Ok(())
            };
            let done = if i == 0 {
                shrink(&self.first)
            } else {
                match OpenOptions::new().write(true).open(&p.path) {
                    Ok(f) => shrink(&f),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                }
            };
            done.with_context(|| format!("shortening {}", p.path.display()))?;
        }
        Ok(())
    }

    /// Writes `bytes` at `offset` of the joined archive and flushes them to
    /// disk. Bytes inside the archive go to the volume that holds them; bytes
    /// past its current end go to the last volume still there, which grows.
    pub fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<()> {
        self.may_change()?;
        let end = self.current_len()?;
        if offset > end {
            bail!(
                "{} is shorter than expected; refusing to write past its end",
                self.primary().display()
            );
        }
        let last = self.parts.partition_point(|p| p.start < end).max(1) - 1;
        let mut at = offset;
        let mut rest = bytes;
        while !rest.is_empty() {
            let i = if at >= end {
                last
            } else {
                self.parts.partition_point(|p| p.start <= at) - 1
            };
            let p = &self.parts[i];
            let room = if i == last {
                rest.len()
            } else {
                ((p.start + p.len - at) as usize).min(rest.len())
            };
            let (now, later) = rest.split_at(room);
            self.write_part(i, at - p.start, now)
                .with_context(|| format!("writing to {}", p.path.display()))?;
            at += room as u64;
            rest = later;
        }
        Ok(())
    }

    fn write_part(&self, i: usize, at: u64, bytes: &[u8]) -> io::Result<()> {
        let write = |mut f: &File| -> io::Result<()> {
            f.seek(SeekFrom::Start(at))?;
            io::Write::write_all(&mut f, bytes)?;
            f.sync_all()
        };
        if i == 0 {
            // On Windows the locked handle is the only one allowed to write.
            write(&self.first)
        } else {
            write(&OpenOptions::new().write(true).open(&self.parts[i].path)?)
        }
    }

    /// Deletes whatever is left of every part.
    pub fn remove(self) -> Result<()> {
        self.may_change()?;
        let Self { parts, first, .. } = self;
        drop(first);
        for p in parts.iter() {
            match fs::remove_file(&p.path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("deleting {}", p.path.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// A reader of the joined archive. With a tail, the archive ends where
    /// the tail does: a split ZIP's index is served rewritten, and can be
    /// shorter or longer than the bytes it stands for. Every other tail ends
    /// exactly at the archive's original end.
    pub fn reader(&self, tail: Option<Arc<Tail>>) -> Reader {
        let len = tail
            .as_ref()
            .map_or(self.original_len(), |t| t.start + t.bytes.len() as u64);
        Reader {
            parts: self.parts.clone(),
            open: None,
            tail,
            len,
            pos: 0,
            reads: self.reads.clone(),
            buf: Vec::new(),
            buf_start: 0,
            buf_len: 0,
            pending_reads: 0,
        }
    }

    /// Counts what every reader made from now on reads into `reads`, a pass
    /// over the whole archive by default.
    pub fn count_reads(&mut self, reads: Arc<Reads>) {
        reads.done.store(0, Ordering::Relaxed);
        reads.total.store(self.original_len(), Ordering::Relaxed);
        self.reads = reads;
    }

    /// Shares the byte counter used by archive reads with another reader.
    pub fn reads(&self) -> Arc<Reads> {
        self.reads.clone()
    }

    /// Starts the count over for a pass that reads `total` bytes.
    pub fn expect_reads(&self, total: u64) {
        self.reads.done.store(0, Ordering::Relaxed);
        self.reads.total.store(total, Ordering::Relaxed);
    }
}

/// The path of the first volume, if `path` names any volume of a split set.
pub fn first_volume(path: &Path) -> PathBuf {
    if let Some(rar) = rar_volume(path) {
        return rar.first();
    }
    if let Some(zip) = zip_volume(path) {
        return zip.segment(0);
    }
    match split_suffix(path) {
        Some((base, width, _)) => numbered(&base, width, 1),
        None => path.to_path_buf(),
    }
}

/// The path volume `index` of the archive whose first volume is `primary`
/// has, whether or not it exists. `None` past the only volume of an archive
/// that is not split.
pub fn volume_path(primary: &Path, index: usize) -> Option<PathBuf> {
    if index == 0 {
        return Some(primary.to_path_buf());
    }
    if let Some(rar) = rar_naming(primary) {
        return rar.volume(index);
    }
    match split_suffix(primary) {
        Some((base, width, _)) => Some(numbered(&base, width, index as u64 + 1)),
        None => (index == 0).then(|| primary.to_path_buf()),
    }
}

/// [`volume_path`] for a set of `count` volumes. Only a native split ZIP
/// needs the count: its last segment is `<stem>.zip`, not the next number.
/// A set of one is never split, whatever its name: an earlier build may have
/// extracted a lone `data.z01` as the one file it is.
pub fn volume_path_in(primary: &Path, index: usize, count: usize) -> Option<PathBuf> {
    if count > 1
        && let Some(zip) = split_zip_naming(primary)
    {
        return Some(if index + 1 == count {
            zip.last()
        } else {
            zip.segment(index)
        });
    }
    volume_path(primary, index)
}

/// Whether `primary` is the first segment of a native split ZIP by its name,
/// `<stem>.z01`.
pub fn is_split_zip(primary: &Path) -> bool {
    split_zip_naming(primary).is_some()
}

/// Segment `disk` of the native split ZIP whose first segment is `primary`
/// (`.z01` is disk 0), counting from `.z01` up and never `.zip`.
pub fn split_zip_segment(primary: &Path, disk: usize) -> Option<PathBuf> {
    split_zip_naming(primary).map(|z| z.segment(disk))
}

/// The last segment, `<stem>.zip`, of the native split ZIP whose first
/// segment is `primary`.
pub fn split_zip_last(primary: &Path) -> Option<PathBuf> {
    split_zip_naming(primary).map(|z| z.last())
}

fn split_zip_naming(primary: &Path) -> Option<ZipSet> {
    if rar_naming(primary).is_some() {
        return None;
    }
    zip_naming(primary).filter(|z| z.disk == Some(0))
}

fn volume_set(path: &Path) -> Result<Vec<PathBuf>> {
    if rar_volume(path).is_none()
        && let Some(zip) = zip_volume(path)
    {
        if zip.disk != Some(0) {
            bail!(
                "{} is not the first part of a split ZIP. Open {} instead",
                path.display(),
                zip.segment(0).display()
            );
        }
        let mut parts = vec![path.to_path_buf()];
        while zip.segment(parts.len()).exists() {
            parts.push(zip.segment(parts.len()));
        }
        let last = zip.last();
        if !last.exists() {
            bail!(
                "{} is missing. It is the last part of this split ZIP and holds its index, so put \
                 it next to {} and try again. Nothing was modified",
                last.display(),
                path.display()
            );
        }
        parts.push(last);
        return Ok(parts);
    }
    if let Some(rar) = rar_volume(path) {
        if rar.index != 0 {
            bail!(
                "{} is not the first volume. Open {} instead",
                path.display(),
                rar.first().display()
            );
        }
        let mut volumes = vec![path.to_path_buf()];
        while let Some(next) = rar.volume(volumes.len()).filter(|p| p.exists()) {
            volumes.push(next);
        }
        return Ok(volumes);
    }
    let Some((base, width, n)) = split_suffix(path) else {
        return Ok(vec![path.to_path_buf()]);
    };
    if n != 1 {
        bail!(
            "{} is not the first part. Open {} instead",
            path.display(),
            numbered(&base, width, 1).display()
        );
    }
    let mut parts = vec![path.to_path_buf()];
    loop {
        let next = numbered(&base, width, parts.len() as u64 + 1);
        if !next.exists() {
            return Ok(parts);
        }
        parts.push(next);
    }
}

/// `game.7z.001` is `("game.7z", 3, 1)`. Only names with a real extension
/// before the number count, so a file that just happens to end in digits
/// isn't mistaken for a volume.
fn split_suffix(path: &Path) -> Option<(PathBuf, usize, u64)> {
    let name = path.file_name()?.to_str()?;
    let (stem, digits) = name.rsplit_once('.')?;
    if digits.len() < 3 || !digits.bytes().all(|b| b.is_ascii_digit()) || !stem.contains('.') {
        return None;
    }
    Some((
        path.with_file_name(stem),
        digits.len(),
        digits.parse().ok()?,
    ))
}

fn numbered(base: &Path, width: usize, n: u64) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(format!(".{n:0width$}"));
    PathBuf::from(s)
}

const READ_BUF_SIZE: usize = 64 * 1024;

struct OpenPart {
    index: usize,
    file: File,
    file_pos: u64,
}

/// Reads the joined archive. Parts or regions that were already truncated
/// away read as zeros: format parsers scan backwards over them looking for
/// end records, and zeros never match a signature.
pub struct Reader {
    parts: Arc<[Part]>,
    open: Option<OpenPart>,
    tail: Option<Arc<Tail>>,
    len: u64,
    pos: u64,
    reads: Arc<Reads>,
    /// Lazily allocated so tail-only and large-read callers pay nothing.
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
    pending_reads: u64,
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.read_at_pos(buf)?;
        self.record_read(n);
        Ok(n)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.flush_reads();
    }
}

impl Reader {
    fn record_read(&mut self, n: usize) {
        if n == 0 {
            if self.pos >= self.len {
                self.flush_reads();
            }
            return;
        }
        let total = self.reads.total.load(Ordering::Relaxed);
        if total == 0 {
            self.pending_reads = 0;
            return;
        }
        self.pending_reads += n as u64;
        let threshold = (total / 200).clamp(1, READ_BUF_SIZE as u64);
        if self.pending_reads >= threshold {
            self.reads
                .done
                .fetch_add(self.pending_reads, Ordering::Relaxed);
            self.pending_reads = 0;
        }
    }

    fn flush_reads(&mut self) {
        if self.pending_reads > 0 {
            if self.reads.total.load(Ordering::Relaxed) > 0 {
                self.reads
                    .done
                    .fetch_add(self.pending_reads, Ordering::Relaxed);
            }
            self.pending_reads = 0;
        }
    }

    fn read_open_part(
        open: &mut Option<OpenPart>,
        target_offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let Some(open) = open else {
            return Ok(0);
        };
        if open.file_pos != target_offset {
            open.file.seek(SeekFrom::Start(target_offset))?;
            open.file_pos = target_offset;
        }
        match open.file.read(dst) {
            Ok(n) => {
                open.file_pos += n as u64;
                Ok(n)
            }
            Err(e) => {
                open.file_pos = u64::MAX;
                Err(e)
            }
        }
    }

    fn read_at_pos(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let live_end = match &self.tail {
            Some(t) if self.pos >= t.start => {
                let at = (self.pos - t.start) as usize;
                let src = t.bytes.get(at..).unwrap_or(&[]);
                let n = src.len().min(buf.len());
                buf[..n].copy_from_slice(&src[..n]);
                self.pos += n as u64;
                return Ok(n);
            }
            Some(t) => t.start,
            None => self.len,
        };
        if self.buf_len > 0
            && self.pos >= self.buf_start
            && self.pos < self.buf_start + self.buf_len as u64
        {
            let offset = (self.pos - self.buf_start) as usize;
            let n = (self.buf_len - offset).min(buf.len());
            buf[..n].copy_from_slice(&self.buf[offset..offset + n]);
            self.pos += n as u64;
            return Ok(n);
        }
        let i = self.parts.partition_point(|p| p.start <= self.pos) - 1;
        let part = &self.parts[i];
        let part_start = part.start;
        let part_room = (part.start + part.len).min(live_end) - self.pos;
        if self.open.as_ref().is_none_or(|o| o.index != i) {
            self.open = File::open(&part.path).ok().map(|file| OpenPart {
                index: i,
                file,
                file_pos: 0,
            });
        }
        let target_offset = self.pos - part_start;
        // Large reads go straight into the caller's buffer so callers with
        // their own buffers don't copy twice.
        if buf.len() >= READ_BUF_SIZE {
            let room = part_room.min(buf.len() as u64) as usize;
            let n = Self::read_open_part(&mut self.open, target_offset, &mut buf[..room])?;
            let n = if n == 0 {
                buf[..room].fill(0);
                room
            } else {
                n
            };
            self.pos += n as u64;
            return Ok(n);
        }
        let fill_room = part_room.min(READ_BUF_SIZE as u64) as usize;
        if self.buf.is_empty() {
            self.buf.resize(READ_BUF_SIZE, 0);
        }
        self.buf_len = 0;
        let n = Self::read_open_part(&mut self.open, target_offset, &mut self.buf[..fill_room])?;
        let filled = if n == 0 {
            self.buf[..fill_room].fill(0);
            fill_room
        } else {
            n
        };
        self.buf_start = self.pos;
        self.buf_len = filled;
        let out = filled.min(buf.len());
        buf[..out].copy_from_slice(&self.buf[..out]);
        self.pos += out as u64;
        Ok(out)
    }
}

impl Seek for Reader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad seek"))?;
        Ok(self.pos)
    }
}

/// How the volumes of a RAR set are named, and which one a path is.
struct RarSet {
    /// The path without the part of the name that changes.
    stem: PathBuf,
    style: RarStyle,
    /// 0 for the first volume.
    index: usize,
    /// Upper case extensions stay upper case.
    upper: bool,
}

enum RarStyle {
    /// `name.part1.rar`, `name.part01.rar`: the number's width is kept.
    Part { width: usize },
    /// `name.rar`, `name.r00`, `name.r01`, ..., `name.r99`, `name.s00`, ...
    Old,
}

impl RarSet {
    fn first(&self) -> PathBuf {
        self.volume(0).expect("the first volume always has a name")
    }

    /// `None` past `name.z99`, the last name the old style has.
    fn volume(&self, index: usize) -> Option<PathBuf> {
        let mut name = self.stem.as_os_str().to_owned();
        let case = |s: String| if self.upper { s.to_uppercase() } else { s };
        match self.style {
            RarStyle::Part { width } => {
                name.push(case(format!(".part{:0width$}.rar", index.checked_add(1)?)));
            }
            RarStyle::Old if index == 0 => name.push(case(".rar".into())),
            RarStyle::Old => {
                let n = index - 1;
                let letter = u8::try_from(n / 100)
                    .ok()
                    .and_then(|l| b'r'.checked_add(l))
                    .filter(|l| *l <= b'z')?;
                name.push(case(format!(".{}{:02}", letter as char, n % 100)));
            }
        }
        Some(PathBuf::from(name))
    }

    fn has_volume(&self, index: usize) -> bool {
        self.volume(index).is_some_and(|p| p.exists())
    }
}

/// Recognises a volume of a RAR set by its name. A bare `name.rar` counts
/// only if `name.r00` sits next to it, so a single RAR file is not a set.
fn rar_volume(path: &Path) -> Option<RarSet> {
    let set = rar_naming(path)?;
    if matches!(set.style, RarStyle::Old) && set.index == 0 && !set.has_volume(1) {
        return None;
    }
    Some(set)
}

/// [`rar_volume`] by the name alone: a bare `name.rar` is the first volume
/// of a set whether or not `name.r00` is there, as it may already be gone.
fn rar_naming(path: &Path) -> Option<RarSet> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let upper = name.chars().rev().take(3).all(|c| !c.is_ascii_lowercase());
    let (stem_len, ext) = lower.rsplit_once('.').map(|(s, e)| (s.len(), e))?;
    let stem = &name[..stem_len];
    if ext == "rar" {
        if let Some((before, digits)) = stem.to_ascii_lowercase().rsplit_once(".part")
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            let n: usize = digits.parse().ok()?;
            return Some(RarSet {
                stem: path.with_file_name(&name[..before.len()]),
                style: RarStyle::Part {
                    width: digits.len(),
                },
                index: n.checked_sub(1)?,
                upper,
            });
        }
        return Some(RarSet {
            stem: path.with_file_name(stem),
            style: RarStyle::Old,
            index: 0,
            upper,
        });
    }
    let bytes = ext.as_bytes();
    if bytes.len() == 3
        && (b'r'..=b'z').contains(&bytes[0])
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
    {
        let n = usize::from(bytes[0] - b'r') * 100
            + usize::from(bytes[1] - b'0') * 10
            + usize::from(bytes[2] - b'0');
        let set = RarSet {
            stem: path.with_file_name(stem),
            style: RarStyle::Old,
            index: n + 1,
            upper,
        };
        // Other formats number their volumes the same way (`.z01` for a
        // split ZIP), so it is a RAR volume only next to its first one. RAR
        // reaches `.z00` only after `.y99`, and volumes are deleted from the
        // last, so `.y99` is there for as long as a `.z` volume is.
        let past_y = bytes[0] == b'z';
        return (set.has_volume(0) && (!past_y || set.has_volume(800))).then_some(set);
    }
    None
}

/// How the segments of a native split ZIP are named: `game.z01`, `game.z02`,
/// ..., `game.z99`, `game.z100`, ..., and last `game.zip`, which holds the
/// index. Info-ZIP `zip -s`, WinZip and WinRAR write them so.
struct ZipSet {
    /// The path without its extension.
    stem: PathBuf,
    /// The disk a `.zNN` segment is (`.z01` is 0), `None` for the `.zip`.
    disk: Option<usize>,
    /// Upper case extensions stay upper case.
    upper: bool,
}

impl ZipSet {
    fn named(&self, ext: String) -> PathBuf {
        let mut name = self.stem.as_os_str().to_owned();
        name.push(if self.upper { ext.to_uppercase() } else { ext });
        PathBuf::from(name)
    }

    fn segment(&self, disk: usize) -> PathBuf {
        self.named(format!(".z{:02}", disk + 1))
    }

    fn last(&self) -> PathBuf {
        self.named(".zip".into())
    }
}

/// A native split ZIP segment by its name alone: any `.zNN`, and any `.zip`.
fn zip_naming(path: &Path) -> Option<ZipSet> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    let upper = !ext.chars().any(|c| c.is_ascii_lowercase());
    let lower = ext.to_ascii_lowercase();
    let disk = if lower == "zip" {
        None
    } else {
        let digits = lower.strip_prefix('z')?;
        // `.z01` to `.z99`, then `.z100` with no padding.
        if digits.len() < 2
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 2 && digits.starts_with('0'))
        {
            return None;
        }
        let n: usize = digits.parse().ok()?;
        Some(n.checked_sub(1)?)
    };
    Some(ZipSet {
        stem: path.with_file_name(stem),
        disk,
        upper,
    })
}

/// The native split ZIP `path` is a segment of. Any `.zNN` is one; a `.zip`
/// only when `<stem>.z01` is next to it, or the journal of an extraction
/// that has already deleted `<stem>.z01`'s neighbours is. Callers ask
/// [`rar_volume`] first, which takes a `.zNN` next to its RAR set.
fn zip_volume(path: &Path) -> Option<ZipSet> {
    let set = zip_naming(path)?;
    if set.disk.is_none() {
        let first = set.segment(0);
        let mut journal = first.as_os_str().to_owned();
        journal.push(".hatchzip");
        if !first.exists() && !Path::new(&journal).exists() {
            return None;
        }
    }
    Some(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `.z01` up to `.z99`, then `.z100`; upper case stays; the `.zip` and
    /// every segment find the first one, and only with it next to the
    /// `.zip`.
    #[test]
    fn split_zip_segments_are_named_and_found() {
        let dir = std::env::temp_dir().join(format!("hatchzip-zipset-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let first = dir.join("game.z01");
        assert_eq!(split_zip_segment(&first, 98), Some(dir.join("game.z99")));
        assert_eq!(split_zip_segment(&first, 99), Some(dir.join("game.z100")));
        assert_eq!(split_zip_last(&first), Some(dir.join("game.zip")));
        assert_eq!(
            split_zip_segment(&dir.join("GAME.Z01"), 1),
            Some(dir.join("GAME.Z02"))
        );
        assert_eq!(
            volume_path_in(&first, 2, 3),
            Some(dir.join("game.zip")),
            "the last of three is the .zip"
        );
        assert_eq!(volume_path_in(&first, 1, 3), Some(dir.join("game.z02")));
        assert_eq!(
            volume_path_in(&first, 0, 1),
            Some(first.clone()),
            "a set of one is the file itself"
        );
        assert!(zip_naming(&dir.join("game.z1")).is_none());
        assert!(zip_naming(&dir.join("game.z001")).is_none());
        assert!(zip_naming(&dir.join("game.z00")).is_none());

        // A lone .zip is not a set.
        fs::write(dir.join("game.zip"), b"x").unwrap();
        assert_eq!(first_volume(&dir.join("game.zip")), dir.join("game.zip"));
        // With the first segment next to it, or its journal, it is.
        fs::write(&first, b"x").unwrap();
        assert_eq!(first_volume(&dir.join("game.zip")), first);
        assert_eq!(first_volume(&dir.join("game.z07")), first);
        fs::remove_file(&first).unwrap();
        fs::write(dir.join("game.z01.hatchzip"), b"{}").unwrap();
        assert_eq!(first_volume(&dir.join("game.zip")), first);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A `.zNN` is a RAR volume only next to its `.rar` and `.y99`, which
    /// RAR writes before it reaches `.z00`.
    #[test]
    fn a_z_volume_is_rar_only_past_y99() {
        let dir = std::env::temp_dir().join(format!("hatchzip-rarz-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("game.rar"), b"x").unwrap();
        fs::write(dir.join("game.r00"), b"x").unwrap();
        fs::write(dir.join("game.z01"), b"x").unwrap();
        assert_eq!(first_volume(&dir.join("game.z01")), dir.join("game.z01"));
        assert!(is_split_zip(&dir.join("game.z01")));
        fs::write(dir.join("game.y99"), b"x").unwrap();
        assert_eq!(first_volume(&dir.join("game.z01")), dir.join("game.rar"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A tail longer or shorter than the bytes it stands for moves the end
    /// the reader reports, so a search for end records from the end finds
    /// them.
    #[test]
    fn a_reader_ends_where_its_tail_does() {
        let dir = std::env::temp_dir().join(format!("hatchzip-tailend-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("game.bin");
        fs::write(&path, vec![7u8; 100]).unwrap();
        let storage = Storage::open(&path, false).unwrap();
        for len in [10usize, 60] {
            let tail = Arc::new(Tail {
                start: 80,
                bytes: vec![1; len],
            });
            let mut r = storage.reader(Some(tail));
            assert_eq!(r.seek(SeekFrom::End(0)).unwrap(), 80 + len as u64);
            let mut all = Vec::new();
            r.seek(SeekFrom::Start(0)).unwrap();
            r.read_to_end(&mut all).unwrap();
            assert_eq!(all.len(), 80 + len);
            assert!(all[80..].iter().all(|&b| b == 1));
        }
        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The letter of `.r00` counts up to `z`; a set that needs more names is
    /// not followed past `.z99`, where the letter would leave the alphabet.
    #[test]
    fn old_style_rar_volume_names_end_at_z99() {
        let set = RarSet {
            stem: PathBuf::from("set"),
            style: RarStyle::Old,
            index: 0,
            upper: false,
        };
        let name = |i| set.volume(i).map(|p| p.to_string_lossy().into_owned());
        assert_eq!(name(0).as_deref(), Some("set.rar"));
        assert_eq!(name(1).as_deref(), Some("set.r00"));
        assert_eq!(name(101).as_deref(), Some("set.s00"));
        assert_eq!(name(900).as_deref(), Some("set.z99"));
        assert_eq!(name(901), None);
        assert_eq!(name(14_301), None);
    }

    /// What front ends show while an archive opens: every reader counts, a
    /// split set is one pass, and a pass can start part way in.
    #[test]
    fn reads_are_counted_across_volumes() {
        let dir = std::env::temp_dir().join(format!("hatchzip-reads-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("game.7z.001"), vec![1u8; 3000]).unwrap();
        fs::write(dir.join("game.7z.002"), vec![2u8; 1000]).unwrap();

        let mut storage = Storage::open(&dir.join("game.7z.001"), false).unwrap();
        let reads = Arc::new(Reads::default());
        storage.count_reads(reads.clone());
        assert_eq!(reads.fraction(), Some(0.0));

        let mut half = vec![0; 2000];
        storage.reader(None).read_exact(&mut half).unwrap();
        assert_eq!(reads.fraction(), Some(0.5));
        let mut rest = Vec::new();
        let mut r = storage.reader(None);
        r.seek(SeekFrom::Start(2000)).unwrap();
        r.read_to_end(&mut rest).unwrap();
        assert_eq!(reads.fraction(), Some(1.0));

        // A resumed pass that starts at byte 3000 has 1000 bytes to read.
        storage.expect_reads(1000);
        let mut last = vec![0; 500];
        r.seek(SeekFrom::Start(3000)).unwrap();
        r.read_exact(&mut last).unwrap();
        assert_eq!(reads.fraction(), Some(0.5));

        reads.reset();
        assert_eq!(reads.fraction(), None);
        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Small sequential reads and nearby seeks stay inside the read-ahead
    /// window, large reads and tail-only reads skip allocating it, volume and
    /// tail boundaries never leak stale bytes, truncated/missing regions
    /// zero-fill, and batched `Reads` accounting flushes accurately.
    #[test]
    fn read_ahead_buffer_handles_seeks_boundaries_truncation_and_reads() {
        let dir = std::env::temp_dir().join(format!("hatchzip-readbuf-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        // Two volumes so part-boundary refills and cross-volume seeks are exercised.
        let part1: Vec<u8> = (0..(READ_BUF_SIZE + 500))
            .map(|i| (i % 251) as u8)
            .collect();
        let part2: Vec<u8> = (0..4000).map(|i| ((i + 7) % 241) as u8).collect();
        let p1 = dir.join("set.7z.001");
        let p2 = dir.join("set.7z.002");
        fs::write(&p1, &part1).unwrap();
        fs::write(&p2, &part2).unwrap();

        let mut storage = Storage::open(&p1, false).unwrap();

        // When Reads::total is 0, no atomic writes happen.
        {
            let mut r = storage.reader(None);
            let mut big = vec![0u8; READ_BUF_SIZE];
            r.read_exact(&mut big).unwrap();
            assert_eq!(big, part1[..READ_BUF_SIZE]);
            assert!(
                r.buf.is_empty(),
                "a large direct read must not allocate the internal buffer"
            );
            assert_eq!(storage.reads().done.load(Ordering::Relaxed), 0);
        }

        // A tail-only reader also avoids allocating the internal buffer.
        {
            let tail = Arc::new(Tail {
                start: (part1.len() + part2.len() - 16) as u64,
                bytes: vec![0xAA; 32],
            });
            let mut r = storage.reader(Some(tail));
            r.seek(SeekFrom::Start((part1.len() + part2.len() - 16) as u64))
                .unwrap();
            let mut out = vec![0u8; 32];
            r.read_exact(&mut out).unwrap();
            assert_eq!(out, vec![0xAA; 32]);
            assert!(
                r.buf.is_empty(),
                "tail-only reads must not allocate the internal buffer"
            );
        }

        // Small reads allocate the buffer and serve nearby seeks from memory
        // without advancing the open file handle.
        {
            let mut r = storage.reader(None);
            let mut small = [0u8; 3];
            r.read_exact(&mut small).unwrap();
            assert_eq!(small, part1[..3]);
            assert_eq!(r.buf.len(), READ_BUF_SIZE);
            assert_eq!(r.buf_start, 0);
            assert_eq!(r.buf_len, READ_BUF_SIZE);
            let file_pos_after_fill = r.open.as_ref().unwrap().file_pos;
            assert_eq!(file_pos_after_fill, READ_BUF_SIZE as u64);

            // Nearby forward and backward seeks stay inside the buffer.
            r.seek(SeekFrom::Start(1234)).unwrap();
            let mut mid = [0u8; 17];
            r.read_exact(&mut mid).unwrap();
            assert_eq!(mid, part1[1234..1251]);
            assert_eq!(r.open.as_ref().unwrap().file_pos, file_pos_after_fill);

            r.seek(SeekFrom::Start(10)).unwrap();
            let mut back = [0u8; 5];
            r.read_exact(&mut back).unwrap();
            assert_eq!(back, part1[10..15]);
            assert_eq!(r.open.as_ref().unwrap().file_pos, file_pos_after_fill);

            // Reading across the volume boundary refills from part 2 with no stale data.
            let boundary = part1.len() as u64 - 10;
            r.seek(SeekFrom::Start(boundary)).unwrap();
            let mut across = vec![0u8; 25];
            r.read_exact(&mut across).unwrap();
            assert_eq!(&across[..10], &part1[part1.len() - 10..]);
            assert_eq!(&across[10..], &part2[..15]);
            assert_eq!(r.buf_start, part1.len() as u64);
            assert_eq!(r.buf_len, part2.len());
        }

        // Tail boundary: buffer stops at tail.start and serves tail bytes thereafter.
        {
            let tail_start = part1.len() as u64 + 100;
            let tail = Arc::new(Tail {
                start: tail_start,
                bytes: vec![0x55; 20],
            });
            let mut r = storage.reader(Some(tail));
            r.seek(SeekFrom::Start(tail_start - 10)).unwrap();
            let mut buf = vec![0u8; 30];
            r.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[..10], &part2[90..100]);
            assert_eq!(&buf[10..], &[0x55; 20]);
            assert_eq!(r.buf_start + r.buf_len as u64, tail_start);
        }

        // Batched Reads::fraction accuracy across small reads and Drop flush.
        {
            let total = (part1.len() + part2.len()) as u64;
            let reads = Arc::new(Reads::default());
            storage.count_reads(reads.clone());
            assert_eq!(reads.fraction(), Some(0.0));
            {
                let mut r = storage.reader(None);
                // Read a single small chunk smaller than total/200; Drop flushes it.
                let mut tiny = [0u8; 10];
                r.read_exact(&mut tiny).unwrap();
                assert_eq!(reads.done.load(Ordering::Relaxed), 0);
            }
            assert_eq!(reads.done.load(Ordering::Relaxed), 10);

            // Read the rest and verify fraction reaches 1.0.
            let mut r = storage.reader(None);
            r.seek(SeekFrom::Start(10)).unwrap();
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
            assert_eq!(rest.len() as u64 + 10, total);
            assert_eq!(reads.fraction(), Some(1.0));
            reads.reset();
        }

        // Truncated part and missing volume zero-fill cleanly through the buffer.
        {
            let recorded = storage.record();
            drop(storage);
            // Truncate part 1 to 100 bytes and remove part 2 completely.
            File::options()
                .write(true)
                .open(&p1)
                .unwrap()
                .set_len(100)
                .unwrap();
            fs::remove_file(&p2).unwrap();

            let resumed = Storage::from_parts(&recorded, false).unwrap();
            let mut r = resumed.reader(None);
            // Read spanning the live prefix and truncated suffix of part 1.
            r.seek(SeekFrom::Start(90)).unwrap();
            let mut span = vec![0xFFu8; 30];
            r.read_exact(&mut span).unwrap();
            assert_eq!(&span[..10], &part1[90..100]);
            assert!(span[10..].iter().all(|&b| b == 0));

            // Read inside the deleted part 2 returns zeros.
            r.seek(SeekFrom::Start(part1.len() as u64 + 50)).unwrap();
            let mut missing = vec![0xFFu8; 64];
            r.read_exact(&mut missing).unwrap();
            assert!(missing.iter().all(|&b| b == 0));
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
