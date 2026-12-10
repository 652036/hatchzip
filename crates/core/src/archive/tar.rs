//! An uncompressed tar is a run of header plus data records with nothing
//! shared between them, so every entry is a unit. There is no index; the
//! headers are read in one pass. On resume the same pass over what is left
//! stops at the truncation point, where the zeros read like the end of the
//! archive.

use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ::tar::EntryType;
use anyhow::{Context, Result, anyhow, bail};

use super::storage::{Reader, Storage, Tail};
use super::{Codec, Format, Item, Kind, Opened, Sink, Stream, Unit, Worker, safe_path};
use crate::fsutil;

struct Entry {
    data_start: u64,
    size: u64,
    /// For symlinks: the target, which tar keeps in the header, not the data.
    target: Option<Vec<u8>>,
}

struct Tar {
    storage: Arc<Storage>,
    entries: Vec<Entry>,
}

pub fn open(storage: &Arc<Storage>, tail: Option<Arc<Tail>>) -> Result<Opened> {
    let resuming = tail.as_ref().map(|t| t.start);
    let mut reader = storage.reader(tail);
    let mut units = Vec::new();
    let mut entries = Vec::new();
    let mut end: u64 = 0;
    let mut held = Vec::new();

    loop {
        let mut block = [0u8; 512];
        if !read_block(&mut reader, &mut block)? || block.iter().all(|b| *b == 0) {
            break;
        }
        // The unit starts where the previous entry ended, so any long-name
        // or pax records in between belong to it, and so does an entry that
        // is skipped.
        let start = end;
        held.clear();
        held.extend_from_slice(&block);

        // Cap long-name and pax records before handing them to the tar crate,
        // matching compressed tar so an oversized header cannot exhaust memory.
        while matches!(block[156], b'L' | b'K' | b'x') {
            let size = ::tar::Header::from_byte_slice(&block)
                .entry_size()
                .context("reading the tar headers")?;
            let padded = size
                .checked_next_multiple_of(512)
                .ok_or_else(|| anyhow!("reading the tar headers: an entry size is invalid"))?;
            let next = (held.len() as u64)
                .checked_add(padded)
                .ok_or_else(|| anyhow!("reading the tar headers: an entry size is invalid"))?;
            if next > super::targz::MAX_HEADER {
                bail!("reading the tar headers: an entry's header records exceed 1 MiB");
            }
            let base = held.len();
            held.resize(base + padded as usize, 0);
            reader
                .read_exact(&mut held[base..])
                .context("reading the tar headers")?;
            if !read_block(&mut reader, &mut block)? || block.iter().all(|b| *b == 0) {
                bail!("reading the tar headers: a long-name or pax record has no entry after it");
            }
            held.extend_from_slice(&block);
        }

        if block[156] == b'S' {
            let name = ::tar::Header::from_byte_slice(&block)
                .path_bytes()
                .into_owned();
            bail!(
                "'{}' is a sparse file, which is not supported",
                String::from_utf8_lossy(&name)
            );
        }

        let mut archive = ::tar::Archive::new(Cursor::new(&held));
        let mut iter = archive.entries().context("reading the tar headers")?;
        let mut e = iter
            .next()
            .ok_or_else(|| anyhow!("reading the tar headers: an entry is incomplete"))?
            .context("reading the tar headers")?;

        let data_start = start
            .checked_add(held.len() as u64)
            .ok_or_else(|| anyhow!("reading the tar headers: an entry size is invalid"))?;
        let size = e.size();
        end = size
            .checked_next_multiple_of(512)
            .and_then(|n| n.checked_add(data_start))
            .ok_or_else(|| anyhow!("reading the tar headers: an entry size is invalid"))?;

        if let Some((item, target)) = describe(&mut e)? {
            units.push(Unit {
                start,
                key: entries.len(),
                items: vec![item],
                encrypted: false,
            });
            entries.push(Entry {
                data_start,
                size,
                target,
            });
        }
        reader
            .seek(SeekFrom::Start(end))
            .context("reading the tar headers")?;
    }
    size_links(units.iter_mut().flat_map(|u: &mut Unit| &mut u.items));

    Ok(Opened {
        name: "tar",
        format: Box::new(Tar {
            storage: storage.clone(),
            entries,
        }),
        units,
        tail_start: resuming.unwrap_or(end),
    })
}

fn read_block(reader: &mut Reader, buf: &mut [u8; 512]) -> Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        let n = reader
            .read(&mut buf[read..])
            .context("reading the tar headers")?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            bail!("reading the tar headers: unexpected end of archive");
        }
        read += n;
    }
    Ok(true)
}

/// What a tar entry extracts to, and a symlink's target, which tar keeps in
/// the header rather than the data. `None` for entries that extract to
/// nothing: "./", and pax global headers, which carry defaults such as the
/// commit id `git archive` records. Shared with compressed tar, so both
/// refuse and accept exactly the same entries. A hard link's size is left
/// at 0 for [`size_links`] to fill in.
pub(super) fn describe<R: Read>(
    e: &mut ::tar::Entry<'_, R>,
) -> Result<Option<(Item, Option<Vec<u8>>)>> {
    let pax_mtime = pax_mtime(e);
    let header = e.header();
    let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
    let kind = match header.entry_type() {
        EntryType::Regular | EntryType::Continuous => Kind::File,
        EntryType::Directory => Kind::Dir,
        EntryType::Symlink => Kind::Symlink,
        EntryType::Link => {
            let target = e
                .link_name()?
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            Kind::HardLink(safe_path(&target).ok_or_else(|| {
                anyhow!(
                    "hard link '{name}' points outside the destination folder; extraction refused"
                )
            })?)
        }
        EntryType::XGlobalHeader => return Ok(None),
        EntryType::GNUSparse => {
            bail!("'{name}' is a sparse file, which is not supported")
        }
        other => bail!("'{name}' is a {other:?} entry, which cannot be created"),
    };
    let Some(path) = safe_path(&name) else {
        // "./" at the top of many tarballs names the output folder itself.
        if kind == Kind::Dir {
            return Ok(None);
        }
        bail!("'{name}' would be written outside the destination folder; extraction refused");
    };
    let target = match kind {
        Kind::Symlink => Some(
            e.link_name_bytes()
                .map(|b| b.into_owned())
                .unwrap_or_default(),
        ),
        _ => None,
    };
    let size = match &kind {
        Kind::File => e.size(),
        Kind::Symlink => target.as_ref().map_or(0, |t| t.len() as u64),
        Kind::HardLink(_) | Kind::Dir => 0,
    };
    // GNU tar writes times before 1970 as negative base-256 numbers, which
    // the tar crate hands back in two's complement.
    let mtime = pax_mtime
        .or_else(|| header.mtime().ok().map(|s| s as i64))
        .and_then(fsutil::from_epoch_secs);
    let mode = header.mode().ok();
    Ok(Some((
        Item {
            path,
            size,
            kind,
            mode,
            mtime,
        },
        target,
    )))
}

/// The pax `mtime` record, in whole seconds rounded down. Pax archives keep
/// a time the header field can't hold (before 1970, after 2242) only there.
fn pax_mtime<R: Read>(e: &mut ::tar::Entry<'_, R>) -> Option<i64> {
    let extensions = e.pax_extensions().ok()??;
    let value = extensions
        .filter_map(|x| x.ok())
        .find(|x| x.key_bytes() == b"mtime")?
        .value()
        .ok()?
        .parse::<f64>()
        .ok()?;
    value.is_finite().then(|| value.floor() as i64)
}

/// Gives every hard link the size of the file it points to. Links are
/// copied where the filesystem can't hard link, so the space check counts
/// them at that size, and the file may come after the link in the archive,
/// so this waits for the whole listing.
pub(super) fn size_links<'a>(items: impl IntoIterator<Item = &'a mut Item>) {
    let mut items: Vec<&mut Item> = items.into_iter().collect();
    let files: HashMap<PathBuf, u64> = items
        .iter()
        .filter(|i| i.kind == Kind::File)
        .map(|i| (i.path.clone(), i.size))
        .collect();
    for item in &mut items {
        if let Kind::HardLink(target) = &item.kind {
            item.size = files.get(target).copied().unwrap_or(0);
        }
    }
}

impl Format for Tar {
    fn worker(&self, _threads: u32) -> Result<Box<dyn Worker + '_>> {
        Ok(Box::new(TarWorker {
            fmt: self,
            reader: self.storage.reader(None),
        }))
    }

    fn stream(&self, unit: &Unit) -> Result<Option<Stream>> {
        let entry = &self.entries[unit.key];
        if unit.items[0].kind != Kind::File {
            return Ok(None);
        }
        Ok(Some(Stream {
            data_start: entry.data_start,
            packed: entry.size,
            codec: Codec::Stored,
            crc: None,
        }))
    }
}

struct TarWorker<'a> {
    fmt: &'a Tar,
    reader: Reader,
}

impl Worker for TarWorker<'_> {
    fn extract(&mut self, unit: &Unit, sink: &mut dyn Sink) -> Result<()> {
        let entry = &self.fmt.entries[unit.key];
        let item = &unit.items[0];
        if let Some(target) = &entry.target {
            return sink.item(item, &mut Cursor::new(target));
        }
        if !matches!(item.kind, Kind::File) {
            return sink.item(item, &mut std::io::empty());
        }
        self.reader.seek(SeekFrom::Start(entry.data_start))?;
        sink.item(item, &mut (&mut self.reader).take(entry.size))
    }
}

/// What ends a restored tar. Hard links whose targets are still in the
/// archive get their entries back, since the originals were cut off with the
/// extracted part and the link can't be made before its target exists. Then
/// the two zero blocks that mark the end.
pub fn closing(hard_links: &[(&Path, &Path)]) -> Result<Vec<u8>> {
    let mut b = ::tar::Builder::new(Vec::new());
    for (path, target) in hard_links {
        let mut h = ::tar::Header::new_gnu();
        h.set_entry_type(EntryType::Link);
        h.set_size(0);
        h.set_mode(0o644);
        b.append_link(&mut h, path, target)
            .with_context(|| format!("writing the tar entry for '{}'", path.display()))?;
    }
    Ok(b.into_inner()?)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn raw_header(name: &str, entry_type: EntryType, size: u64) -> [u8; 512] {
        let mut h = ::tar::Header::new_gnu();
        h.set_path(name).unwrap();
        h.set_entry_type(entry_type);
        h.set_size(size);
        h.set_mode(0o644);
        h.set_cksum();
        *h.as_bytes()
    }

    #[test]
    fn refuses_oversized_extended_tar_headers_before_reading() {
        let dir = std::env::temp_dir().join(format!("hatchzip-tar-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oversized.tar");

        // Header declares a 2 MiB GNU long-name record in a tiny 1 KiB file;
        // open must refuse it at the size check without trying to allocate 2 MiB.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&raw_header(
            "././@LongLink",
            EntryType::GNULongName,
            2 * 1024 * 1024,
        ));
        bytes.extend_from_slice(&[0u8; 512]);
        fs::write(&path, &bytes).unwrap();

        let storage = Arc::new(Storage::open(&path, false).unwrap());
        let err = open(&storage, None).err().unwrap();
        assert!(
            format!("{err:#}").contains("exceed 1 MiB"),
            "unexpected error: {err:#}"
        );

        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_long_names_and_skips_pax_global_headers() {
        let dir = std::env::temp_dir().join(format!("hatchzip-tar-valid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("valid.tar");

        let long_name = format!("dir/{}.txt", "a".repeat(200));
        let mut tar_bytes = Vec::new();
        // Prepend a PAX global header (skipped without buffering its payload).
        tar_bytes.extend_from_slice(&raw_header(
            "pax_global_header",
            EntryType::XGlobalHeader,
            16,
        ));
        tar_bytes.extend_from_slice(&[b'x'; 512]);
        {
            let mut b = ::tar::Builder::new(&mut tar_bytes);
            let mut h = ::tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            b.append_data(&mut h, &long_name, &b"hello"[..]).unwrap();
            b.finish().unwrap();
        }
        fs::write(&path, &tar_bytes).unwrap();

        let storage = Arc::new(Storage::open(&path, false).unwrap());
        let opened = open(&storage, None).unwrap();
        assert_eq!(opened.units.len(), 1);
        assert_eq!(opened.units[0].items[0].path, PathBuf::from(&long_name));
        assert_eq!(opened.units[0].items[0].size, 5);

        drop(opened);
        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_dangling_long_name_record() {
        let dir =
            std::env::temp_dir().join(format!("hatchzip-tar-dangling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dangling.tar");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&raw_header("././@LongLink", EntryType::GNULongName, 16));
        bytes.extend_from_slice(&[b'a'; 512]);
        bytes.extend_from_slice(&[0u8; 512]);
        fs::write(&path, &bytes).unwrap();

        let storage = Arc::new(Storage::open(&path, false).unwrap());
        let err = open(&storage, None).err().unwrap();
        assert!(
            format!("{err:#}").contains("no entry after it"),
            "unexpected error: {err:#}"
        );

        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }
}
