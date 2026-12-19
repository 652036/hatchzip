//! 7z keeps its header at the end, like ZIP, and stores its packed data as
//! blocks in order. A solid block can only be decoded from its start, so the
//! unit is the whole block, and it is freed once all its files are out.

use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow, bail};
use sevenz_rust2::{
    Archive, ArchiveEntry, ArchiveWriter, Block, BlockDecoder, Password, SIGNATURE_HEADER_SIZE,
};

use super::storage::{Reader, Storage, Tail};
use super::{
    Format, Item, Kind, Opened, PasswordNeeded, Sink, Unit, Unsupported, Worker, WrongPassword,
    is_symlink_mode, safe_path,
};

/// Files with no data (directories, empty files) live only in the header.
/// They get a unit of their own that starts where the header does, so it's
/// done first and truncating it frees nothing that's still needed.
const NO_DATA: usize = usize::MAX;

const AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

struct SevenZ {
    storage: Arc<Storage>,
    archive: Archive,
    password: Password,
}

pub fn open(
    storage: &Arc<Storage>,
    tail: Option<Arc<Tail>>,
    password: Option<&str>,
) -> Result<Opened> {
    use sevenz_rust2::Error;

    let resuming = tail.as_ref().map(|t| t.start);
    let mut reader = storage.reader(tail);
    let password = password.map_or_else(Password::empty, Password::new);
    let archive = Archive::read(&mut reader, &password).map_err(|e| match e {
        Error::PasswordRequired => anyhow::Error::new(PasswordNeeded),
        Error::BadSignature(_) | Error::UnsupportedVersion { .. } => {
            anyhow!("not a readable 7z archive: {e}")
        }
        // sevenz-rust2 0.24.2 refuses a block with no packed stream while
        // reading the header; 0.24.1 let it through to our own checks. Both
        // are the same damage, so they read the same.
        Error::Other(m)
            if m == "Block has no packed streams"
                || m == "no packed streams, can't read encoded header" =>
        {
            inconsistent()
        }
        // An encrypted header that won't parse is almost always the wrong
        // password; damage can't be told apart from it.
        _ if !password.is_empty() => anyhow::Error::new(WrongPassword),
        e => anyhow!("not a readable 7z archive: {e}"),
    })?;

    if archive.files.iter().any(|f| f.is_anti_item()) {
        bail!("this 7z archive contains deletion records (anti-items), which are not supported");
    }

    // Decoding finds an unknown method only when its block is reached, after
    // the blocks behind it were committed and their bytes freed. Refuse it
    // here instead, while the archive is still whole.
    refuse_unsupported_methods(&archive, resuming.is_none())?;

    let (starts, data_end) = block_starts(&archive)?;
    if resuming.is_none() {
        check_layout(&archive, &mut reader, data_end)?;
    }
    let tail_start = resuming.unwrap_or(data_end);

    let mut covered = vec![false; archive.files.len()];
    let mut units = Vec::with_capacity(archive.blocks.len() + 1);
    for (block, &start) in starts.iter().enumerate() {
        // Exactly the slice the decoder will walk, so items line up with
        // what it hands back.
        let first = archive.stream_map.block_first_file_index[block];
        let count = BlockDecoder::new(1, block, &archive, &password, &mut reader).entry_count();
        let files = archive
            .files
            .get(first..first + count)
            .ok_or_else(inconsistent)?;
        let end = starts.get(block + 1).copied().unwrap_or(data_end);
        if start == end {
            // No packed bytes, so the block starts where the next one does,
            // and committing it would truncate that block's data. All it can
            // hold is empty files, which are made like those of no block.
            if files.iter().any(|f| f.size() > 0) {
                return Err(inconsistent());
            }
            continue;
        }
        covered[first..first + count].fill(true);
        let items = files.iter().map(item).collect::<Result<_>>()?;
        let encrypted = archive.blocks[block]
            .coders
            .iter()
            .any(|c| c.encoder_method_id() == AES);
        units.push(Unit {
            start,
            key: block,
            items,
            encrypted,
        });
    }
    let empty: Vec<Item> = archive
        .files
        .iter()
        .zip(&covered)
        .filter(|(_, covered)| !**covered)
        .map(|(f, _)| item(f))
        .collect::<Result<_>>()?;
    if !empty.is_empty() {
        units.push(Unit {
            start: tail_start,
            key: NO_DATA,
            items: empty,
            encrypted: false,
        });
    }

    Ok(Opened {
        name: "7z",
        format: Box::new(SevenZ {
            storage: storage.clone(),
            archive,
            password,
        }),
        units,
        tail_start,
    })
}

fn inconsistent() -> anyhow::Error {
    anyhow!("this 7z archive's header is inconsistent")
}

/// Refuses a coder this build cannot decode, naming it. `fresh` says the
/// archive has not been touched yet, which a resumed run cannot claim.
fn refuse_unsupported_methods(archive: &Archive, fresh: bool) -> Result<()> {
    for coder in archive.blocks.iter().flat_map(|block| &block.coders) {
        let id = coder.encoder_method_id();
        if coder_supported(id) {
            continue;
        }
        return Err(Unsupported(unsupported_method(id, fresh)).into());
    }
    Ok(())
}

fn unsupported_method(id: &[u8], fresh: bool) -> anyhow::Error {
    let what = match sevenz_rust2::EncoderMethod::by_id(id) {
        Some(method) => format!("the {} compression method", method.name()),
        None => format!(
            "a compression method this build does not know ({})",
            id.iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    };
    // A resumed run already freed what it extracted, so only a fresh one can
    // say nothing was modified.
    let untouched = if fresh { " Nothing was modified" } else { "" };
    anyhow!("this 7z archive uses {what}, which this build does not decode.{untouched}")
}

/// The methods sevenz-rust2's decoder builds with the features this crate
/// turns on, kept in step with its `add_decoder` and `BlockDecoder`. Each
/// gated entry follows a `sevenz-*` feature in `Cargo.toml`.
fn coder_supported(id: &[u8]) -> bool {
    use sevenz_rust2::EncoderMethod as Method;
    if id == Method::ID_COPY
        || id == Method::ID_LZMA
        || id == Method::ID_LZMA2
        || id == Method::ID_DELTA
        || id == Method::ID_BCJ_X86
        || id == Method::ID_BCJ_PPC
        || id == Method::ID_BCJ_IA64
        || id == Method::ID_BCJ_ARM
        || id == Method::ID_BCJ_ARM64
        || id == Method::ID_BCJ_ARM_THUMB
        || id == Method::ID_BCJ_SPARC
        || id == Method::ID_BCJ_RISCV
        || id == Method::ID_BCJ2
    {
        return true;
    }
    #[cfg(feature = "sevenz-aes256")]
    if id == Method::ID_AES256_SHA256 {
        return true;
    }
    #[cfg(feature = "sevenz-bzip2")]
    if id == Method::ID_BZIP2 {
        return true;
    }
    #[cfg(feature = "sevenz-brotli")]
    if id == Method::ID_BROTLI {
        return true;
    }
    #[cfg(feature = "sevenz-deflate")]
    if id == Method::ID_DEFLATE {
        return true;
    }
    #[cfg(feature = "sevenz-lz4")]
    if id == Method::ID_LZ4 {
        return true;
    }
    #[cfg(feature = "sevenz-ppmd")]
    if id == Method::ID_PPMD {
        return true;
    }
    #[cfg(feature = "sevenz-zstd")]
    if id == Method::ID_ZSTD {
        return true;
    }
    false
}

/// Where each block's packed data begins, and where the packed data of the
/// last one ends. A block's data runs up to the start of the next.
fn block_starts(archive: &Archive) -> Result<(Vec<u64>, u64)> {
    let packed = SIGNATURE_HEADER_SIZE
        .checked_add(archive.pack_pos())
        .ok_or_else(inconsistent)?;
    let data_end = archive
        .pack_sizes()
        .iter()
        .try_fold(packed, |end, &size| end.checked_add(size))
        .ok_or_else(inconsistent)?;
    let offsets = archive.stream_map.pack_stream_offsets();
    let starts = archive
        .stream_map
        .block_first_pack_stream_index()
        .iter()
        .map(|&first| offsets.get(first).map(|o| packed + o))
        .collect::<Option<Vec<u64>>>()
        .filter(|s| s.len() == archive.blocks.len())
        .ok_or_else(inconsistent)?;
    Ok((starts, data_end))
}

/// Refuses layouts that extracting in place would break. A resumed run reads
/// the header again after blocks are truncated, so the header, and the
/// packed data of an encoded one, must lie in the tail saved before anything
/// is truncated. Packed streams that no block uses are refused as well: they
/// would go with the last block, and nothing checks what they hold.
fn check_layout(archive: &Archive, reader: &mut Reader, data_end: u64) -> Result<()> {
    let first_pack = archive.stream_map.block_first_pack_stream_index();
    let mut used = 0;
    for (block, &first) in archive.blocks.iter().zip(first_pack) {
        if first != used {
            return Err(inconsistent());
        }
        used += packed_streams(block);
    }
    if used > archive.pack_sizes().len() {
        return Err(inconsistent());
    }
    if used < archive.pack_sizes().len() {
        bail!(
            "this 7z archive holds packed data that no block uses, which cannot be extracted in \
             place safely. Nothing was modified"
        );
    }
    if header_starts(reader)?.into_iter().any(|at| at < data_end) {
        bail!(
            "the header of this 7z archive lies among its packed data instead of after it, so \
             extracting in place would destroy it before the extraction completes. Nothing was \
             modified"
        );
    }
    Ok(())
}

/// How many packed streams a block reads. sevenz-rust2 keeps the count to
/// itself, but every coder it decodes has one input and one output except
/// BCJ2, which has four inputs. All outputs but the last feed another coder.
fn packed_streams(block: &Block) -> usize {
    const BCJ2: &[u8] = &[0x03, 0x03, 0x01, 0x1B];
    let inputs: usize = block
        .coders
        .iter()
        .map(|c| if c.encoder_method_id() == BCJ2 { 4 } else { 1 })
        .sum();
    inputs + 1 - block.coders.len()
}

/// Where the header begins, and for an encoded header, where its packed
/// data begins, read from the start header the way sevenz-rust2 reads it.
fn header_starts(reader: &mut Reader) -> Result<Vec<u64>> {
    const ENCODED_HEADER: u8 = 0x17;
    const PACK_INFO: u8 = 0x06;
    let mut start = [0u8; SIGNATURE_HEADER_SIZE as usize];
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut start)?;
    if start[8..].iter().all(|&b| b == 0) {
        // sevenz-rust2 then searches the end of the file for anything that
        // parses as a header, which may well be inside a block.
        bail!(
            "the start header of this 7z archive is blank, as an interrupted write leaves it, so \
             it cannot be extracted in place safely. Nothing was modified"
        );
    }
    let offset = u64::from_le_bytes(start[12..20].try_into().expect("8 bytes"));
    let header = SIGNATURE_HEADER_SIZE
        .checked_add(offset)
        .ok_or_else(inconsistent)?;
    let mut found = vec![header];
    let mut kind = [0u8; 2];
    reader.seek(SeekFrom::Start(header))?;
    reader.read_exact(&mut kind)?;
    if kind == [ENCODED_HEADER, PACK_INFO] {
        let pos = number(reader)?;
        found.push(
            SIGNATURE_HEADER_SIZE
                .checked_add(pos)
                .ok_or_else(inconsistent)?,
        );
    }
    Ok(found)
}

/// A 7z variable-length number: the leading one bits of the first byte say
/// how many bytes follow, and its remaining bits are the highest.
fn number(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    let first = b[0];
    let mut value = 0;
    for i in 0..8 {
        let mask = 0x80u8 >> i;
        if first & mask == 0 {
            return Ok(value | (u64::from(first & (mask - 1)) << (8 * i)));
        }
        r.read_exact(&mut b)?;
        value |= u64::from(b[0]) << (8 * i);
    }
    Ok(value)
}

fn item(f: &ArchiveEntry) -> Result<Item> {
    let path = safe_path(f.name()).ok_or_else(|| {
        anyhow!(
            "'{}' would be written outside the destination folder; extraction refused",
            f.name()
        )
    })?;
    let mode = if f.has_windows_attributes {
        super::unix_mode_from_attributes(f.windows_attributes())
    } else {
        None
    };
    let kind = if f.is_directory() {
        Kind::Dir
    } else if is_symlink_mode(mode) {
        Kind::Symlink
    } else {
        Kind::File
    };
    let mtime = f
        .has_last_modified_date
        .then(|| SystemTime::from(f.last_modified_date()));
    Ok(Item {
        path,
        size: f.size(),
        kind,
        mode,
        mtime,
    })
}

impl Format for SevenZ {
    fn worker(&self, threads: u32) -> Result<Box<dyn Worker + '_>> {
        Ok(Box::new(SevenZWorker {
            fmt: self,
            reader: self.storage.reader(None),
            threads,
        }))
    }
}

struct SevenZWorker<'a> {
    fmt: &'a SevenZ,
    reader: Reader,
    threads: u32,
}

impl Worker for SevenZWorker<'_> {
    fn extract(&mut self, unit: &Unit, sink: &mut dyn Sink) -> Result<()> {
        if unit.key == NO_DATA {
            for item in &unit.items {
                sink.item(item, &mut io::empty())?;
            }
            return Ok(());
        }
        if unit.encrypted && self.fmt.password.is_empty() {
            return Err(PasswordNeeded.into());
        }
        let decoder = BlockDecoder::new(
            self.threads,
            unit.key,
            &self.fmt.archive,
            &self.fmt.password,
            &mut self.reader,
        );
        // The decoder's callback can only return its own error type, so the
        // sink's real error waits here and replaces the generic one.
        let mut failed = None;
        let mut items = unit.items.iter();
        decoder
            .for_each_entries(&mut |_entry, data: &mut dyn Read| {
                let item = items.next().expect("one item per block entry");
                match sink.item(item, data) {
                    Ok(()) => Ok(true),
                    Err(e) => {
                        failed = Some(e);
                        Ok(false)
                    }
                }
            })
            .map_err(|e| anyhow!("{e}"))
            .context("decoding a 7z block")?;
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// A new header describing the blocks that start below `keep` and their
/// files, to be written at `keep`, and the start header that points at it.
///
/// Rewrites the raw 7z `K_HEADER` in a single linear pass over the kept
/// blocks and entries without copying packed bytes. Falls back to
/// `sevenz-rust2`'s `ArchiveWriter` only for uncommon encoded-header coders
/// or archives containing `K_ADDITIONAL_STREAMS_INFO`.
pub fn rebuild_header(storage: &Storage, tail: Arc<Tail>, keep: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let unusual = || {
        anyhow!(
            "the layout of this 7z archive cannot be restored. \
             Run extract to complete the extraction"
        )
    };
    let mut reader = storage.reader(Some(tail.clone()));
    let archive = Archive::read(&mut reader, &Password::empty())
        .map_err(|e| anyhow!("reading the saved 7z header: {e}"))?;
    // 7-Zip always starts the packed data right after the start header.
    // Anything else would leave a gap the writer doesn't know about.
    if archive.pack_pos() != 0 {
        return Err(unusual());
    }
    let (starts, data_end) = block_starts(&archive)?;
    let cut = starts.iter().take_while(|&&s| s < keep).count();
    if starts[cut..].iter().any(|&s| s < keep) {
        return Err(unusual());
    }
    // A block without packed bytes was never a unit of its own: `open` puts
    // its empty files with those of no block, which were done first.
    let kept: Vec<usize> = (0..cut)
        .filter(|&b| starts[b] < starts.get(b + 1).copied().unwrap_or(data_end))
        .collect();

    if let Some(raw_header) = read_raw_header(&mut reader)?
        && let Some(rebuilt) =
            rebuild_header_direct(&archive, &mut reader, &raw_header, &kept, keep)?
    {
        return Ok(rebuilt);
    }

    rebuild_header_fallback(&archive, &mut reader, &kept, keep)
}

fn rebuild_header_fallback(
    archive: &Archive,
    reader: &mut Reader,
    kept: &[usize],
    keep: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let unusual = || {
        anyhow!(
            "the layout of this 7z archive cannot be restored. \
             Run extract to complete the extraction"
        )
    };
    let encode = |e: sevenz_rust2::Error| anyhow!("writing the new 7z header: {e}");
    let mut w = ArchiveWriter::new(Sieve::new(keep)).map_err(encode)?;
    for &block in kept {
        w.push_raw_block(archive, block, &mut Nothing, |e| e.name().to_string())
            .map_err(encode)?;
    }
    // Files with no data that the engine counts as part of a kept block, as
    // in `open`. Ones outside every block were done first and are gone.
    for &block in kept {
        let first = archive.stream_map.block_first_file_index[block];
        let count = BlockDecoder::new(1, block, archive, &Password::empty(), reader).entry_count();
        let files = archive
            .files
            .get(first..first + count)
            .ok_or_else(inconsistent)?;
        for f in files.iter().filter(|f| !f.has_stream) {
            w.push_archive_entry::<&[u8]>(f.clone(), None)
                .map_err(encode)?;
        }
    }
    let sieve = w.finish().context("writing the new 7z header")?;
    if Some(sieve.skipped) != keep.checked_sub(SIGNATURE_HEADER_SIZE) {
        return Err(unusual());
    }
    let start = sieve.start.ok_or_else(unusual)?;
    Ok((sieve.header, start))
}

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_C_TIME: u8 = 0x12;
const K_A_TIME: u8 = 0x13;
const K_M_TIME: u8 = 0x14;
const K_WIN_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(inconsistent)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(inconsistent)?;
        let slice = self.data.get(self.pos..end).ok_or_else(inconsistent)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_le(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    fn read_u64_var(&mut self) -> Result<u64> {
        let first = self.read_u8()?;
        let mut value = 0u64;
        for i in 0..8 {
            let mask = 0x80u8 >> i;
            if first & mask == 0 {
                return Ok(value | (u64::from(first & (mask - 1)) << (8 * i)));
            }
            let b = self.read_u8()?;
            value |= u64::from(b) << (8 * i);
        }
        Ok(value)
    }

    fn read_usize_var(&mut self) -> Result<usize> {
        usize::try_from(self.read_u64_var()?).map_err(|_| inconsistent())
    }

    fn read_all_or_bits(&mut self, count: usize, value_bytes: usize) -> Result<Vec<bool>> {
        if count > MAX_DIRECT_HEADER_ITEMS {
            return Err(inconsistent());
        }
        let all_defined = self.read_u8()?;
        if all_defined != 0 {
            if count
                .checked_mul(value_bytes)
                .is_none_or(|need| need > self.remaining())
            {
                return Err(inconsistent());
            }
            return Ok(vec![true; count]);
        }
        let num_bytes = count.div_ceil(8);
        let bytes = self.read_bytes(num_bytes)?;
        let mut out = Vec::with_capacity(count);
        let mut defined_count = 0usize;
        for i in 0..count {
            let defined = (bytes[i / 8] & (0x80u8 >> (i % 8))) != 0;
            if defined {
                defined_count += 1;
            }
            out.push(defined);
        }
        if defined_count
            .checked_mul(value_bytes)
            .is_none_or(|need| need > self.remaining())
        {
            return Err(inconsistent());
        }
        Ok(out)
    }
}

struct RawFolder<'a> {
    raw_bytes: &'a [u8],
    num_pack_streams: usize,
    unpack_sizes: Vec<u64>,
    has_crc: bool,
    crc: u32,
    num_substreams: usize,
    substream_sizes: Vec<u64>,
    substream_crcs: Vec<Option<u32>>,
    single_coder: Option<(&'a [u8], &'a [u8])>,
}

struct RawStreamsInfo<'a> {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    pack_crcs: Vec<Option<u32>>,
    folders: Vec<RawFolder<'a>>,
}

fn parse_raw_folder<'a>(cur: &mut SliceReader<'a>) -> Result<RawFolder<'a>> {
    let start = cur.pos;
    let num_coders = cur.read_usize_var()?;
    if num_coders == 0 || num_coders > cur.remaining() {
        return Err(inconsistent());
    }
    let mut total_in = 0usize;
    let mut total_out = 0usize;
    let mut single_coder = None;
    for i in 0..num_coders {
        let flags = cur.read_u8()?;
        let id_size = usize::from(flags & 0x0F);
        let is_complex = (flags & 0x10) != 0;
        let has_attrs = (flags & 0x20) != 0;
        let id = cur.read_bytes(id_size)?;
        let (in_streams, out_streams) = if is_complex {
            (cur.read_usize_var()?, cur.read_usize_var()?)
        } else {
            (1, 1)
        };
        let props = if has_attrs {
            let props_len = cur.read_usize_var()?;
            cur.read_bytes(props_len)?
        } else {
            &[]
        };
        total_in = total_in.checked_add(in_streams).ok_or_else(inconsistent)?;
        total_out = total_out
            .checked_add(out_streams)
            .ok_or_else(inconsistent)?;
        if num_coders == 1 && i == 0 && in_streams == 1 && out_streams == 1 {
            single_coder = Some((id, props));
        }
    }
    if total_out == 0 || total_out > MAX_DIRECT_HEADER_ITEMS || total_out > cur.remaining() {
        return Err(inconsistent());
    }
    let num_bind_pairs = total_out - 1;
    if num_bind_pairs
        .checked_mul(2)
        .is_none_or(|need| need > cur.remaining())
    {
        return Err(inconsistent());
    }
    for _ in 0..num_bind_pairs {
        let _in_idx = cur.read_usize_var()?;
        let _out_idx = cur.read_usize_var()?;
    }
    let num_pack_streams = total_in
        .checked_sub(num_bind_pairs)
        .ok_or_else(inconsistent)?;
    if num_pack_streams > 1 {
        if num_pack_streams > cur.remaining() {
            return Err(inconsistent());
        }
        for _ in 0..num_pack_streams {
            let _pack_idx = cur.read_usize_var()?;
        }
    }
    let raw_bytes = &cur.data[start..cur.pos];
    Ok(RawFolder {
        raw_bytes,
        num_pack_streams,
        unpack_sizes: vec![0; total_out],
        has_crc: false,
        crc: 0,
        num_substreams: 1,
        substream_sizes: Vec::new(),
        substream_crcs: Vec::new(),
        single_coder,
    })
}

fn parse_streams_info<'a>(cur: &mut SliceReader<'a>) -> Result<RawStreamsInfo<'a>> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::new();
    let mut pack_crcs = Vec::new();
    let mut folders = Vec::new();

    let mut nid = cur.read_u8()?;
    if nid == K_PACK_INFO {
        pack_pos = cur.read_u64_var()?;
        let num_pack_streams = cur.read_usize_var()?;
        if num_pack_streams > MAX_DIRECT_HEADER_ITEMS {
            return Err(inconsistent());
        }
        let mut pid = cur.read_u8()?;
        if pid == K_SIZE {
            if num_pack_streams > cur.remaining() {
                return Err(inconsistent());
            }
            pack_sizes = Vec::with_capacity(num_pack_streams);
            for _ in 0..num_pack_streams {
                pack_sizes.push(cur.read_u64_var()?);
            }
            pid = cur.read_u8()?;
        }
        if pid == K_CRC {
            let defined = cur.read_all_or_bits(num_pack_streams, 4)?;
            pack_crcs = Vec::with_capacity(num_pack_streams);
            for is_def in defined {
                pack_crcs.push(if is_def {
                    Some(cur.read_u32_le()?)
                } else {
                    None
                });
            }
            pid = cur.read_u8()?;
        } else {
            pack_crcs = vec![None; pack_sizes.len()];
        }
        if pid != K_END {
            return Err(inconsistent());
        }
        nid = cur.read_u8()?;
    }

    if nid == K_UNPACK_INFO {
        if cur.read_u8()? != K_FOLDER {
            return Err(inconsistent());
        }
        let num_folders = cur.read_usize_var()?;
        let external = cur.read_u8()?;
        if external != 0 {
            return Err(inconsistent());
        }
        // Each folder needs at least num_coders (1 byte), one coder flags byte
        // (1 byte), and one unpack size varint (1 byte).
        if num_folders > MAX_DIRECT_HEADER_ITEMS
            || num_folders
                .checked_mul(3)
                .is_none_or(|need| need > cur.remaining())
        {
            return Err(inconsistent());
        }
        folders = Vec::with_capacity(num_folders);
        let mut total_unpack_sizes = 0usize;
        for _ in 0..num_folders {
            let folder = parse_raw_folder(cur)?;
            total_unpack_sizes = total_unpack_sizes
                .checked_add(folder.unpack_sizes.len())
                .ok_or_else(inconsistent)?;
            if total_unpack_sizes > MAX_DIRECT_HEADER_ITEMS || total_unpack_sizes > cur.remaining()
            {
                return Err(inconsistent());
            }
            folders.push(folder);
        }
        if cur.read_u8()? != K_CODERS_UNPACK_SIZE {
            return Err(inconsistent());
        }
        for folder in &mut folders {
            for size in &mut folder.unpack_sizes {
                *size = cur.read_u64_var()?;
            }
        }
        let mut uid = cur.read_u8()?;
        if uid == K_CRC {
            let defined = cur.read_all_or_bits(num_folders, 4)?;
            for (folder, is_def) in folders.iter_mut().zip(defined) {
                folder.has_crc = is_def;
                if is_def {
                    folder.crc = cur.read_u32_le()?;
                }
            }
            uid = cur.read_u8()?;
        }
        if uid != K_END {
            return Err(inconsistent());
        }
        nid = cur.read_u8()?;
    }

    if nid == K_SUB_STREAMS_INFO {
        let mut sid = cur.read_u8()?;
        if sid == K_NUM_UNPACK_STREAM {
            let mut total_substreams = 0usize;
            for folder in &mut folders {
                let n = cur.read_usize_var()?;
                total_substreams = total_substreams.checked_add(n).ok_or_else(inconsistent)?;
                if total_substreams > MAX_DIRECT_HEADER_ITEMS || total_substreams > cur.data.len() {
                    return Err(inconsistent());
                }
                folder.num_substreams = n;
            }
            sid = cur.read_u8()?;
        }
        if sid == K_SIZE {
            for folder in &mut folders {
                if folder.num_substreams > 1 {
                    let count = folder.num_substreams - 1;
                    if count > cur.remaining() {
                        return Err(inconsistent());
                    }
                    let mut sizes = Vec::with_capacity(count);
                    for _ in 0..count {
                        sizes.push(cur.read_u64_var()?);
                    }
                    folder.substream_sizes = sizes;
                }
            }
            sid = cur.read_u8()?;
        }
        if sid == K_CRC {
            let num_digests: usize = folders
                .iter()
                .filter(|f| f.num_substreams != 1 || !f.has_crc)
                .try_fold(0usize, |acc, f| acc.checked_add(f.num_substreams))
                .ok_or_else(inconsistent)?;
            let defined = cur.read_all_or_bits(num_digests, 4)?;
            let mut idx = 0;
            for folder in &mut folders {
                if folder.num_substreams != 1 || !folder.has_crc {
                    let mut crcs = Vec::with_capacity(folder.num_substreams);
                    for _ in 0..folder.num_substreams {
                        let c = if defined[idx] {
                            Some(cur.read_u32_le()?)
                        } else {
                            None
                        };
                        crcs.push(c);
                        idx += 1;
                    }
                    folder.substream_crcs = crcs;
                }
            }
            sid = cur.read_u8()?;
        }
        if sid != K_END {
            return Err(inconsistent());
        }
        nid = cur.read_u8()?;
    }

    if nid != K_END {
        return Err(inconsistent());
    }
    Ok(RawStreamsInfo {
        pack_pos,
        pack_sizes,
        pack_crcs,
        folders,
    })
}

/// Upper bound on raw/encoded 7z header buffers allocated by the direct
/// header rewriter; larger headers fall back to `rebuild_header_fallback`.
const MAX_DIRECT_HEADER_BYTES: usize = 64 * 1024 * 1024;

/// Hard cap on varint-driven item counts (pack streams, folders, coders,
/// substreams, digests) parsed by the direct header rewriter.
const MAX_DIRECT_HEADER_ITEMS: usize = 4 * 1024 * 1024;

/// Reads and CRC-verifies the original 7z header bytes from `reader`,
/// decoding single-block COPY/LZMA/LZMA2 `K_ENCODED_HEADER` headers directly.
/// Returns `Ok(None)` when the header uses an uncommon coder or exceeds
/// `MAX_DIRECT_HEADER_BYTES` so callers fall back to `ArchiveWriter`.
fn read_raw_header(reader: &mut Reader) -> Result<Option<Vec<u8>>> {
    let mut start = [0u8; SIGNATURE_HEADER_SIZE as usize];
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut start)?;
    if &start[..6] != b"7z\xBC\xAF\x27\x1C" {
        return Err(inconsistent());
    }
    let start_crc = u32::from_le_bytes(start[8..12].try_into().expect("4 bytes"));
    if crc32fast::hash(&start[12..32]) != start_crc {
        return Err(inconsistent());
    }
    let next_offset = u64::from_le_bytes(start[12..20].try_into().expect("8 bytes"));
    let next_size = u64::from_le_bytes(start[20..28].try_into().expect("8 bytes"));
    let next_crc = u32::from_le_bytes(start[28..32].try_into().expect("4 bytes"));
    let header_pos = SIGNATURE_HEADER_SIZE
        .checked_add(next_offset)
        .ok_or_else(inconsistent)?;
    let header_len = match usize::try_from(next_size) {
        Ok(n) if n <= MAX_DIRECT_HEADER_BYTES => n,
        _ => return Ok(None),
    };
    let mut header_bytes = vec![0u8; header_len];
    reader.seek(SeekFrom::Start(header_pos))?;
    reader.read_exact(&mut header_bytes)?;
    if crc32fast::hash(&header_bytes) != next_crc {
        return Err(inconsistent());
    }

    match header_bytes.first().copied() {
        Some(K_HEADER) => Ok(Some(header_bytes)),
        Some(K_ENCODED_HEADER) => decode_encoded_header(reader, &header_bytes[1..]),
        _ => Ok(None),
    }
}

fn lzma2_dict_size(prop: u8) -> Option<u32> {
    if prop > 40 {
        None
    } else if prop == 40 {
        Some(u32::MAX)
    } else {
        Some((2 | (u32::from(prop) & 1)) << (u32::from(prop) / 2 + 11))
    }
}

fn decode_encoded_header(reader: &mut Reader, info_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut cur = SliceReader::new(info_bytes);
    let info = parse_streams_info(&mut cur)?;
    if info.folders.len() != 1 || info.pack_sizes.len() != 1 {
        return Ok(None);
    }
    let folder = &info.folders[0];
    let Some((method_id, props)) = folder.single_coder else {
        return Ok(None);
    };
    let unpack_size = *folder.unpack_sizes.first().ok_or_else(inconsistent)?;
    let unpack_len = match usize::try_from(unpack_size) {
        Ok(n) if n <= MAX_DIRECT_HEADER_BYTES => n,
        _ => return Ok(None),
    };
    let pack_len = match usize::try_from(info.pack_sizes[0]) {
        Ok(n) if n <= MAX_DIRECT_HEADER_BYTES => n,
        _ => return Ok(None),
    };
    let pack_at = SIGNATURE_HEADER_SIZE
        .checked_add(info.pack_pos)
        .ok_or_else(inconsistent)?;

    let mut packed = vec![0u8; pack_len];
    reader.seek(SeekFrom::Start(pack_at))?;
    reader.read_exact(&mut packed)?;
    if let Some(expected_crc) = info.pack_crcs.first().copied().flatten()
        && crc32fast::hash(&packed) != expected_crc
    {
        return Err(inconsistent());
    }

    let decoded = match method_id {
        [0x00] => {
            if packed.len() != unpack_len {
                return Err(inconsistent());
            }
            packed
        }
        [0x03, 0x01, 0x01] => {
            if props.len() != 5 {
                return Err(inconsistent());
            }
            let dict_size = u32::from_le_bytes(props[1..5].try_into().expect("4 bytes"));
            let mut dec = lzma_rust2::LzmaReader::new_with_props(
                io::Cursor::new(packed),
                unpack_size,
                props[0],
                dict_size,
                None,
            )
            .map_err(|e| anyhow!("decoding saved 7z header: {e}"))?;
            let mut out = vec![0u8; unpack_len];
            dec.read_exact(&mut out)
                .map_err(|e| anyhow!("decoding saved 7z header: {e}"))?;
            out
        }
        [0x21] => {
            if props.len() != 1 {
                return Err(inconsistent());
            }
            let dict_size = lzma2_dict_size(props[0]).ok_or_else(inconsistent)?;
            let mut dec = lzma_rust2::Lzma2Reader::new(io::Cursor::new(packed), dict_size, None);
            let mut out = vec![0u8; unpack_len];
            dec.read_exact(&mut out)
                .map_err(|e| anyhow!("decoding saved 7z header: {e}"))?;
            out
        }
        _ => return Ok(None),
    };

    if folder.has_crc && crc32fast::hash(&decoded) != folder.crc {
        return Err(inconsistent());
    }
    if decoded.first().copied() != Some(K_HEADER) {
        return Ok(None);
    }
    Ok(Some(decoded))
}

fn write_u64_var(out: &mut Vec<u8>, value: u64) {
    let mut first = 0u8;
    let mut mask = 0x80u8;
    let mut i = 0u32;
    while i < 8 {
        if value < (1u64 << (7 * (i + 1))) {
            first |= (value >> (8 * i)) as u8;
            out.push(first);
            for j in 0..i {
                out.push((value >> (8 * j)) as u8);
            }
            return;
        }
        first |= mask;
        mask >>= 1;
        i += 1;
    }
    out.push(0xFF);
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_bitset(out: &mut Vec<u8>, bits: &[bool]) {
    let mut byte = 0u8;
    let mut mask = 0x80u8;
    for &b in bits {
        if b {
            byte |= mask;
        }
        mask >>= 1;
        if mask == 0 {
            out.push(byte);
            byte = 0;
            mask = 0x80;
        }
    }
    if mask != 0x80 {
        out.push(byte);
    }
}

fn write_all_or_bits(out: &mut Vec<u8>, bits: &[bool]) {
    if bits.iter().all(|&b| b) {
        out.push(1);
    } else {
        out.push(0);
        write_bitset(out, bits);
    }
}

fn rebuild_header_direct(
    archive: &Archive,
    reader: &mut Reader,
    raw_header: &[u8],
    kept: &[usize],
    keep: u64,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let unusual = || {
        anyhow!(
            "the layout of this 7z archive cannot be restored. \
             Run extract to complete the extraction"
        )
    };
    let mut cur = SliceReader::new(raw_header);
    if cur.read_u8()? != K_HEADER {
        return Ok(None);
    }
    let mut nid = cur.read_u8()?;
    if nid == K_ARCHIVE_PROPERTIES {
        loop {
            let prop_id = cur.read_u8()?;
            if prop_id == K_END {
                break;
            }
            let prop_size = cur.read_usize_var()?;
            let _ = cur.read_bytes(prop_size)?;
        }
        nid = cur.read_u8()?;
    }
    if nid == K_ADDITIONAL_STREAMS_INFO {
        return Ok(None);
    }
    let streams = if nid == K_MAIN_STREAMS_INFO {
        parse_streams_info(&mut cur)?
    } else {
        RawStreamsInfo {
            pack_pos: 0,
            pack_sizes: Vec::new(),
            pack_crcs: Vec::new(),
            folders: Vec::new(),
        }
    };
    if streams.pack_pos != 0 || streams.folders.len() != archive.blocks.len() {
        return Err(unusual());
    }

    // Map each folder to its starting pack-stream index in O(B).
    let mut folder_pack_start = Vec::with_capacity(streams.folders.len());
    let mut pack_cursor = 0usize;
    for folder in &streams.folders {
        folder_pack_start.push(pack_cursor);
        pack_cursor = pack_cursor
            .checked_add(folder.num_pack_streams)
            .ok_or_else(inconsistent)?;
    }
    if pack_cursor > streams.pack_sizes.len() {
        return Err(inconsistent());
    }

    // Collect kept pack streams and verify their total equals keep - SIGNATURE_HEADER_SIZE.
    let mut kept_pack_sizes = Vec::with_capacity(kept.len());
    let mut kept_pack_crcs = Vec::with_capacity(kept.len());
    let mut kept_pack_total = 0u64;
    for &b in kept {
        let start = folder_pack_start[b];
        let count = streams.folders[b].num_pack_streams;
        for p in start..start + count {
            let sz = streams.pack_sizes[p];
            kept_pack_total = kept_pack_total.checked_add(sz).ok_or_else(unusual)?;
            kept_pack_sizes.push(sz);
            kept_pack_crcs.push(streams.pack_crcs.get(p).copied().flatten());
        }
    }
    if Some(kept_pack_total) != keep.checked_sub(SIGNATURE_HEADER_SIZE) {
        return Err(unusual());
    }

    // Collect kept entries in O(N).
    let mut kept_files: Vec<&ArchiveEntry> = Vec::new();
    let empty_pw = Password::empty();
    for &block in kept {
        let first = archive.stream_map.block_first_file_index[block];
        let count = BlockDecoder::new(1, block, archive, &empty_pw, reader).entry_count();
        let files = archive
            .files
            .get(first..first + count)
            .ok_or_else(inconsistent)?;
        kept_files.extend(files.iter());
    }

    // Serialize new K_HEADER directly.
    let mut out = Vec::with_capacity(raw_header.len().min(64 * 1024));
    out.push(K_HEADER);

    if !kept.is_empty() {
        out.push(K_MAIN_STREAMS_INFO);

        // K_PACK_INFO
        out.push(K_PACK_INFO);
        write_u64_var(&mut out, 0);
        write_u64_var(&mut out, kept_pack_sizes.len() as u64);
        out.push(K_SIZE);
        for &sz in &kept_pack_sizes {
            write_u64_var(&mut out, sz);
        }
        if kept_pack_crcs.iter().any(Option::is_some) {
            out.push(K_CRC);
            let defined: Vec<bool> = kept_pack_crcs.iter().map(Option::is_some).collect();
            write_all_or_bits(&mut out, &defined);
            for c in kept_pack_crcs.iter().flatten() {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out.push(K_END);

        // K_UNPACK_INFO
        out.push(K_UNPACK_INFO);
        out.push(K_FOLDER);
        write_u64_var(&mut out, kept.len() as u64);
        out.push(0); // external = 0
        for &b in kept {
            out.extend_from_slice(streams.folders[b].raw_bytes);
        }
        out.push(K_CODERS_UNPACK_SIZE);
        for &b in kept {
            for &sz in &streams.folders[b].unpack_sizes {
                write_u64_var(&mut out, sz);
            }
        }
        if kept.iter().any(|&b| streams.folders[b].has_crc) {
            out.push(K_CRC);
            let defined: Vec<bool> = kept.iter().map(|&b| streams.folders[b].has_crc).collect();
            write_all_or_bits(&mut out, &defined);
            for &b in kept {
                if streams.folders[b].has_crc {
                    out.extend_from_slice(&streams.folders[b].crc.to_le_bytes());
                }
            }
        }
        out.push(K_END);

        // K_SUB_STREAMS_INFO (always emitted when kept is non-empty so readers
        // populate Archive::sub_streams_info for streamed files).
        out.push(K_SUB_STREAMS_INFO);
        if kept.iter().any(|&b| streams.folders[b].num_substreams != 1) {
            out.push(K_NUM_UNPACK_STREAM);
            for &b in kept {
                write_u64_var(&mut out, streams.folders[b].num_substreams as u64);
            }
        }
        if kept.iter().any(|&b| streams.folders[b].num_substreams > 1) {
            out.push(K_SIZE);
            for &b in kept {
                for &sz in &streams.folders[b].substream_sizes {
                    write_u64_var(&mut out, sz);
                }
            }
        }
        let mut digest_defined = Vec::new();
        let mut digest_crcs = Vec::new();
        for &b in kept {
            let folder = &streams.folders[b];
            if folder.num_substreams != 1 || !folder.has_crc {
                if folder.substream_crcs.len() == folder.num_substreams {
                    for &c in &folder.substream_crcs {
                        digest_defined.push(c.is_some());
                        if let Some(v) = c {
                            digest_crcs.push(v);
                        }
                    }
                } else {
                    digest_defined.extend(std::iter::repeat_n(false, folder.num_substreams));
                }
            }
        }
        if !digest_crcs.is_empty() {
            out.push(K_CRC);
            write_all_or_bits(&mut out, &digest_defined);
            for c in digest_crcs {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out.push(K_END);

        out.push(K_END); // end K_MAIN_STREAMS_INFO
    }

    write_files_info(&mut out, &kept_files);
    out.push(K_END); // end K_HEADER

    let pack_pos = keep - SIGNATURE_HEADER_SIZE;
    let (append, next_header_offset, next_header_size, next_header_crc) =
        encode_header_if_smaller(out, pack_pos)?;

    let mut start_header = Vec::with_capacity(SIGNATURE_HEADER_SIZE as usize);
    start_header.extend_from_slice(b"7z\xBC\xAF\x27\x1C");
    start_header.extend_from_slice(&[0x00, 0x04]);
    let mut body = [0u8; 20];
    body[0..8].copy_from_slice(&next_header_offset.to_le_bytes());
    body[8..16].copy_from_slice(&next_header_size.to_le_bytes());
    body[16..20].copy_from_slice(&next_header_crc.to_le_bytes());
    start_header.extend_from_slice(&crc32fast::hash(&body).to_le_bytes());
    start_header.extend_from_slice(&body);

    Ok(Some((append, start_header)))
}

/// Compresses a raw `K_HEADER` with LZMA into a `K_ENCODED_HEADER` when that
/// shrinks the bytes written at `pack_pos` (matching `sevenz-rust2` so restore
/// never grows a truncated archive past its original length).
fn encode_header_if_smaller(
    raw_header: Vec<u8>,
    pack_pos: u64,
) -> Result<(Vec<u8>, u64, u64, u32)> {
    let opts = lzma_rust2::LzmaOptions::with_preset(6);
    let mut encoded_data = Vec::with_capacity(raw_header.len() / 2);
    let props_byte = {
        let mut lzma = lzma_rust2::LzmaWriter::new_no_header(&mut encoded_data, &opts, false)
            .map_err(|e| anyhow!("encoding the new 7z header: {e}"))?;
        let p = lzma.props();
        io::Write::write_all(&mut lzma, &raw_header)
            .map_err(|e| anyhow!("encoding the new 7z header: {e}"))?;
        lzma.finish()
            .map_err(|e| anyhow!("encoding the new 7z header: {e}"))?;
        p
    };

    // Build K_ENCODED_HEADER descriptor pointing at `encoded_data` at `pack_pos`.
    let mut desc = Vec::with_capacity(64);
    desc.push(K_ENCODED_HEADER);
    // K_PACK_INFO
    desc.push(K_PACK_INFO);
    write_u64_var(&mut desc, pack_pos);
    write_u64_var(&mut desc, 1);
    desc.push(K_SIZE);
    write_u64_var(&mut desc, encoded_data.len() as u64);
    desc.push(K_CRC);
    desc.push(1); // all defined
    desc.extend_from_slice(&crc32fast::hash(&encoded_data).to_le_bytes());
    desc.push(K_END);
    // K_UNPACK_INFO
    desc.push(K_UNPACK_INFO);
    desc.push(K_FOLDER);
    write_u64_var(&mut desc, 1);
    desc.push(0); // external = 0
    // Single LZMA coder (id = [0x03, 0x01, 0x01], 5-byte props).
    desc.push(1); // num_coders = 1
    desc.push(0x23); // id_size = 3 | has_props = 0x20
    desc.extend_from_slice(&[0x03, 0x01, 0x01]);
    write_u64_var(&mut desc, 5);
    desc.push(props_byte);
    desc.extend_from_slice(&opts.dict_size.to_le_bytes());
    desc.push(K_CODERS_UNPACK_SIZE);
    write_u64_var(&mut desc, raw_header.len() as u64);
    desc.push(K_CRC);
    desc.push(1); // all defined
    desc.extend_from_slice(&crc32fast::hash(&raw_header).to_le_bytes());
    desc.push(K_END);
    desc.push(K_END); // end K_ENCODED_HEADER

    if encoded_data.len() + desc.len() < raw_header.len() {
        let next_off = pack_pos + encoded_data.len() as u64;
        let next_size = desc.len() as u64;
        let next_crc = crc32fast::hash(&desc);
        encoded_data.extend_from_slice(&desc);
        Ok((encoded_data, next_off, next_size, next_crc))
    } else {
        let next_size = raw_header.len() as u64;
        let next_crc = crc32fast::hash(&raw_header);
        Ok((raw_header, pack_pos, next_size, next_crc))
    }
}

fn write_files_info(out: &mut Vec<u8>, files: &[&ArchiveEntry]) {
    out.push(K_FILES_INFO);
    write_u64_var(out, files.len() as u64);

    let mut empty_stream_bits = Vec::with_capacity(files.len());
    let mut empty_file_bits = Vec::new();
    let mut anti_bits = Vec::new();
    let mut has_empty_streams = false;
    let mut has_empty_files = false;
    let mut has_anti = false;
    for f in files {
        let is_empty = !f.has_stream;
        empty_stream_bits.push(is_empty);
        if is_empty {
            has_empty_streams = true;
            let is_empty_file = !f.is_directory();
            has_empty_files |= is_empty_file;
            empty_file_bits.push(is_empty_file);
            let is_anti = f.is_anti_item();
            has_anti |= is_anti;
            anti_bits.push(is_anti);
        }
    }
    let mut prop_buf = Vec::new();
    if has_empty_streams {
        out.push(K_EMPTY_STREAM);
        prop_buf.clear();
        write_bitset(&mut prop_buf, &empty_stream_bits);
        write_u64_var(out, prop_buf.len() as u64);
        out.extend_from_slice(&prop_buf);
    }
    if has_empty_files {
        out.push(K_EMPTY_FILE);
        prop_buf.clear();
        write_bitset(&mut prop_buf, &empty_file_bits);
        write_u64_var(out, prop_buf.len() as u64);
        out.extend_from_slice(&prop_buf);
    }
    if has_anti {
        out.push(K_ANTI);
        prop_buf.clear();
        write_bitset(&mut prop_buf, &anti_bits);
        write_u64_var(out, prop_buf.len() as u64);
        out.extend_from_slice(&prop_buf);
    }

    if !files.is_empty() {
        out.push(K_NAME);
        prop_buf.clear();
        prop_buf.push(0); // external = 0
        for f in files {
            for u in f.name().encode_utf16() {
                prop_buf.extend_from_slice(&u.to_le_bytes());
            }
            prop_buf.extend_from_slice(&[0u8; 2]);
        }
        write_u64_var(out, prop_buf.len() as u64);
        out.extend_from_slice(&prop_buf);

        write_file_u64_prop(
            out,
            &mut prop_buf,
            K_C_TIME,
            files,
            |f| f.has_creation_date,
            |f| u64::from(f.creation_date()),
        );
        write_file_u64_prop(
            out,
            &mut prop_buf,
            K_A_TIME,
            files,
            |f| f.has_access_date,
            |f| u64::from(f.access_date()),
        );
        write_file_u64_prop(
            out,
            &mut prop_buf,
            K_M_TIME,
            files,
            |f| f.has_last_modified_date,
            |f| u64::from(f.last_modified_date()),
        );

        let defined: Vec<bool> = files.iter().map(|f| f.has_windows_attributes).collect();
        if defined.iter().any(|&b| b) {
            out.push(K_WIN_ATTRIBUTES);
            prop_buf.clear();
            write_all_or_bits(&mut prop_buf, &defined);
            prop_buf.push(0); // external = 0
            for f in files {
                if f.has_windows_attributes {
                    prop_buf.extend_from_slice(&f.windows_attributes().to_le_bytes());
                }
            }
            write_u64_var(out, prop_buf.len() as u64);
            out.extend_from_slice(&prop_buf);
        }
    }

    out.push(K_END);
}

fn write_file_u64_prop(
    out: &mut Vec<u8>,
    prop_buf: &mut Vec<u8>,
    prop_id: u8,
    files: &[&ArchiveEntry],
    has: impl Fn(&ArchiveEntry) -> bool,
    get: impl Fn(&ArchiveEntry) -> u64,
) {
    let defined: Vec<bool> = files.iter().map(|f| has(f)).collect();
    if !defined.iter().any(|&b| b) {
        return;
    }
    out.push(prop_id);
    prop_buf.clear();
    write_all_or_bits(prop_buf, &defined);
    prop_buf.push(0); // external = 0
    for f in files {
        if has(f) {
            prop_buf.extend_from_slice(&get(f).to_le_bytes());
        }
    }
    write_u64_var(out, prop_buf.len() as u64);
    out.extend_from_slice(prop_buf);
}

/// Stands in for the archive as the source of raw blocks. The writer copies
/// from it into [`Sieve`], which drops those bytes, so what it reads doesn't
/// matter and it never touches the disk.
struct Nothing;

impl Read for Nothing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
}

impl io::Seek for Nothing {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        match to {
            io::SeekFrom::Start(p) => Ok(p),
            _ => Err(io::Error::other("only absolute seeks are expected")),
        }
    }
}

/// Where the writer's output goes: block copies below `keep` are counted and
/// dropped, the start header and everything from `keep` on are kept. Any
/// other write means the writer's layout differs from the archive's.
struct Sieve {
    keep: u64,
    pos: u64,
    skipped: u64,
    start: Option<Vec<u8>>,
    header: Vec<u8>,
}

impl Sieve {
    fn new(keep: u64) -> Self {
        Self {
            keep,
            pos: 0,
            skipped: 0,
            start: None,
            header: Vec::new(),
        }
    }
}

impl io::Write for Sieve {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let end = self.pos + buf.len() as u64;
        if self.pos >= self.keep {
            let at = (self.pos - self.keep) as usize;
            if self.header.len() < at + buf.len() {
                self.header.resize(at + buf.len(), 0);
            }
            self.header[at..at + buf.len()].copy_from_slice(buf);
        } else if self.pos == 0 && end == SIGNATURE_HEADER_SIZE {
            self.start = Some(buf.to_vec());
        } else if self.pos >= SIGNATURE_HEADER_SIZE && end <= self.keep {
            self.skipped += buf.len() as u64;
        } else {
            return Err(io::Error::other(format!(
                "unexpected write of {} bytes at {}",
                buf.len(),
                self.pos
            )));
        }
        self.pos = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl io::Seek for Sieve {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.pos = match to {
            io::SeekFrom::Start(p) => p,
            io::SeekFrom::Current(d) => self
                .pos
                .checked_add_signed(d)
                .ok_or_else(|| io::Error::other("bad seek"))?,
            io::SeekFrom::End(_) => return Err(io::Error::other("no end to seek from")),
        };
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn numbers_read_as_7z_writes_them() {
        let read = |bytes: &[u8]| number(&mut &bytes[..]).unwrap();
        assert_eq!(read(&[0x7F]), 0x7F);
        assert_eq!(read(&[0x81, 0x23]), 0x123);
        assert_eq!(read(&[0xC1, 0x23, 0x45]), 0x14523);
        assert_eq!(read(&[0xFF, 1, 2, 3, 4, 5, 6, 7, 8]), 0x0807060504030201);
    }

    /// The method is named when the decoder has a name for it, and its bytes
    /// when it doesn't, and only a fresh run claims nothing was modified.
    #[test]
    fn an_unsupported_method_says_what_and_whether_anything_was_touched() {
        let lzs = &[0x04, 0xF7, 0x11, 0x05];
        let fresh = format!("{:#}", unsupported_method(lzs, true));
        assert!(fresh.contains("the LZS compression method"), "{fresh}");
        assert!(fresh.contains("Nothing was modified"), "{fresh}");

        let resumed = format!("{:#}", unsupported_method(lzs, false));
        assert!(!resumed.contains("Nothing was modified"), "{resumed}");

        let unknown = format!("{:#}", unsupported_method(&[0x1F, 0x2E], true));
        assert!(unknown.contains("1F 2E"), "{unknown}");
    }

    /// sevenz-rust2 finds the header of an archive with a blank start header
    /// by searching the end of the file, where a block's data can pass for
    /// one, so where the header lies is unknown.
    #[test]
    fn a_blank_start_header_is_refused() {
        let dir = std::env::temp_dir().join(format!("hatchzip-blank-7z-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blank.7z");
        let mut bytes = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
        bytes.resize(64, 0);
        fs::write(&path, &bytes).unwrap();
        let storage = Storage::open(&path, false).unwrap();
        let err = header_starts(&mut storage.reader(None)).unwrap_err();
        assert!(err.to_string().contains("start header"), "{err:#}");
        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn verify_restored_7z(
        orig_bytes: &[u8],
        keep: u64,
        new_header: &[u8],
        new_start: &[u8],
        expected: &[(&str, &[u8])],
    ) {
        let mut restored = orig_bytes[..keep as usize].to_vec();
        restored[..SIGNATURE_HEADER_SIZE as usize].copy_from_slice(new_start);
        restored.extend_from_slice(new_header);

        let mut reader =
            sevenz_rust2::ArchiveReader::new(io::Cursor::new(restored), Password::empty()).unwrap();
        let mut got = Vec::new();
        reader
            .for_each_entries(|entry, r| {
                let mut data = Vec::new();
                if entry.has_stream {
                    r.read_to_end(&mut data)?;
                }
                got.push((entry.name().to_string(), data));
                Ok(true)
            })
            .unwrap();
        assert_eq!(got.len(), expected.len());
        for ((got_name, got_data), (want_name, want_data)) in got.iter().zip(expected) {
            assert_eq!(got_name, want_name);
            assert_eq!(got_data.as_slice(), *want_data);
        }
    }

    fn rebuild_from_bytes(bytes: &[u8], keep_blocks: usize) -> (u64, Vec<u8>, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!(
            "hatchzip-7z-rebuild-{}-{}",
            std::process::id(),
            keep_blocks
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.7z");
        fs::write(&path, bytes).unwrap();
        let storage = Storage::open(&path, false).unwrap();
        let archive = Archive::read(&mut storage.reader(None), &Password::empty()).unwrap();
        let (starts, data_end) = block_starts(&archive).unwrap();
        let keep = starts.get(keep_blocks).copied().unwrap_or(data_end);
        let tail = Arc::new(Tail {
            start: data_end,
            bytes: bytes[data_end as usize..].to_vec(),
        });
        let (header, start) = rebuild_header(&storage, tail, keep).unwrap();
        drop(storage);
        fs::remove_dir_all(&dir).unwrap();
        (keep, header, start)
    }

    #[test]
    fn rebuild_header_handles_raw_and_encoded_solid_nonsolid_and_multicoder() {
        use sevenz_rust2::{EncoderConfiguration, EncoderMethod};

        // 1. Non-solid archive with small header (raw K_HEADER) + multi-coder block (BCJ_X86 + LZMA2).
        let mut buf = io::Cursor::new(Vec::new());
        let mut w = ArchiveWriter::new(&mut buf).unwrap();
        w.set_content_methods(vec![
            EncoderConfiguration::new(EncoderMethod::LZMA2),
            EncoderConfiguration::new(EncoderMethod::BCJ_X86_FILTER),
        ]);
        let payload_a = vec![0x41u8; 4096];
        let payload_b = vec![0x42u8; 4096];
        let payload_c = vec![0x43u8; 4096];
        w.push_archive_entry(ArchiveEntry::new_file("a.bin"), Some(payload_a.as_slice()))
            .unwrap();
        w.push_archive_entry(ArchiveEntry::new_file("b.bin"), Some(payload_b.as_slice()))
            .unwrap();
        w.push_archive_entry(ArchiveEntry::new_file("c.bin"), Some(payload_c.as_slice()))
            .unwrap();
        w.finish().unwrap();
        let bytes = buf.into_inner();
        let (keep, header, start) = rebuild_from_bytes(&bytes, 2);
        verify_restored_7z(
            &bytes,
            keep,
            &header,
            &start,
            &[("a.bin", &payload_a), ("b.bin", &payload_b)],
        );

        // 2. Solid archive with nested empty file & directory inside a solid block,
        //    plus enough entries to trigger LZMA-encoded K_ENCODED_HEADER.
        let mut buf = io::Cursor::new(Vec::new());
        let mut w = ArchiveWriter::new(&mut buf).unwrap();
        w.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
        let mut solid_entries = Vec::new();
        let mut solid_readers = Vec::new();
        let mut expected_solid = Vec::new();
        for i in 0..40usize {
            let name = format!("solid/long_directory_name_to_trigger_lzma_header/file_{i:03}.txt");
            let data = format!("solid payload {i:03}").into_bytes();
            expected_solid.push((name.clone(), data.clone()));
            solid_entries.push(ArchiveEntry::new_file(&name));
            solid_readers.push(sevenz_rust2::SourceReader::new(io::Cursor::new(data)));
            if i == 10 {
                let empty_name =
                    "solid/long_directory_name_to_trigger_lzma_header/empty.txt".to_string();
                expected_solid.push((empty_name.clone(), Vec::new()));
                solid_entries.push(ArchiveEntry::new_file(&empty_name));
                solid_readers.push(sevenz_rust2::SourceReader::new(io::Cursor::new(Vec::new())));
            }
        }
        w.push_archive_entries(solid_entries, solid_readers)
            .unwrap();
        // Second block that will be dropped by restore.
        w.push_archive_entry(ArchiveEntry::new_file("drop.bin"), Some(&b"dropped"[..]))
            .unwrap();
        w.finish().unwrap();
        let bytes = buf.into_inner();
        let (keep, header, start) = rebuild_from_bytes(&bytes, 1);
        let expected_refs: Vec<(&str, &[u8])> = expected_solid
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        verify_restored_7z(&bytes, keep, &header, &start, &expected_refs);
    }

    #[test]
    fn rebuild_header_scales_linearly_with_many_blocks() {
        use sevenz_rust2::{EncoderConfiguration, EncoderMethod};

        let mut buf = io::Cursor::new(Vec::new());
        let mut w = ArchiveWriter::new(&mut buf).unwrap();
        w.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
        let mut expected = Vec::new();
        for i in 0..1_200usize {
            let name = format!("dir/file_{i:04}.bin");
            let data = format!("data-{i:04}").into_bytes();
            w.push_archive_entry(ArchiveEntry::new_file(&name), Some(data.as_slice()))
                .unwrap();
            if i < 1_000 {
                expected.push((name, data));
            }
        }
        w.finish().unwrap();
        let bytes = buf.into_inner();

        let t0 = std::time::Instant::now();
        let (keep, header, start) = rebuild_from_bytes(&bytes, 1_000);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "rebuilding 1000-block 7z header took {elapsed:?}"
        );
        let expected_refs: Vec<(&str, &[u8])> = expected
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        verify_restored_7z(&bytes, keep, &header, &start, &expected_refs);
    }

    #[test]
    fn parse_streams_info_rejects_overflowing_num_digests() {
        // Craft a minimal StreamsInfo with two folders whose num_substreams
        // sum overflows usize, followed by K_CRC.
        let mut raw = Vec::new();
        raw.push(K_UNPACK_INFO);
        raw.push(K_FOLDER);
        write_u64_var(&mut raw, 2); // 2 folders
        raw.push(0); // external = 0
        for _ in 0..2 {
            write_u64_var(&mut raw, 1); // 1 coder
            raw.push(1); // flags: id_size=1, simple, no props
            raw.push(0x00); // COPY
        }
        raw.push(K_CODERS_UNPACK_SIZE);
        write_u64_var(&mut raw, 0);
        write_u64_var(&mut raw, 0);
        raw.push(K_END);

        raw.push(K_SUB_STREAMS_INFO);
        raw.push(K_NUM_UNPACK_STREAM);
        write_u64_var(&mut raw, usize::MAX as u64);
        write_u64_var(&mut raw, 1);
        raw.push(K_CRC);
        raw.push(0); // all_are_defined = 0

        let mut cur = SliceReader::new(&raw);
        assert!(parse_streams_info(&mut cur).is_err());
    }

    #[test]
    fn parse_streams_info_rejects_unbounded_varint_allocations() {
        // 1. Huge num_pack_streams with K_SIZE inside a tiny header.
        let mut raw = vec![K_PACK_INFO];
        write_u64_var(&mut raw, 0);
        write_u64_var(&mut raw, 1u64 << 32);
        raw.push(K_SIZE);
        assert!(parse_streams_info(&mut SliceReader::new(&raw)).is_err());

        // 2. Huge num_pack_streams without K_SIZE (K_END directly).
        let mut raw = vec![K_PACK_INFO];
        write_u64_var(&mut raw, 0);
        write_u64_var(&mut raw, 1u64 << 32);
        raw.push(K_END);
        assert!(parse_streams_info(&mut SliceReader::new(&raw)).is_err());

        // 3. Huge num_folders inside a tiny header.
        let mut raw = vec![K_UNPACK_INFO, K_FOLDER];
        write_u64_var(&mut raw, 1u64 << 32);
        raw.push(0); // external = 0
        assert!(parse_streams_info(&mut SliceReader::new(&raw)).is_err());

        // 4. Huge num_substreams (1 << 32) with K_CRC + all_defined = 1.
        let mut raw = vec![K_UNPACK_INFO, K_FOLDER];
        write_u64_var(&mut raw, 1); // 1 folder
        raw.push(0); // external = 0
        write_u64_var(&mut raw, 1); // 1 coder
        raw.push(1); // flags: id_size=1, simple, no props
        raw.push(0x00); // COPY
        raw.push(K_CODERS_UNPACK_SIZE);
        write_u64_var(&mut raw, 0);
        raw.push(K_END);
        raw.push(K_SUB_STREAMS_INFO);
        raw.push(K_NUM_UNPACK_STREAM);
        write_u64_var(&mut raw, 1u64 << 32);
        raw.push(K_CRC);
        raw.push(1); // all_defined = 1 with zero CRC bytes following
        raw.push(K_END);
        raw.push(K_END);
        assert!(parse_streams_info(&mut SliceReader::new(&raw)).is_err());

        // 5. Moderate num_substreams exceeding remaining bytes in K_SIZE.
        let mut raw = vec![K_UNPACK_INFO, K_FOLDER];
        write_u64_var(&mut raw, 1);
        raw.push(0);
        write_u64_var(&mut raw, 1);
        raw.push(1);
        raw.push(0x00);
        raw.push(K_CODERS_UNPACK_SIZE);
        write_u64_var(&mut raw, 0);
        raw.push(K_END);
        raw.push(K_SUB_STREAMS_INFO);
        raw.push(K_NUM_UNPACK_STREAM);
        write_u64_var(&mut raw, 16);
        raw.push(K_SIZE);
        // Only 2 bytes left, cannot hold 15 substream sizes.
        raw.push(0);
        raw.push(K_END);
        assert!(parse_streams_info(&mut SliceReader::new(&raw)).is_err());

        // 6. Direct read_all_or_bits with all_defined = 1 and insufficient bytes.
        let data = [1u8]; // all_defined = 1, 0 bytes remaining
        assert!(SliceReader::new(&data).read_all_or_bits(1024, 4).is_err());
        assert!(
            SliceReader::new(&data)
                .read_all_or_bits(1usize << 30, 4)
                .is_err()
        );
    }
}
