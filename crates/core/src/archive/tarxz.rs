//! A `.xz`-compressed tar holds its whole tar in one stream, and like gzip
//! a stream is decodable only from the front. Unlike gzip, that stream is a
//! sequence of blocks that share nothing: every block decodes entirely from
//! its own bytes. So the walk reads one block at a time, and a point
//! between two blocks is a resume point that needs nothing from the output
//! before it. The engine frees the blocks behind the decoder by punching
//! them away at those points (see `Run::stream_solid` in the engine).
//!
//! [`crate::archive::xz`] parses the container: every block's header, where
//! its data and check lie, and the filters it declares. The walk builds the
//! filter chain each header names over a source bounded to the block's own
//! compressed bytes, verifies every block's check as it completes, and
//! refuses a block that does not decode before a file claims more of it. A
//! resumed run starts at its resume point's block: the blocks before it
//! were freed, and the container is parsed again without revalidating the
//! headers those freed blocks write on, which no longer exist.
//!
//! A stream has to hold more than one block for any of that to matter: a
//! single-threaded run of xz (`xz -T1`, or writing on one core) puts the
//! whole archive in one block. Nothing can be freed while one block is
//! being decoded, so such an archive is refused for in-place extraction,
//! with `--keep-archive` still working: it decodes as usual, and the
//! archive is left whole anyway. The tar parser itself is the one both
//! compressed tars share, see `targz`.

use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use lzma_rust2::Lzma2Reader;
use lzma_rust2::filter::{bcj::BcjReader, delta::DeltaReader};

use super::parallel::{self, Prefetch};
use super::storage::Storage;
use super::targz::{self, CodecKind, Event, Feed, Profile, StreamPoint, TarAt, TarStream};
use super::xz::{Block, Check, Filter, Xz};
use super::{
    Format, Item, Kind, Opened, Sink, SolidStream, SolidWalker, Unit, Unsupported, Worker,
};
use crate::journal::Resume;

pub const NAME: &str = "tar.xz";

/// Decoded output is handed out in pieces of at most this much, as targz
/// does.
const BUF: usize = targz::BUF;

/// The largest LZMA2 dictionary a block may name. It is allocated whole,
/// and xz's presets top out at 256 MiB, so this only refuses archives
/// built to exhaust the extractor's memory.
const MAX_DICT: u32 = 1 << 30;

const CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;

const fn make_crc64_tables() -> [[u64; 256]; 8] {
    let mut tables = [[0u64; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u64;
        let mut j = 0;
        while j < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC64_POLY
            } else {
                crc >> 1
            };
            j += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1;
    while t < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
}

const CRC64_TABLES: [[u64; 256]; 8] = make_crc64_tables();

/// CRC-64/XZ, what most xz archives check their blocks with. lzma-rust2
/// keeps its own private.
#[derive(Clone, Copy)]
struct Crc64 {
    state: u64,
}

impl Crc64 {
    fn new() -> Self {
        Self { state: u64::MAX }
    }

    fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        let chunks = data.chunks_exact(8);
        let remainder = chunks.remainder();
        for chunk in chunks {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]) ^ crc;
            crc = CRC64_TABLES[7][(word & 0xFF) as usize]
                ^ CRC64_TABLES[6][((word >> 8) & 0xFF) as usize]
                ^ CRC64_TABLES[5][((word >> 16) & 0xFF) as usize]
                ^ CRC64_TABLES[4][((word >> 24) & 0xFF) as usize]
                ^ CRC64_TABLES[3][((word >> 32) & 0xFF) as usize]
                ^ CRC64_TABLES[2][((word >> 40) & 0xFF) as usize]
                ^ CRC64_TABLES[1][((word >> 48) & 0xFF) as usize]
                ^ CRC64_TABLES[0][(word >> 56) as usize];
        }
        for &byte in remainder {
            let index = ((crc ^ u64::from(byte)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC64_TABLES[0][index];
        }
        self.state = crc;
    }

    fn finalize(self) -> u64 {
        self.state ^ u64::MAX
    }
}

/// The check a block runs against, as bytes little-endian, which is how
/// the container stores them (spec 2.1.1.2).
enum Running {
    Crc32(crc32fast::Hasher),
    Crc64(Crc64),
    None,
}

impl Running {
    fn new(check: Check) -> Self {
        match check {
            Check::Crc32 => Running::Crc32(crc32fast::Hasher::new()),
            Check::Crc64 => Running::Crc64(Crc64::new()),
            Check::None | Check::Sha256 | Check::Other { .. } => Running::None,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Running::Crc32(h) => h.update(data),
            Running::Crc64(h) => h.update(data),
            Running::None => {}
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Running::Crc32(h) => h.finalize().to_le_bytes().to_vec(),
            Running::Crc64(h) => h.finalize().to_le_bytes().to_vec(),
            Running::None => Vec::new(),
        }
    }
}

/// What refuses a multi-stream, unchecked or otherwise unsupported xz
/// archive before anything is touched, except a single-block stream and a
/// stream whose blocks carry no check: both decode fine, and are refused
/// only for in-place extraction (see [`TarXz`]'s `Format` impl).
fn policy(xz: &Xz) -> Result<()> {
    let [stream] = xz.streams.as_slice() else {
        bail!(
            "the archive holds {} xz streams one after another, which is not supported. \
             Extract them as separate archives",
            xz.streams.len()
        );
    };
    match stream.check {
        Check::None | Check::Crc32 | Check::Crc64 => {}
        Check::Sha256 => bail!(
            "the archive checks every xz block with SHA-256, which is not supported. \
             xz's default --check=crc64, or --check=crc32, works"
        ),
        Check::Other { .. } => bail!(
            "the archive checks its xz blocks with a check of an unknown kind, which \
             is not supported"
        ),
    }
    for b in &stream.blocks {
        for f in &b.filters {
            match *f {
                Filter::Unknown { id } => {
                    bail!(
                        "a block of the archive uses the xz filter {id:#x}, which is not \
                         supported"
                    );
                }
                Filter::Lzma2 { dict_size } if dict_size > MAX_DICT => bail!(
                    "a block of the archive names an LZMA2 dictionary beyond 1 GiB, \
                     which is not supported"
                ),
                _ => {}
            }
        }
    }
    Ok(())
}

/// The container with what the format refuses about it, and a resumed
/// run's walk.
pub struct Solid {
    storage: Arc<Storage>,
    xz: Xz,
    /// The point the scan began at: a resumed run's, whose earlier blocks
    /// were freed, or `None`.
    from: Option<Resume>,
    profile: Profile,
}

impl Solid {
    fn new(storage: Arc<Storage>, from: Option<&Resume>) -> Result<Self> {
        let from_byte = from.map_or(0, |r| r.bit / 8);
        let xz = {
            let mut reader = storage.reader(None);
            Xz::parse_resumed(&mut reader, storage.original_len(), from_byte)
                .context("reading the xz stream's structure")?
        };
        // A resume reads the same container, so it meets the same refusals;
        // a journal that names a check or filter this build cannot verify
        // fails here rather than halfway into a block.
        policy(&xz).map_err(|e| anyhow::Error::new(super::Unsupported(e)))?;
        Ok(Self {
            storage,
            xz,
            from: from.cloned(),
            profile: Profile::default(),
        })
    }

    /// Walks the whole of what `from` leaves, or the whole archive.
    pub fn walk(&self, from: Option<&Resume>) -> Result<Walker> {
        self.walk_with_threads(from, 1)
    }

    /// Walks the archive using up to `threads` worker threads to decode
    /// independent xz blocks ahead of the tar parser.
    pub fn walk_with_threads(&self, from: Option<&Resume>, threads: usize) -> Result<Walker> {
        Walker::new_with_threads(self, from, threads, XZ_MAX_BLOCK_BYTES)
    }
}

/// Maximum uncompressed size of a single prefetched `.tar.xz` block.
/// Standard `xz -T0` at default preset `-6` writes 24 MiB blocks (and `-7`
/// writes 48 MiB blocks), so 64 MiB keeps common multi-block archives on the
/// parallel prefetch path while falling back to serial streaming for huge blocks.
const XZ_MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;

/// Per-worker prefetch budget target for `.tar.xz`, clamped to
/// `[parallel::DEFAULT_BYTE_BUDGET, XZ_MAX_BYTE_BUDGET]`.
const XZ_BUDGET_PER_WORKER: usize = 48 * 1024 * 1024;
const XZ_MAX_BYTE_BUDGET: usize = 256 * 1024 * 1024;

/// Whether the xz stream opens with a tar header, reading only as far as the
/// first one. Used to tell a nested `.tar.xz` from a compressed file that is
/// not an archive, before either is offered.
pub(crate) fn holds_tar(storage: &Arc<Storage>) -> bool {
    let Ok(solid) = Solid::new(storage.clone(), None) else {
        return false;
    };
    let Ok(mut walk) = solid.walk(None) else {
        return false;
    };
    matches!(
        walk.next(usize::MAX),
        Ok(crate::archive::targz::Event::Entry { .. })
    )
}

/// Walks the archive from `from`, or from its start, listing what is left
/// and measuring it. Damage anywhere is found here, before anything is
/// touched.
pub fn open(storage: &Arc<Storage>, from: Option<&Resume>) -> Result<Opened> {
    let name = storage
        .primary()
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let remaining = storage
        .original_len()
        .saturating_sub(from.map_or(0, |r| r.bit / 8));
    storage.expect_reads(remaining);
    let read = (|| -> Result<(Solid, Vec<Item>, Profile)> {
        let solid = Solid::new(storage.clone(), from)?;
        let (items, profile) = super::scan(&solid, from, remaining)?;
        Ok((solid, items, profile))
    })();
    // Unsupported is not damage: the archive is valid, this build just does
    // not extract it. A parse error that says so (an oversized index) keeps
    // the same class; everything else that stops the read is damage.
    let (mut solid, items, profile) = read
        .map_err(|e| {
            if e.is::<Unsupported>()
                || e.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == io::ErrorKind::Unsupported)
            {
                e
            } else {
                anyhow::Error::new(super::Damaged(e))
            }
        })
        .with_context(|| format!("checking {name} (nothing was changed)"))?;
    solid.profile = profile;
    Ok(Opened {
        name: NAME,
        format: Box::new(TarXz { solid }),
        // Even with no entries left there is one unit, so that a resume point
        // past the last entry still belongs to something.
        units: vec![Unit {
            start: 0,
            key: 0,
            items,
            encrypted: false,
        }],
        // Nothing is saved: the stream is never truncated from the end.
        tail_start: storage.original_len(),
    })
}

struct TarXz {
    solid: Solid,
}

impl Format for TarXz {
    fn worker(&self, threads: u32) -> Result<Box<dyn Worker + '_>> {
        Ok(Box::new(TarXzWorker {
            solid: &self.solid,
            threads: threads.max(1) as usize,
        }))
    }

    fn solid(&self) -> Option<&dyn SolidStream> {
        Some(&self.solid)
    }

    fn verified_on_open(&self) -> bool {
        true
    }

    fn refuses_in_place(&self) -> Option<String> {
        let stream = self.solid.xz.streams.first()?;
        let whole = stream.blocks.len() < 2;
        let unchecked = stream.check == Check::None;
        Some(match (whole, unchecked) {
            (true, true) => String::from(
                "the archive's whole tar is inside one xz block and its blocks carry no \
                 check, so nothing of it can be freed as it is extracted",
            ),
            (true, false) => String::from(
                "the archive's whole tar is inside one xz block, so nothing of the archive \
                 can be freed as it is extracted",
            ),
            (false, true) => String::from(
                "the archive's xz blocks carry no check, so damage inside them could not be \
                 detected before the bytes behind are freed",
            ),
            (false, false) => return None,
        })
    }
}

impl SolidStream for Solid {
    fn profile(&self) -> &Profile {
        &self.profile
    }

    fn walk(&self, from: Option<&Resume>) -> Result<Box<dyn SolidWalker>> {
        Ok(Box::new(self.walk(from)?))
    }

    fn walk_with_threads(
        &self,
        from: Option<&Resume>,
        threads: usize,
    ) -> Result<Box<dyn SolidWalker>> {
        Ok(Box::new(self.walk_with_threads(from, threads)?))
    }
}

/// The compressed bytes of one block and nothing else: a decoder that lies
/// about how much of the block it has decoded cannot read past them into
/// the blocks that follow.
struct Bytes {
    reader: super::storage::Reader,
    left: u64,
}

impl Read for Bytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = self.left.min(buf.len() as u64) as usize;
        if cap == 0 {
            return Ok(0);
        }
        let n = self.reader.read(&mut buf[..cap])?;
        if n == 0 && self.left > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the archive is shorter than its blocks say",
            ));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// The filter chain of one block, over its bounded source. The chain ends
/// in LZMA2 (the container guarantees it), so the build goes backwards from
/// the header's list: the LZMA2 decoder sits on the source and every size
/// preserving filter the header names wraps it, until the last one,
/// which is the first the writer applied.
struct Stage(Box<dyn Read>);

impl Stage {
    fn build(b: &Block, storage: &Arc<Storage>) -> Result<Stage> {
        let mut r = storage.reader(None);
        // The reader starts at the file; the block owns its own slice of it.
        r.seek(SeekFrom::Start(b.data_off))
            .with_context(|| "reading the block's compressed data")?;
        Stage::over(
            Bytes {
                reader: r,
                left: b.comp_len,
            },
            b,
        )
    }

    /// The chain over any source holding exactly the block's compressed
    /// bytes. Tests decode a fixture's block from memory through it.
    fn over(source: impl Read + 'static, b: &Block) -> Result<Stage> {
        let mut chain: Box<dyn Read> = Box::new(source);
        for f in b.filters.iter().rev() {
            chain = match *f {
                Filter::Lzma2 { dict_size } => {
                    if dict_size > MAX_DICT {
                        bail!(
                            "a block of the archive names an LZMA2 dictionary beyond 1 GiB, \
                             which is not supported"
                        );
                    }
                    // No block borrows from the blocks before it, so no back
                    // reference reaches past its own output: the declared
                    // dictionary is an upper bound, and a block of a few KiB
                    // does not need (or deserve) a gigabyte of it.
                    let dict =
                        dict_size.min(b.uncomp_len.clamp(4 * 1024, u64::from(u32::MAX)) as u32);
                    Box::new(Lzma2Reader::new(chain, dict, None))
                }
                Filter::Delta { dist } => Box::new(DeltaReader::new(chain, dist as usize)),
                Filter::Bcj { arch, start } => Box::new(bcjer(arch, chain, start as usize)?),
                Filter::Unknown { .. } => {
                    bail!("a block of the archive uses an xz filter that is not supported")
                }
            };
        }
        Ok(Stage(chain))
    }

    /// Reads decoded bytes; 0 means the block's stream ended.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Read::read(self.0.as_mut(), buf)
    }
}

fn bcjer(arch: u64, inner: Box<dyn Read>, start: usize) -> Result<BcjReader<Box<dyn Read>>> {
    Ok(match arch {
        0x04 => BcjReader::new_x86(inner, start),
        0x05 => BcjReader::new_ppc(inner, start),
        0x06 => BcjReader::new_ia64(inner, start),
        0x07 => BcjReader::new_arm(inner, start),
        0x08 => BcjReader::new_arm_thumb(inner, start),
        0x09 => BcjReader::new_sparc(inner, start),
        0x0A => BcjReader::new_arm64(inner, start),
        0x0B => BcjReader::new_riscv(inner, start),
        _ => bail!("{arch:#x} is not a BCJ filter architecture, and it parses as one"),
    })
}

enum DecodedXz {
    Buffered(Vec<u8>),
    StreamSerial,
}

impl DecodedXz {
    fn byte_len(&self) -> usize {
        match self {
            DecodedXz::Buffered(v) => v.len(),
            DecodedXz::StreamSerial => 0,
        }
    }
}

fn verify_xz_check(
    storage: &Storage,
    check: Check,
    b: &Block,
    block_idx: usize,
    running: Running,
) -> Result<()> {
    let computed = running.finish();
    match check {
        Check::None => {}
        Check::Crc32 | Check::Crc64 => {
            let stored = {
                let mut r = storage.reader(None);
                r.seek(SeekFrom::Start(b.check_off)).with_context(|| {
                    format!("reading the check of the archive's block {}", block_idx + 1)
                })?;
                let mut out = vec![0u8; check.size() as usize];
                r.read_exact(&mut out).with_context(|| {
                    format!("reading the check of the archive's block {}", block_idx + 1)
                })?;
                out
            };
            if stored != computed {
                let name = if check == Check::Crc32 {
                    "CRC-32"
                } else {
                    "CRC-64"
                };
                bail!(
                    "the archive's block {} fails its {name} check; it is damaged",
                    block_idx + 1
                );
            }
        }
        Check::Sha256 | Check::Other { .. } => bail!(
            "the archive's blocks are checked with a kind HatchZip does not verify, \
             which is not supported"
        ),
    }
    Ok(())
}

fn decode_xz_block(
    storage: &Arc<Storage>,
    check: Check,
    b: &Block,
    block_idx: usize,
    max_block_bytes: usize,
) -> Result<DecodedXz> {
    anyhow::ensure!(
        b.validated,
        "the journal's resume point names a block this archive no longer holds \
         whole, and will not be modified"
    );
    if b.uncomp_len > max_block_bytes as u64 {
        return Ok(DecodedXz::StreamSerial);
    }
    let mut stage = Stage::build(b, storage)?;
    let target = b.uncomp_len as usize;
    let mut out = vec![0u8; target];
    let mut filled = 0;
    while filled < target {
        let n = stage
            .read(&mut out[filled..])
            .with_context(|| format!("decoding the archive's block {}", block_idx + 1))?;
        if n == 0 {
            bail!(
                "the archive's block {} decodes {} bytes short of what its container says; \
                 it is damaged",
                block_idx + 1,
                target - filled
            );
        }
        filled += n;
    }
    let mut running = Running::new(check);
    running.update(&out);
    verify_xz_check(storage, check, b, block_idx, running)?;
    Ok(DecodedXz::Buffered(out))
}

/// The xz side of a walk: it decodes the stream one block at a time into
/// the tar parser, and verifies each block's check where the container
/// says it lies.
struct XzFeed {
    blocks: Vec<Block>,
    check: Check,
    storage: Arc<Storage>,
    /// The chain of the block being decoded, `None` between blocks.
    stage: Option<Stage>,
    /// Which block `stage` decodes, or the next one to build. Past the last
    /// block once the stream has ended.
    block: usize,
    /// Uncompressed bytes of the block `stage` is decoding, still to hand out.
    left: u64,
    /// The block's check, as its bytes come out of the chain.
    running: Running,
    /// Optional bounded parallel prefetch pipeline for multi-block streams.
    prefetch: Option<Prefetch<DecodedXz>>,
    /// Decoded bytes for the current prefetched block.
    buf: Vec<u8>,
    buf_pos: usize,
    buf_active: bool,
    /// Every block of the stream has been decoded.
    ended: bool,
}

impl XzFeed {
    fn new(
        storage: Arc<Storage>,
        check: Check,
        blocks: Vec<Block>,
        block: usize,
        threads: usize,
        max_block_bytes: usize,
    ) -> Self {
        let remaining = blocks.len().saturating_sub(block);
        let any_prefetchable = blocks[block..]
            .iter()
            .any(|b| b.uncomp_len <= max_block_bytes as u64);
        let prefetch = if threads > 1 && remaining > 1 && any_prefetchable {
            let workers = threads.min(remaining);
            let byte_budget = workers
                .saturating_mul(XZ_BUDGET_PER_WORKER)
                .clamp(parallel::DEFAULT_BYTE_BUDGET, XZ_MAX_BYTE_BUDGET);
            let p_storage = Arc::clone(&storage);
            let p_blocks = Arc::new(blocks.clone());
            Some(Prefetch::spawn(
                remaining,
                threads,
                byte_budget,
                || (),
                move |rel, _| {
                    let idx = block + rel;
                    decode_xz_block(&p_storage, check, &p_blocks[idx], idx, max_block_bytes)
                },
                DecodedXz::byte_len,
            ))
        } else {
            None
        };
        Self {
            blocks,
            check,
            storage,
            stage: None,
            block,
            left: 0,
            running: Running::None,
            prefetch,
            buf: Vec::new(),
            buf_pos: 0,
            buf_active: false,
            ended: false,
        }
    }

    /// The block's uncompressed size is what its header says, so reaching
    /// it means the whole block decoded. Its check is how a corrupt decode
    /// gets caught, before anything can be worth the bytes it claims.
    fn finish_block(&mut self) -> Result<()> {
        let running = std::mem::replace(&mut self.running, Running::None);
        let b = &self.blocks[self.block];
        verify_xz_check(&self.storage, self.check, b, self.block, running)?;
        self.stage = None;
        self.block += 1;
        self.ended = self.block == self.blocks.len();
        Ok(())
    }

    fn start_serial_block(&mut self) -> Result<bool> {
        let Some(b) = self.blocks.get(self.block) else {
            self.ended = true;
            return Ok(false);
        };
        anyhow::ensure!(
            b.validated,
            "the journal's resume point names a block this archive no longer holds \
             whole, and will not be modified"
        );
        self.stage = Some(Stage::build(b, &self.storage)?);
        self.left = b.uncomp_len;
        self.running = Running::new(self.check);
        Ok(true)
    }
}

impl Feed for XzFeed {
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || self.ended {
            return Ok(0);
        }
        loop {
            if self.stage.is_some() {
                let want = self.left.min(buf.len() as u64) as usize;
                if want == 0 {
                    self.finish_block()?;
                    if self.ended {
                        return Ok(0);
                    }
                    continue;
                }
                let n = self
                    .stage
                    .as_mut()
                    .expect("the block's chain was just built")
                    .read(&mut buf[..want])
                    .with_context(|| format!("decoding the archive's block {}", self.block + 1))?;
                if n == 0 {
                    bail!(
                        "the archive's block {} decodes {} bytes short of what its container says; \
                         it is damaged",
                        self.block + 1,
                        self.left
                    );
                }
                self.left -= n as u64;
                self.running.update(&buf[..n]);
                if self.left == 0 {
                    self.finish_block()?;
                }
                return Ok(n);
            }

            if self.buf_active {
                let avail = self.buf.len() - self.buf_pos;
                let n = buf.len().min(avail);
                buf[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
                self.buf_pos += n;
                if self.buf_pos == self.buf.len() {
                    self.buf.clear();
                    self.buf_pos = 0;
                    self.buf_active = false;
                    self.block += 1;
                    self.ended = self.block == self.blocks.len();
                }
                return Ok(n);
            }

            if let Some(prefetch) = self.prefetch.as_mut() {
                match prefetch.recv(DecodedXz::byte_len) {
                    None => {
                        self.ended = true;
                        return Ok(0);
                    }
                    Some(Err(e)) => return Err(e),
                    Some(Ok(DecodedXz::Buffered(data))) => {
                        if data.is_empty() {
                            self.block += 1;
                            self.ended = self.block == self.blocks.len();
                            if self.ended {
                                return Ok(0);
                            }
                            continue;
                        }
                        self.buf = data;
                        self.buf_pos = 0;
                        self.buf_active = true;
                        continue;
                    }
                    Some(Ok(DecodedXz::StreamSerial)) => {
                        if !self.start_serial_block()? {
                            return Ok(0);
                        }
                        continue;
                    }
                }
            }

            if !self.start_serial_block()? {
                return Ok(0);
            }
        }
    }

    fn restartable(&self) -> bool {
        // A block's end is the only place the stream restarts from, and it
        // was just verified: the next block's header is intact.
        self.stage.is_none() && !self.buf_active && !self.ended
    }

    fn point(&self, tar_pos: u64, at: TarAt, written: u64) -> Result<Resume> {
        let b = self
            .blocks
            .get(self.block)
            .ok_or_else(|| anyhow!("the stream has no block a resume point could follow"))?;
        Ok(Resume {
            unit: 0,
            written,
            // Points are at block headers, always whole bytes.
            bit: b.header_off * 8,
            crc: 0,
            stream: Some(Box::new(StreamPoint {
                kind: CodecKind::Xz,
                member_start: false,
                member_crc: 0,
                member_len: 0,
                window: Vec::new(),
                block: self.block as u64,
                level: None,
                combined_crc: None,
                tar_pos,
                at,
            })),
        })
    }

    fn point_byte(&self) -> Option<u64> {
        if self.ended {
            None
        } else {
            self.blocks.get(self.block).map(|b| b.header_off)
        }
    }
}

/// Walks the archive from `from`, or from its start, listing what is left
/// and measuring it. Damage anywhere is found here, before anything is
/// touched.
pub struct Walker {
    inner: TarStream<XzFeed>,
}

impl Walker {
    fn new_with_threads(
        solid: &Solid,
        from: Option<&Resume>,
        threads: usize,
        max_block_bytes: usize,
    ) -> Result<Self> {
        let stream = solid
            .xz
            .streams
            .first()
            .ok_or_else(|| anyhow!("the archive holds no xz stream"))?;
        let feed = match from {
            None => XzFeed::new(
                solid.storage.clone(),
                stream.check,
                stream.blocks.clone(),
                0,
                threads,
                max_block_bytes,
            ),
            Some(r) => {
                let s = r.stream.as_ref().ok_or_else(|| {
                    anyhow!("the journal's resume point does not belong to a compressed tar")
                })?;
                if s.kind != CodecKind::Xz {
                    bail!(
                        "the journal's resume point belongs to {} tar, not this archive's",
                        match s.kind {
                            CodecKind::Gzip => "a gzip member of a",
                            CodecKind::Xz => "an xz block of a",
                            CodecKind::Bzip2 => "a bzip2 block of a",
                            CodecKind::Zstd => "a zstd frame of a",
                        }
                    );
                }
                let Ok(block) = usize::try_from(s.block) else {
                    bail!("the journal's resume point names a block the format has none of");
                };
                let Some(b) = stream.blocks.get(block) else {
                    bail!(
                        "the journal's resume point names block {}, which the archive's \
                         xz stream does not hold",
                        block + 1
                    );
                };
                if !b.validated || b.header_off != r.bit / 8 {
                    bail!(
                        "the journal's resume point is inconsistent; the archive will \
                         not be modified"
                    );
                }
                if !matches!(s.at, TarAt::File { .. }) && r.written != 0 {
                    bail!(
                        "the journal's resume point claims a file is open where none is; \
                         the archive will not be modified"
                    );
                }
                XzFeed::new(
                    solid.storage.clone(),
                    stream.check,
                    stream.blocks.clone(),
                    block,
                    threads,
                    max_block_bytes,
                )
            }
        };
        Ok(Self {
            inner: TarStream::new(feed, from)?,
        })
    }

    fn next(&mut self, max: usize) -> Result<Event<'_>> {
        self.inner.next(max)
    }

    fn point(&self) -> Result<Resume> {
        self.inner.point()
    }

    fn point_byte(&self) -> Option<u64> {
        self.inner.point_byte()
    }
}

impl SolidWalker for Walker {
    fn next(&mut self, max: usize) -> Result<Event<'_>> {
        self.next(max)
    }

    fn point(&self) -> Result<Resume> {
        self.point()
    }

    fn point_byte(&self) -> Option<u64> {
        self.point_byte()
    }
}

/// Decodes the whole stream in one go, for `test` and `--verify-first`. The
/// extraction itself goes through the engine's streaming path instead.
struct TarXzWorker<'a> {
    solid: &'a Solid,
    threads: usize,
}

impl Worker for TarXzWorker<'_> {
    fn extract(&mut self, _unit: &Unit, sink: &mut dyn Sink) -> Result<()> {
        let mut w = self
            .solid
            .walk_with_threads(self.solid.from.as_ref(), self.threads)?;
        loop {
            match w.next(BUF)? {
                Event::Entry { item, done, .. } if item.kind == Kind::File => {
                    // A resumed run's open file: only its rest is here.
                    let left = Item {
                        size: item.size - done,
                        ..item
                    };
                    let mut data = FileData {
                        walker: &mut w,
                        ended: false,
                    };
                    sink.item(&left, &mut data)?;
                    let mut rest = [0u8; 4096];
                    while data.read(&mut rest)? > 0 {}
                }
                Event::Entry { item, link, .. } => {
                    sink.item(&item, &mut Cursor::new(link.unwrap_or_default()))?;
                }
                Event::Data(_) | Event::FileEnd | Event::Point => {}
                Event::End => return Ok(()),
            }
        }
    }
}

/// One file's data, read through the walker.
struct FileData<'a> {
    walker: &'a mut Walker,
    ended: bool,
}

impl Read for FileData<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while !self.ended && !buf.is_empty() {
            match self.walker.next(buf.len()) {
                Ok(Event::Data(d)) => {
                    buf[..d.len()].copy_from_slice(d);
                    return Ok(d.len());
                }
                Ok(Event::Point) => {}
                Ok(Event::FileEnd) => self.ended = true,
                Ok(_) => return Err(io::Error::other("the tar entry ended unexpectedly")),
                Err(e) => return Err(io::Error::other(format!("{e:#}"))),
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// The fixtures come from the real xz CLI; see fixtures/xz/.
    fn fixture(name: &str) -> &'static [u8] {
        match name {
            "t1" => include_bytes!("fixtures/xz/xz-t1.xz"),
            "multi" => include_bytes!("fixtures/xz/xz-multi.xz"),
            "uneven" => include_bytes!("fixtures/xz/xz-uneven.xz"),
            "crc32" => include_bytes!("fixtures/xz/xz-crc32.xz"),
            "nocheck" => include_bytes!("fixtures/xz/xz-nocheck.xz"),
            "sha256" => include_bytes!("fixtures/xz/xz-sha256.xz"),
            "bcj" => include_bytes!("fixtures/xz/xz-bcj.xz"),
            "delta" => include_bytes!("fixtures/xz/xz-delta.xz"),
            "multistream" => include_bytes!("fixtures/xz/xz-multistream.xz"),
            _ => unreachable!(),
        }
    }

    fn parse(name: &str) -> Xz {
        let bytes = fixture(name);
        Xz::parse(&mut Cursor::new(bytes), bytes.len() as u64).unwrap()
    }

    /// Decodes every block of a fixture through the same chain the walk
    /// builds, and checks each block against the bytes the real xz CLI
    /// stored at the offset the index records. Returns the output.
    fn decode(name: &str) -> Vec<u8> {
        let bytes = fixture(name);
        let xz = parse(name);
        let stream = &xz.streams[0];
        let mut out = Vec::new();
        for block in &stream.blocks {
            let from = block.data_off as usize;
            let to = from + block.comp_len as usize;
            let mut stage = Stage::over(Cursor::new(bytes[from..to].to_vec()), block).unwrap();
            let mut running = Running::new(stream.check);
            let mut left = block.uncomp_len;
            let mut buf = vec![0u8; 64 * 1024];
            while left > 0 {
                let want = (left as usize).min(buf.len());
                let n = stage.read(&mut buf[..want]).unwrap();
                assert!(n > 0, "block ended early");
                running.update(&buf[..n]);
                out.extend_from_slice(&buf[..n]);
                left -= n as u64;
            }
            if stream.check != Check::None {
                let at = block.check_off as usize;
                let stored = &bytes[at..at + stream.check.size() as usize];
                assert_eq!(running.finish(), stored, "block check");
            }
        }
        out
    }

    #[test]
    fn crc64_matches_the_known_vector() {
        let mut crc = Crc64::new();
        crc.update(b"123456789");
        assert_eq!(crc.finalize(), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    fn crc64_slicing_by_8_matches_bytewise_reference() {
        fn reference(data: &[u8]) -> u64 {
            let mut state = u64::MAX;
            for &byte in data {
                let idx = ((state ^ u64::from(byte)) & 0xFF) as usize;
                state = (state >> 8) ^ CRC64_TABLES[0][idx];
            }
            state ^ u64::MAX
        }

        let buf: Vec<u8> = (0..1024usize)
            .map(|i| ((i.wrapping_mul(131)) ^ (i >> 3)) as u8)
            .collect();

        for len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 1024] {
            let mut crc = Crc64::new();
            crc.update(&buf[..len]);
            assert_eq!(crc.finalize(), reference(&buf[..len]), "len={len}");
        }

        // Unaligned slices and split updates across arbitrary boundaries.
        for offset in 0..8 {
            let slice = &buf[offset..offset + 257];
            let mut single = Crc64::new();
            single.update(slice);
            assert_eq!(single.finalize(), reference(slice), "offset={offset}");

            let mut split = Crc64::new();
            let mut pos = 0;
            for step in [1, 3, 8, 5, 13, 16, 7, 64, 200] {
                if pos >= slice.len() {
                    break;
                }
                let end = (pos + step).min(slice.len());
                split.update(&slice[pos..end]);
                pos = end;
            }
            if pos < slice.len() {
                split.update(&slice[pos..]);
            }
            assert_eq!(split.finalize(), reference(slice), "split offset={offset}");
        }
    }

    #[test]
    fn one_block_passes_policy_but_still_cannot_free_anything() {
        let xz = parse("t1");
        assert!(xz.streams[0].blocks.len() < 2);
        policy(&xz).unwrap();
    }

    #[test]
    fn several_blocks_pass_policy() {
        policy(&parse("multi")).unwrap();
    }

    #[test]
    fn concatenated_streams_are_refused() {
        let err = policy(&parse("multistream")).unwrap_err();
        assert!(
            err.to_string().contains("one after another"),
            "got: {err:#}"
        );
    }

    #[test]
    fn sha256_checks_are_refused() {
        let err = policy(&parse("sha256")).unwrap_err();
        assert!(err.to_string().contains("SHA-256"), "got: {err:#}");
    }

    #[test]
    fn an_unchecked_stream_passes_policy_because_it_extracts_while_kept() {
        let xz = parse("nocheck");
        assert_eq!(xz.streams[0].check, Check::None);
        policy(&xz).unwrap();
    }

    /// Same payload through every single-block shape: the LZMA2 reader and
    /// the container's check must reproduce what the real xz CLI wrote.
    #[test]
    fn real_archives_decode_through_their_block_chains() {
        let plain = decode("t1");
        assert_eq!(plain.len(), 8192);
        for name in ["multi", "crc32", "nocheck"] {
            assert_eq!(decode(name), plain, "{name} decoded differently");
        }
        // BCJ and Delta were made from another payload; both filters must
        // reproduce it, and it is the one that starts like an executable.
        let filtered = decode("bcj");
        assert_eq!(filtered.len(), 8192);
        assert_eq!(decode("delta"), filtered, "delta decoded differently");
        assert!(filtered.starts_with(b"MZ"));
    }

    #[test]
    fn uneven_blocks_decode_to_the_whole_payload() {
        let out = decode("uneven");
        assert_eq!(out.len(), 29_491_200);
        assert!(out.iter().enumerate().all(|(i, b)| *b == (i % 256) as u8));
    }

    #[test]
    fn parallel_xz_feed_matches_serial_and_handles_oversized_fallback() {
        let bytes = fixture("multi");
        let xz = Xz::parse(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap();
        let stream = &xz.streams[0];
        assert!(stream.blocks.len() > 1);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi.tar.xz");
        std::fs::write(&path, bytes).unwrap();
        let storage = Arc::new(Storage::open(&path, false).unwrap());

        let read_feed = |threads: usize, max_block_bytes: usize| -> Vec<u8> {
            let mut feed = XzFeed::new(
                Arc::clone(&storage),
                stream.check,
                stream.blocks.clone(),
                0,
                threads,
                max_block_bytes,
            );
            let mut out = Vec::new();
            let mut buf = vec![0u8; 1024];
            loop {
                let n = Feed::fill(&mut feed, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        };

        let serial = read_feed(1, crate::archive::parallel::DEFAULT_MAX_BLOCK_BYTES);
        let parallel = read_feed(4, crate::archive::parallel::DEFAULT_MAX_BLOCK_BYTES);
        // Tiny max_block_bytes forces DecodedXz::StreamSerial fallback for every block.
        let fallback = read_feed(4, 16);
        assert_eq!(serial, parallel);
        assert_eq!(serial, fallback);
    }

    #[test]
    fn parallel_xz_feed_reports_corrupt_block() {
        let mut bytes = fixture("multi").to_vec();
        let xz = Xz::parse(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap();
        let stream = &xz.streams[0];
        let last = stream.blocks.last().unwrap();
        // Flip a bit in the last block's checksum so parallel prefetch hits an error.
        bytes[last.check_off as usize] ^= 0xff;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.tar.xz");
        std::fs::write(&path, &bytes).unwrap();
        let storage = Arc::new(Storage::open(&path, false).unwrap());
        let mut feed = XzFeed::new(
            storage,
            stream.check,
            stream.blocks.clone(),
            0,
            4,
            crate::archive::parallel::DEFAULT_MAX_BLOCK_BYTES,
        );
        let mut buf = vec![0u8; 4096];
        let mut err = None;
        loop {
            match Feed::fill(&mut feed, &mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        let err = err.expect("corrupt block should fail");
        assert!(format!("{err:#}").contains("fails its"), "{err:#}");
    }

    #[test]
    fn xz_block_cap_allows_24mib_blocks_and_skips_spawn_when_all_oversized() {
        // Default `xz -T0` writes 24 MiB blocks, so the `.tar.xz` cap must
        // allow them without falling back to serial decoding.
        const { assert!(XZ_MAX_BLOCK_BYTES >= 24 * 1024 * 1024) };
        assert_eq!(XZ_MAX_BLOCK_BYTES, 64 * 1024 * 1024);

        let bytes = fixture("multi");
        let xz = Xz::parse(&mut Cursor::new(bytes), bytes.len() as u64).unwrap();
        let stream = &xz.streams[0];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi.tar.xz");
        std::fs::write(&path, bytes).unwrap();
        let storage = Arc::new(Storage::open(&path, false).unwrap());

        // When every remaining block exceeds max_block_bytes, XzFeed skips
        // spawning Prefetch workers and decodes identically via serial path.
        let feed_all_oversized = XzFeed::new(
            storage.clone(),
            stream.check,
            stream.blocks.clone(),
            0,
            4,
            1,
        );
        assert!(
            feed_all_oversized.prefetch.is_none(),
            "all-oversized stream should not spawn prefetch workers"
        );

        // With XZ_MAX_BLOCK_BYTES, multi-block archive uses Prefetch.
        let feed_parallel = XzFeed::new(
            storage,
            stream.check,
            stream.blocks.clone(),
            0,
            4,
            XZ_MAX_BLOCK_BYTES,
        );
        assert!(
            feed_parallel.prefetch.is_some(),
            "multi-block stream within XZ_MAX_BLOCK_BYTES should spawn prefetch"
        );
    }
}
