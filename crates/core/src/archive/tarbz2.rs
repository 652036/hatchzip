//! Bzip2 blocks feed the shared tar parser. Boundaries are accepted only
//! after a synthetic one-block stream decodes and verifies its CRC.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result, anyhow, bail};

use super::parallel::{self, Prefetch};
use super::storage::{Reader, Storage};
use super::targz::{BUF, CodecKind, Event, Feed, Profile, StreamPoint, TarAt, TarStream};
use super::{Format, Item, Kind, Opened, Sink, SolidStream, SolidWalker, Unit, Worker};
use crate::journal::Resume;

pub const NAME: &str = "tar.bz2";
const BLOCK: u64 = 0x3141_5926_5359;
const END: u64 = 0x1772_4538_5090;
const MASK: u64 = (1 << 48) - 1;

static MAGIC_PAIRS: [u64; 1024] = magic_pairs();

const fn magic_pairs() -> [u64; 1024] {
    let mut table = [0; 1024];
    let magics = [BLOCK, END];
    let mut i = 0;
    while i < magics.len() {
        // Across all eight alignments, a whole-byte pair can start at
        // any of the first 33 bits of a magic.
        let mut shift = 0;
        while shift <= 32 {
            let pair = ((magics[i] >> shift) & 0xffff) as usize;
            table[pair / 64] |= 1 << (pair % 64);
            shift += 1;
        }
        i += 1;
    }
    table
}

/// Trial decodes allowed per block before it is refused as damaged.
const MAX_CANDIDATES: u32 = 64;

const NO_STREAM: &str = "the file does not start with a bzip2 stream; the archive is damaged and was not changed. Download it again";

fn find_magic(bytes: &[u8], base: u64, from_bit: u64) -> Option<(u64, u64)> {
    let base_bit = base.checked_mul(8)?;
    let mut next = from_bit.max(base_bit);
    if bytes.len() < 6 {
        return None;
    }
    let last = base
        .checked_add(bytes.len() as u64)?
        .checked_mul(8)?
        .checked_sub(48)?;
    if next > last {
        return None;
    }
    let mut pair = (next.div_ceil(16).checked_mul(2)?.checked_sub(base)?) as usize;
    while pair + 1 < bytes.len() {
        let value = usize::from(u16::from_be_bytes([bytes[pair], bytes[pair + 1]]));
        if MAGIC_PAIRS[value / 64] & (1 << (value % 64)) != 0 {
            let bit = base.checked_add(pair as u64)?.checked_mul(8)?;
            // Five whole bytes guarantee an even-offset pair in every magic.
            // Its first such pair tests its start before any later match;
            // the cursor prevents overlapping pairs from testing starts twice.
            next = next.max(bit.saturating_sub(32));
            let stop = bit.min(last);
            while next <= stop {
                let candidate = next;
                next += 1;
                let byte = (candidate / 8 - base) as usize;
                let mut word = [0; 8];
                word[1..7].copy_from_slice(&bytes[byte..byte + 6]);
                word[7] = bytes.get(byte + 6).copied().unwrap_or(0);
                let magic = (u64::from_be_bytes(word) >> (8 - candidate % 8)) & MASK;
                if magic == BLOCK || magic == END {
                    return Some((candidate, magic));
                }
            }
        }
        pair += 2;
    }
    None
}

#[derive(Clone, Debug)]
struct VerifiedBlock {
    start_bit: u64,
    end_bit: u64,
    level: u8,
    crc: u32,
    next_point: BzPoint,
}

pub struct Solid {
    storage: Arc<Storage>,
    /// The point the scan began at: a resumed run's, or the start.
    from: Option<Resume>,
    profile: Profile,
    /// Verified block boundaries discovered during `open`, reused by
    /// `Run::stream_solid` and `TarBz2Worker` to decode directly in parallel
    /// without repeating `find_magic` scanning.
    blocks: Arc<OnceLock<Vec<VerifiedBlock>>>,
}

impl Solid {
    /// Decodes from `from`, or from the start of the archive.
    pub fn walk(&self, from: Option<&Resume>) -> Result<Walker> {
        self.walk_with_threads(from, 1)
    }

    /// Decodes from `from`, or from the start of the archive, using up to
    /// `threads` worker threads.
    pub fn walk_with_threads(&self, from: Option<&Resume>, threads: usize) -> Result<Walker> {
        let same_start = match (&self.from, from) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.bit == b.bit
                    && a.crc == b.crc
                    && match (a.stream.as_deref(), b.stream.as_deref()) {
                        (Some(sa), Some(sb)) => {
                            sa.kind == sb.kind
                                && sa.level == sb.level
                                && sa.combined_crc == sb.combined_crc
                                && sa.member_start == sb.member_start
                                && sa.tar_pos == sb.tar_pos
                        }
                        (None, None) => true,
                        _ => false,
                    }
            }
            _ => false,
        };
        let cached = same_start.then(|| self.blocks.get().cloned()).flatten();
        let record = (same_start && cached.is_none()).then(|| Arc::clone(&self.blocks));
        Walker::new_with_threads(&self.storage, from, threads, cached, record)
    }
}

/// Walks the archive from `from`, or from its start, listing what is left
/// and measuring it. Damage anywhere is found here, before anything is
/// touched.
pub struct Walker {
    inner: TarStream<BzFeed>,
}

enum BzFeed {
    Scan(Box<Bzip2<Reader>>),
    Cached(CachedBzip2),
}

impl Feed for BzFeed {
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            BzFeed::Scan(bz) => bz.read(buf),
            BzFeed::Cached(c) => c.read(buf),
        }
    }

    fn restartable(&self) -> bool {
        match self {
            BzFeed::Scan(bz) => bz.restart_point().is_some(),
            BzFeed::Cached(c) => c.restart_point().is_some(),
        }
    }

    fn point(&self, tar_pos: u64, at: TarAt, written: u64) -> Result<Resume> {
        let p = match self {
            BzFeed::Scan(bz) => bz.restart_point(),
            BzFeed::Cached(c) => c.restart_point(),
        }
        .ok_or_else(|| anyhow!("the bzip2 stream cannot be resumed here"))?;
        Ok(Resume {
            unit: 0,
            written,
            bit: p.bit,
            crc: 0,
            stream: Some(Box::new(StreamPoint {
                kind: CodecKind::Bzip2,
                member_start: p.stream_start,
                member_crc: 0,
                member_len: 0,
                level: Some(p.level),
                combined_crc: Some(p.crc),
                window: Vec::new(),
                block: 0,
                tar_pos,
                at,
            })),
        })
    }

    fn point_byte(&self) -> Option<u64> {
        match self {
            BzFeed::Scan(bz) => bz.restart_point().map(|p| p.bit / 8),
            BzFeed::Cached(c) => c.restart_point().map(|p| p.bit / 8),
        }
    }
}

struct CachedBzip2 {
    storage: Arc<Storage>,
    blocks: Vec<VerifiedBlock>,
    index: usize,
    point: BzPoint,
    prefetch: Option<Prefetch<Vec<u8>>>,
    raw_scratch: Vec<u8>,
    decode_scratch: Vec<u8>,
    output: Vec<u8>,
    pos: usize,
    done: bool,
}

impl CachedBzip2 {
    fn new(
        storage: Arc<Storage>,
        blocks: Vec<VerifiedBlock>,
        start_point: BzPoint,
        threads: usize,
    ) -> Self {
        let done = blocks.is_empty();
        let prefetch = if threads > 1 && blocks.len() > 1 {
            let p_storage = Arc::clone(&storage);
            let p_blocks = Arc::new(blocks.clone());
            Some(Prefetch::spawn(
                blocks.len(),
                threads,
                parallel::DEFAULT_BYTE_BUDGET,
                || (Vec::<u8>::new(), Vec::<u8>::new()),
                move |idx, (raw_buf, scratch)| {
                    decode_verified_block(&p_storage, &p_blocks[idx], raw_buf, scratch)
                },
                Vec::len,
            ))
        } else {
            None
        };
        Self {
            storage,
            blocks,
            index: 0,
            point: start_point,
            prefetch,
            raw_scratch: Vec::new(),
            decode_scratch: Vec::new(),
            output: Vec::new(),
            pos: 0,
            done,
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos == self.output.len() {
            if self.done {
                return Ok(0);
            }
            if self.index >= self.blocks.len() {
                self.done = true;
                return Ok(0);
            }
            let decoded = if let Some(prefetch) = self.prefetch.as_mut() {
                match prefetch.recv(Vec::len) {
                    Some(res) => res?,
                    None => {
                        self.done = true;
                        return Ok(0);
                    }
                }
            } else {
                decode_verified_block(
                    &self.storage,
                    &self.blocks[self.index],
                    &mut self.raw_scratch,
                    &mut self.decode_scratch,
                )?
            };
            self.point = self.blocks[self.index].next_point.clone();
            self.index += 1;
            self.output = decoded;
            self.pos = 0;
            if self.output.is_empty() && self.index >= self.blocks.len() {
                self.done = true;
                return Ok(0);
            }
        }
        let n = buf.len().min(self.output.len() - self.pos);
        buf[..n].copy_from_slice(&self.output[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn restart_point(&self) -> Option<BzPoint> {
        (!self.done && self.pos == self.output.len()).then(|| self.point.clone())
    }
}

fn decode_verified_block(
    storage: &Storage,
    b: &VerifiedBlock,
    raw_buf: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let start_byte = b.start_bit / 8;
    let end_byte = b.end_bit.div_ceil(8);
    let byte_len = (end_byte - start_byte) as usize;
    raw_buf.resize(byte_len, 0);
    let mut r = storage.reader(None);
    r.seek(SeekFrom::Start(start_byte))
        .context("seeking to cached bzip2 block")?;
    r.read_exact(raw_buf)
        .context("reading cached bzip2 block")?;
    let mut out = Vec::new();
    decode_block_with_scratch(
        raw_buf,
        (b.start_bit % 8) as usize,
        (b.end_bit - b.start_bit) as usize,
        b.level,
        b.crc,
        scratch,
        &mut out,
    )
    .ok_or_else(|| {
        anyhow!(
            "the bzip2 block at bit {} failed to decode; the archive is damaged",
            b.start_bit
        )
    })?;
    Ok(out)
}

impl Walker {
    fn new_with_threads(
        storage: &Arc<Storage>,
        from: Option<&Resume>,
        threads: usize,
        cached: Option<Vec<VerifiedBlock>>,
        record: Option<Arc<OnceLock<Vec<VerifiedBlock>>>>,
    ) -> Result<Self> {
        let start_point = match from {
            None => BzPoint::start(),
            Some(r) => {
                let s = r.stream.as_ref().ok_or_else(|| {
                    anyhow!("the journal's resume point does not belong to a compressed tar")
                })?;
                if s.kind != CodecKind::Bzip2 {
                    bail!(
                        "the journal's resume point belongs to {}, not this archive's \
                         compressed stream",
                        match s.kind {
                            CodecKind::Gzip => "a gzip member of",
                            CodecKind::Xz => "an xz block of",
                            CodecKind::Bzip2 => "a bzip2 block of",
                            CodecKind::Zstd => "a zstd frame of",
                        }
                    );
                }
                if !matches!(s.at, TarAt::File { .. }) && r.written != 0 {
                    bail!(
                        "the journal's resume point claims a file is open where none is; the archive will not be modified"
                    );
                }
                BzPoint {
                    bit: r.bit,
                    stream_start: s.member_start,
                    crc: s.combined_crc.ok_or_else(|| anyhow!("the journal lacks the bzip2 combined CRC; restore the original journal before resuming"))?,
                    level: s.level.ok_or_else(|| anyhow!("the journal lacks the bzip2 level; restore the original journal before resuming"))?,
                }
            }
        };
        let feed = if let Some(blocks) = cached {
            BzFeed::Cached(CachedBzip2::new(
                Arc::clone(storage),
                blocks,
                start_point,
                threads,
            ))
        } else {
            let reader = storage.reader(None);
            let end = storage.original_len();
            let mut bz = Bzip2::new_with_threads(reader, end, &start_point, threads)?;
            if let Some(slot) = record {
                bz.record_blocks(slot);
            }
            BzFeed::Scan(Box::new(bz))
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

/// Walks the archive from `from`, or from its start, listing what is left
/// and measuring it. Damage anywhere is found here, before anything is
/// touched.
pub fn open(storage: &Arc<Storage>, from: Option<&Resume>) -> Result<Opened> {
    let mut solid = Solid {
        storage: storage.clone(),
        from: from.cloned(),
        profile: Profile::default(),
        blocks: Arc::new(OnceLock::new()),
    };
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
    let (items, profile) = super::scan(&solid, from, remaining)
        .map_err(|e| anyhow::Error::new(super::Damaged(e)))
        .with_context(|| format!("checking {name} (nothing was changed)"))?;
    solid.profile = profile;
    Ok(Opened {
        name: NAME,
        format: Box::new(TarBz2 { solid }),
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

struct TarBz2 {
    solid: Solid,
}

impl Format for TarBz2 {
    fn worker(&self, threads: u32) -> Result<Box<dyn Worker + '_>> {
        Ok(Box::new(TarBz2Worker {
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

/// Decodes the whole stream in one go, for `test` and `--verify-first`. The
/// extraction itself goes through the engine's streaming path instead.
struct TarBz2Worker<'a> {
    solid: &'a Solid,
    threads: usize,
}

impl Worker for TarBz2Worker<'_> {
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

impl Feed for Bzip2 {
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.read(buf)
    }
    fn restartable(&self) -> bool {
        self.restart_point().is_some()
    }
    fn point(&self, tar_pos: u64, at: TarAt, written: u64) -> Result<Resume> {
        let p = self
            .restart_point()
            .ok_or_else(|| anyhow!("the bzip2 stream cannot be resumed here"))?;
        Ok(Resume {
            unit: 0,
            written,
            bit: p.bit,
            crc: 0,
            stream: Some(Box::new(StreamPoint {
                kind: CodecKind::Bzip2,
                member_start: p.stream_start,
                member_crc: 0,
                member_len: 0,
                level: Some(p.level),
                combined_crc: Some(p.crc),
                window: Vec::new(),
                block: 0,
                tar_pos,
                at,
            })),
        })
    }
    fn point_byte(&self) -> Option<u64> {
        self.restart_point().map(|p| p.bit / 8)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct BzPoint {
    pub(crate) bit: u64,
    pub(crate) stream_start: bool,
    pub(crate) level: u8,
    pub(crate) crc: u32,
}

impl BzPoint {
    pub(crate) fn start() -> Self {
        Self {
            bit: 0,
            stream_start: true,
            level: 9,
            crc: 0,
        }
    }
}

struct CandidateJob {
    id: u64,
    generation: u64,
    raw: Vec<u8>,
    shift: usize,
    bits: usize,
    level: u8,
    crc: u32,
}

struct PendingCandidate {
    id: u64,
    start_bit: u64,
    end_bit: u64,
    magic: u64,
    level: u8,
    crc: u32,
}

struct PoolState {
    queue: VecDeque<CandidateJob>,
    results: BTreeMap<u64, Option<Vec<u8>>>,
    generation: u64,
    cancelled: bool,
}

struct PoolInner {
    state: Mutex<PoolState>,
    work_cv: Condvar,
    ready_cv: Condvar,
}

/// Persistent worker pool for speculative bzip2 candidate decoding during
/// initial `open` scans. Each worker reuses its synthetic stream scratch
/// buffer across blocks.
struct CandidatePool {
    inner: Arc<PoolInner>,
    handles: Vec<JoinHandle<()>>,
    max_in_flight: usize,
    next_id: u64,
}

impl CandidatePool {
    fn new(threads: usize) -> Self {
        let workers = threads.max(1);
        let inner = Arc::new(PoolInner {
            state: Mutex::new(PoolState {
                queue: VecDeque::new(),
                results: BTreeMap::new(),
                generation: 0,
                cancelled: false,
            }),
            work_cv: Condvar::new(),
            ready_cv: Condvar::new(),
        });
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let inner = Arc::clone(&inner);
            handles.push(thread::spawn(move || {
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut scratch = Vec::new();
                    loop {
                        let job = {
                            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if st.cancelled {
                                    return;
                                }
                                if let Some(job) = st.queue.pop_front() {
                                    break job;
                                }
                                st = inner.work_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        let mut out = Vec::new();
                        let decoded = decode_block_with_scratch(
                            &job.raw,
                            job.shift,
                            job.bits,
                            job.level,
                            job.crc,
                            &mut scratch,
                            &mut out,
                        )
                        .map(|()| out);
                        let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.cancelled {
                            return;
                        }
                        if job.generation == st.generation {
                            st.results.insert(job.id, decoded);
                            inner.ready_cv.notify_one();
                        }
                    }
                }));
                if run.is_err() {
                    let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.cancelled = true;
                    st.queue.clear();
                    st.results.clear();
                    inner.work_cv.notify_all();
                    inner.ready_cv.notify_all();
                }
            }));
        }
        Self {
            inner,
            handles,
            max_in_flight: (workers * 2).max(2),
            next_id: 0,
        }
    }

    fn submit(&mut self, raw: Vec<u8>, shift: usize, bits: usize, level: u8, crc: u32) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.cancelled {
            return id;
        }
        let generation = st.generation;
        st.queue.push_back(CandidateJob {
            id,
            generation,
            raw,
            shift,
            bits,
            level,
            crc,
        });
        self.inner.work_cv.notify_one();
        id
    }

    fn take_result(&mut self, id: u64) -> Option<Vec<u8>> {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(res) = st.results.remove(&id) {
                return res;
            }
            if st.cancelled {
                return None;
            }
            st = self
                .inner
                .ready_cv
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn reset(&mut self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.wrapping_add(1);
        st.queue.clear();
        st.results.clear();
    }
}

impl Drop for CandidatePool {
    fn drop(&mut self) {
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.cancelled = true;
            st.queue.clear();
            st.results.clear();
            self.inner.work_cv.notify_all();
            self.inner.ready_cv.notify_all();
        }
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Each candidate boundary is tried as the end of a synthetic one-block
/// stream. Only a successful decode, including its CRC, accepts it.
pub(crate) struct Bzip2<R = Reader> {
    input: Bits<R>,
    point: BzPoint,
    scratch: Vec<u8>,
    output: Vec<u8>,
    pos: usize,
    done: bool,
    pool: Option<CandidatePool>,
    in_flight: VecDeque<PendingCandidate>,
    scan_bit: u64,
    scan_paused: bool,
    recorded: Vec<VerifiedBlock>,
    record_slot: Option<Arc<OnceLock<Vec<VerifiedBlock>>>>,
}

impl<R: Read + Seek> Bzip2<R> {
    pub(crate) fn new(reader: R, end: u64, at: &BzPoint) -> Result<Self> {
        Self::new_with_threads(reader, end, at, 1)
    }

    pub(crate) fn new_with_threads(
        reader: R,
        end: u64,
        at: &BzPoint,
        threads: usize,
    ) -> Result<Self> {
        let end_bit = end.checked_mul(8).ok_or_else(|| {
            anyhow!("the archive length overflows bzip2 bit indexing; the archive was not changed")
        })?;
        if at.bit > end_bit
            || !(1..=9).contains(&at.level)
            || (at.stream_start && !at.bit.is_multiple_of(8))
            || (at.stream_start && at.crc != 0)
        {
            bail!(
                "the journal's bzip2 resume point is inconsistent; the archive was not changed. Restore the original journal before resuming"
            );
        }
        Ok(Self {
            input: Bits::new(reader, end, at.bit)?,
            point: at.clone(),
            scratch: Vec::new(),
            output: Vec::new(),
            pos: 0,
            done: false,
            pool: (threads > 1).then(|| CandidatePool::new(threads)),
            in_flight: VecDeque::new(),
            scan_bit: at.bit,
            scan_paused: at.stream_start,
            recorded: Vec::new(),
            record_slot: None,
        })
    }

    fn record_blocks(&mut self, slot: Arc<OnceLock<Vec<VerifiedBlock>>>) {
        self.record_slot = Some(slot);
    }

    fn finish_recording(&mut self) {
        if let Some(slot) = self.record_slot.take() {
            let _ = slot.set(std::mem::take(&mut self.recorded));
        }
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos == self.output.len() {
            if self.done {
                return Ok(0);
            }
            self.block()?;
        }
        let n = buf.len().min(self.output.len() - self.pos);
        buf[..n].copy_from_slice(&self.output[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    pub(crate) fn restart_point(&self) -> Option<BzPoint> {
        (!self.done && self.pos == self.output.len()).then(|| self.point.clone())
    }

    fn header(&mut self) -> Result<bool> {
        // The end of the file or zero padding only ends an archive after a
        // stream, or an empty or zeroed file would pass as an empty archive.
        let none_yet = self.input.bit == 0;
        if self.input.bit == self.input.end_bit {
            if none_yet {
                bail!(NO_STREAM);
            }
            return Ok(false);
        }
        let at = self.input.bit / 8;
        // Nothing before a stream header is needed again, and concatenated
        // empty streams would otherwise pile up in the buffer.
        self.input.discard_before(at);
        let first = self.input.take(8)?;
        if first == 0 {
            if none_yet {
                bail!(NO_STREAM);
            }
            // Check zero padding a chunk at a time and drop each one, so a
            // long padded tail costs no more memory than one chunk.
            while self.input.bit < self.input.end_bit {
                let byte = self.input.bit / 8;
                self.input.ensure(byte)?;
                self.input.discard_before(byte);
                self.input.bit = self
                    .input
                    .base
                    .checked_add(self.input.available() as u64)
                    .and_then(|b| b.checked_mul(8))
                    .ok_or_else(|| {
                        anyhow!("the bzip2 stream offset overflows; the archive was not changed")
                    })?;
                if self.input.slice().iter().any(|&b| b != 0) {
                    bail!(
                        "unexpected data follows the compressed data at byte {at}; the archive is damaged and was not changed. Download it again"
                    );
                }
            }
            return Ok(false);
        }
        if first != u64::from(b'B') || self.input.take(16)? != 0x5a68 {
            if none_yet {
                bail!(NO_STREAM);
            }
            bail!(
                "unexpected data follows the compressed data at byte {at}; the archive is damaged and was not changed. Download it again"
            );
        }
        let level = self.input.take(8)? as u8;
        if !(b'1'..=b'9').contains(&level) {
            bail!(
                "the bzip2 stream at byte {at} has an invalid level; the archive is damaged and was not changed. Download it again"
            );
        }
        self.point.level = level - b'0';
        self.point.crc = 0;
        self.point.stream_start = false;
        self.point.bit = self.input.bit;
        self.scan_bit = self.point.bit;
        self.scan_paused = false;
        Ok(true)
    }

    fn trailer(&mut self) -> Result<()> {
        if self.input.take(32)? as u32 != self.point.crc {
            bail!(
                "the bzip2 stream is damaged (combined CRC mismatch); the archive is damaged and was not changed. Download it again"
            );
        }
        let pad = (8 - self.input.bit % 8) % 8;
        if self.input.take(pad as usize)? != 0 {
            bail!(
                "the bzip2 stream has nonzero padding; the archive is damaged and was not changed. Download it again"
            );
        }
        self.point.bit = self.input.bit;
        self.point.stream_start = true;
        self.point.crc = 0;
        self.scan_bit = self.point.bit;
        self.scan_paused = true;
        Ok(())
    }

    /// Scans ahead in `self.input` without disturbing `self.point`, submitting
    /// candidate block spans to `self.pool` so workers decode them in parallel.
    fn fill_speculative(&mut self) {
        let Some(max_in_flight) = self.pool.as_ref().map(|p| p.max_in_flight) else {
            return;
        };
        while !self.scan_paused && self.in_flight.len() < max_in_flight {
            let start = self.scan_bit;
            // Need at least 80 bits (48-bit magic + 32-bit CRC) at `start`.
            let crc_end_byte = (start + 80).div_ceil(8);
            if crc_end_byte > self.input.end {
                self.scan_paused = true;
                break;
            }
            if self.input.ensure(crc_end_byte - 1).is_err() {
                self.scan_paused = true;
                break;
            }
            let Some(magic_hdr) = self.input.peek_bits(start, 48) else {
                self.scan_paused = true;
                break;
            };
            if magic_hdr != BLOCK {
                self.scan_paused = true;
                break;
            }
            let Some(crc) = self.input.peek_bits(start + 48, 32) else {
                self.scan_paused = true;
                break;
            };
            let crc = crc as u32;
            let limit = start / 8 + u64::from(self.point.level) * 400_000 + 65_536;
            let mut next = start + 80;
            let mut byte = next / 8;
            let found = loop {
                if byte >= self.input.end || byte > limit {
                    break None;
                }
                if self.input.ensure(byte).is_err() {
                    break None;
                }
                let stop = self.input.base + self.input.available() as u64;
                let scan_stop = stop.min(limit);
                if let Some(m) = find_magic(
                    &self.input.slice()[..(scan_stop - self.input.base) as usize],
                    self.input.base,
                    next,
                ) {
                    break Some(m);
                }
                byte = stop;
                if byte > limit || byte >= self.input.end {
                    break None;
                }
                next = next.max(stop * 8 - 47);
            };
            let Some((candidate, end_magic)) = found else {
                self.scan_paused = true;
                break;
            };
            let start_byte = (start / 8 - self.input.base) as usize;
            let end_byte = (candidate.div_ceil(8) - self.input.base) as usize;
            let raw = self.input.slice()[start_byte..end_byte].to_vec();
            let id = self.pool.as_mut().expect("pool present").submit(
                raw,
                (start % 8) as usize,
                (candidate - start) as usize,
                self.point.level,
                crc,
            );
            self.in_flight.push_back(PendingCandidate {
                id,
                start_bit: start,
                end_bit: candidate,
                magic: end_magic,
                level: self.point.level,
                crc,
            });
            if end_magic == BLOCK {
                self.scan_bit = candidate;
            } else {
                self.scan_paused = true;
            }
        }
    }

    fn block(&mut self) -> Result<()> {
        self.output.clear();
        self.pos = 0;
        if self.point.stream_start && !self.header()? {
            self.done = true;
            self.finish_recording();
            return Ok(());
        }

        if self.pool.is_some() {
            self.fill_speculative();
            if let Some(cand) = self.in_flight.pop_front() {
                let decoded = self
                    .pool
                    .as_mut()
                    .expect("pool present")
                    .take_result(cand.id);
                if let Some(data) = decoded {
                    self.output = data;
                    self.point.crc = self.point.crc.rotate_left(1) ^ cand.crc;
                    self.input.bit = cand.end_bit;
                    self.point.bit = cand.end_bit;
                    if cand.magic == END {
                        self.input.take(48)?;
                        self.trailer()?;
                    }
                    self.input.discard_before(self.point.bit / 8);
                    if self.record_slot.is_some() {
                        self.recorded.push(VerifiedBlock {
                            start_bit: cand.start_bit,
                            end_bit: cand.end_bit,
                            level: cand.level,
                            crc: cand.crc,
                            next_point: self.point.clone(),
                        });
                    }
                    // Keep workers fed while the consumer drains `self.output`.
                    self.fill_speculative();
                    return Ok(());
                }
                // False signature or damaged block: drop speculative work after
                // this block and run the exact serial recovery path from `self.point.bit`.
                self.in_flight.clear();
                if let Some(pool) = self.pool.as_mut() {
                    pool.reset();
                }
                self.input.bit = self.point.bit;
                let res = self.block_serial();
                self.scan_bit = self.point.bit;
                self.scan_paused = self.point.stream_start;
                return res;
            }
        }

        self.block_serial()
    }

    fn block_serial(&mut self) -> Result<()> {
        match self.input.take(48)? {
            END => return self.trailer(),
            BLOCK => {}
            _ => bail!(
                "the bzip2 block at bit {} has a damaged header; the archive is damaged and was not changed. Download it again",
                self.point.bit
            ),
        }
        let crc = self.input.take(32)? as u32;
        let start = self.point.bit;
        let level = self.point.level;
        // Keep the source bytes intact. A candidate is aligned only once,
        // when the decoder can prove that the preceding block ends there.
        self.input.discard_before(start / 8);
        let mut byte = self.input.bit / 8;
        let mut next = start + 80;
        // At most 20 bits per symbol, plus room for the tables and selectors,
        // covers every block a real compressor writes. The format itself has
        // no such bound (table code lengths can be padded with deltas that
        // cancel out), but without one a damaged archive would be buffered
        // whole while looking for a boundary.
        let limit = start / 8 + u64::from(level) * 400_000 + 65_536;
        // A false signature turns up about once in 2^47 bits, so a block with
        // many was planted to make every one of them a trial decode.
        let mut tries = 0;
        loop {
            self.input.ensure(byte)?;
            let stop = self.input.base + self.input.available() as u64;
            // A candidate must finish before the byte that trips the limit.
            let scan_stop = stop.min(limit);
            while let Some((candidate, magic)) = find_magic(
                &self.input.slice()[..(scan_stop - self.input.base) as usize],
                self.input.base,
                next,
            ) {
                next = candidate + 1;
                tries += 1;
                if tries > MAX_CANDIDATES {
                    bail!(
                        "the bzip2 block at bit {start} holds more than {MAX_CANDIDATES} false block signatures; the archive is damaged and was not changed. Download it again"
                    );
                }
                let offset = (start / 8 - self.input.base) as usize;
                if decode_block_with_scratch(
                    &self.input.slice()[offset..],
                    (start % 8) as usize,
                    (candidate - start) as usize,
                    level,
                    crc,
                    &mut self.scratch,
                    &mut self.output,
                )
                .is_some()
                {
                    self.point.crc = self.point.crc.rotate_left(1) ^ crc;
                    self.input.bit = candidate;
                    self.point.bit = candidate;
                    if magic == END {
                        self.input.take(48)?;
                        self.trailer()?;
                    }
                    if self.record_slot.is_some() {
                        self.recorded.push(VerifiedBlock {
                            start_bit: start,
                            end_bit: candidate,
                            level,
                            crc,
                            next_point: self.point.clone(),
                        });
                    }
                    return Ok(());
                }
            }
            byte = stop;
            if byte > limit {
                bail!(
                    "the bzip2 block is damaged, or larger than any bzip2 compressor writes (no CRC-checked boundary); the archive was not changed. Download it again, or recompress it with bzip2"
                );
            }
            // A signature in the final 47 bits may finish in the next chunk.
            let tail = stop
                .checked_mul(8)
                .ok_or_else(|| {
                    anyhow!("the bzip2 stream offset overflows; the archive was not changed")
                })?
                .saturating_sub(47);
            next = next.max(tail);
        }
    }
}

/// Shift whole words rather than rebuilding a block bit by bit. The final
/// byte is masked because its unused bits belong to the following block.
/// The block is decoded into `out`, the decoder's own buffer, so a highly
/// compressible block is never held twice; `out` is left empty on failure.
fn decode_block_with_scratch(
    bytes: &[u8],
    shift: usize,
    bits: usize,
    level: u8,
    crc: u32,
    data: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    out.clear();
    let len = bits.div_ceil(8);
    let total = 4 + (bits + 80).div_ceil(8);
    data.clear();
    data.resize(total, 0);
    data[..4].copy_from_slice(&[b'B', b'Z', b'h', b'0' + level]);
    let dest = &mut data[4..4 + len];
    if shift == 0 {
        dest.copy_from_slice(&bytes[..len]);
    } else {
        let mut pos = 0;
        while pos + 8 <= len {
            let word = u64::from_be_bytes(bytes[pos..pos + 8].try_into().ok()?);
            let next = u64::from(bytes.get(pos + 8).copied().unwrap_or(0));
            dest[pos..pos + 8]
                .copy_from_slice(&((word << shift) | (next >> (8 - shift))).to_be_bytes());
            pos += 8;
        }
        while pos < len {
            dest[pos] =
                (bytes[pos] << shift) | (bytes.get(pos + 1).copied().unwrap_or(0) >> (8 - shift));
            pos += 1;
        }
    }
    if !bits.is_multiple_of(8) {
        *dest.last_mut()? &= 0xff << (8 - bits % 8);
    }
    let trailer = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
    let offset = bits / 8 + 4;
    let shift = bits % 8;
    for (i, byte) in trailer.into_iter().chain(crc.to_be_bytes()).enumerate() {
        data[offset + i] |= byte >> shift;
        if shift != 0 {
            data[offset + i + 1] |= byte << (8 - shift);
        }
    }
    let mut decoder = bzip2::read::BzDecoder::new(data.as_slice());
    // The level caps a block's size before its first RLE stage is undone,
    // not its output: that stage expands five encoded bytes to 259 bytes.
    let limit = u64::from(level) * 100_000 * 52;
    let read = (&mut decoder).take(limit + 1).read_to_end(out);
    if read.is_ok() && out.len() as u64 <= limit && decoder.total_in() == data.len() as u64 {
        Some(())
    } else {
        out.clear();
        None
    }
}

/// Large reads serve both header fields and the byte scanner. `base` never
/// precedes the durable point's byte, even when that point is unaligned.
/// Uses a cursor (`head`) to avoid shifting unread bytes on every block.
struct Bits<R> {
    reader: R,
    bytes: Vec<u8>,
    head: usize,
    base: u64,
    bit: u64,
    end: u64,
    end_bit: u64,
}

impl<R: Read + Seek> Bits<R> {
    fn new(mut reader: R, end: u64, bit: u64) -> Result<Self> {
        let end_bit = end.checked_mul(8).ok_or_else(|| {
            anyhow!("the archive length overflows bzip2 bit indexing; the archive was not changed")
        })?;
        reader
            .seek(SeekFrom::Start(bit / 8))
            .context("seeking to the bzip2 resume point")?;
        Ok(Self {
            reader,
            bytes: Vec::new(),
            head: 0,
            base: bit / 8,
            bit,
            end,
            end_bit,
        })
    }

    fn slice(&self) -> &[u8] {
        &self.bytes[self.head..]
    }

    fn available(&self) -> usize {
        self.bytes.len() - self.head
    }

    fn discard_before(&mut self, byte: u64) {
        let n = (byte - self.base) as usize;
        self.head += n;
        self.base = byte;
        if self.head == self.bytes.len() {
            self.bytes.clear();
            self.head = 0;
        } else if self.head >= (1 << 20) && self.head * 2 >= self.bytes.len() {
            self.bytes.copy_within(self.head.., 0);
            self.bytes.truncate(self.bytes.len() - self.head);
            self.head = 0;
        }
    }

    fn ensure(&mut self, byte: u64) -> Result<()> {
        while byte >= self.base + self.available() as u64 {
            let offset = self.base + self.available() as u64;
            let n = (self.end.saturating_sub(offset)).min(1 << 20) as usize;
            if n == 0 {
                bail!(
                    "the bzip2 data ends early or is damaged (no CRC-checked boundary); the archive was not changed. Download it again"
                );
            }
            if self.head > 0 && self.head == self.bytes.len() {
                self.bytes.clear();
                self.head = 0;
            }
            let start = self.bytes.len();
            self.bytes.resize(start + n, 0);
            self.reader
                .read_exact(&mut self.bytes[start..])
                .context("reading the bzip2 archive; check that all volumes are available")?;
        }
        Ok(())
    }

    fn peek_bits(&self, mut bit: u64, n: usize) -> Option<u64> {
        let end_byte = (bit + n as u64).div_ceil(8);
        if end_byte > self.base + self.available() as u64 || bit / 8 < self.base {
            return None;
        }
        let slice = self.slice();
        let mut value = 0u64;
        let mut left = n;
        while left > 0 {
            let byte = (bit / 8 - self.base) as usize;
            let skip = (bit % 8) as usize;
            let count = left.min(8 - skip);
            value = (value << count)
                | u64::from((slice[byte] >> (8 - skip - count)) & (0xff >> (8 - count)));
            bit += count as u64;
            left -= count;
        }
        Some(value)
    }

    fn take(&mut self, n: usize) -> Result<u64> {
        if n as u64 > self.end_bit.saturating_sub(self.bit) {
            bail!(
                "the bzip2 data ends early or is damaged (no CRC-checked boundary); the archive was not changed. Download it again"
            );
        }
        let mut value = 0;
        let mut left = n;
        while left > 0 {
            let byte = self.bit / 8;
            self.ensure(byte)?;
            let skip = (self.bit % 8) as usize;
            let count = left.min(8 - skip);
            value = (value << count)
                | u64::from(
                    (self.slice()[(byte - self.base) as usize] >> (8 - skip - count))
                        & (0xff >> (8 - count)),
                );
            self.bit += count as u64;
            left -= count;
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    fn naive_magic(bytes: &[u8], base: u64, from_bit: u64) -> Option<(u64, u64)> {
        let from = from_bit.max(base * 8);
        let mut rolling = 0;
        for bit in from..(base + bytes.len() as u64) * 8 {
            let byte = bytes[(bit / 8 - base) as usize];
            rolling = ((rolling << 1) | u64::from((byte >> (7 - bit % 8)) & 1)) & MASK;
            if bit - from >= 47 && (rolling == BLOCK || rolling == END) {
                return Some((bit + 1 - 48, rolling));
            }
        }
        None
    }

    fn plant(bytes: &mut [u8], at: usize, magic: u64) {
        for i in 0..48 {
            let bit = at + i;
            let mask = 1 << (7 - bit % 8);
            bytes[bit / 8] =
                (bytes[bit / 8] & !mask) | (((magic >> (47 - i)) as u8 & 1) << (7 - bit % 8));
        }
    }

    fn compare_searches(bytes: &[u8]) {
        for base in [0, 1, 4096, 4097] {
            for from in base * 8..=(base + bytes.len() as u64) * 8 + 8 {
                assert_eq!(
                    find_magic(bytes, base, from),
                    naive_magic(bytes, base, from),
                    "base {base}, from {from}, bytes {bytes:02x?}"
                );
            }
            let mut next = base * 8;
            let mut expected_from = next;
            for stop in 0..=bytes.len() {
                while let Some(found) = find_magic(&bytes[..stop], base, next) {
                    assert_eq!(Some(found), naive_magic(bytes, base, expected_from));
                    next = found.0 + 1;
                    expected_from = next;
                }
                next = next.max(((base + stop as u64) * 8).saturating_sub(47));
            }
            assert_eq!(naive_magic(bytes, base, expected_from), None);
        }
    }

    #[test]
    fn pair_search_matches_bit_by_bit_search() {
        let mut seed = 0x7138_b549_2ef0_6acdu64;
        let mut random = |len| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect()
        };
        for len in 0..=64 {
            compare_searches(&random(len));
        }
        for alignment in 0..8 {
            for first in [BLOCK, END] {
                for len in [6, 7, 16, 33] {
                    if alignment > len * 8 - 48 {
                        continue;
                    }
                    for at in [alignment, len * 8 - 48 - alignment] {
                        let mut bytes = random(len);
                        plant(&mut bytes, at, first);
                        compare_searches(&bytes);
                    }
                }
                for second in [BLOCK, END] {
                    for distance in [1, 7, 15, 16, 31, 32, 47, 48, 49, 55] {
                        let mut bytes = random(24);
                        plant(&mut bytes, alignment, first);
                        plant(&mut bytes, alignment + distance, second);
                        compare_searches(&bytes);
                    }
                }
            }
        }
    }

    struct Guard {
        data: Cursor<Vec<u8>>,
        first: u64,
    }

    impl Read for Guard {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(
                self.data.position() >= self.first,
                "read before the durable point"
            );
            self.data.read(buf)
        }
    }

    impl Seek for Guard {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.data.seek(pos)
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../cli/tests/fixtures/tarbz2")
                .join(name),
        )
        .unwrap()
    }

    fn decoder(bytes: &[u8], point: &BzPoint) -> Bzip2<Guard> {
        Bzip2::new(
            Guard {
                data: Cursor::new(bytes.to_vec()),
                first: point.bit / 8,
            },
            bytes.len() as u64,
            point,
        )
        .unwrap()
    }

    fn decode(bz: &mut Bzip2<Guard>, size: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = vec![0; size];
        loop {
            let n = bz.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn every_block_and_stream_start_resumes_without_reading_its_prefix() {
        for name in ["level1.tar.bz2", "level9.tar.bz2", "multi.tar.bz2"] {
            let bytes = fixture(name);
            let mut bz = decoder(&bytes, &BzPoint::start());
            let mut out = Vec::new();
            let mut points = Vec::new();
            let mut buf = [0; 7777];
            loop {
                let n = bz.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if let Some(p) = bz.restart_point() {
                    points.push((p, out.len()));
                }
            }
            assert!(points.iter().any(|(p, _)| !p.bit.is_multiple_of(8)));
            if name == "multi.tar.bz2" {
                assert!(points.iter().filter(|(p, _)| p.stream_start).count() > 1);
            }
            for (point, at) in points {
                for size in [1, 65536] {
                    let mut bz = decoder(&bytes, &point);
                    assert_eq!(
                        decode(&mut bz, size).unwrap(),
                        out[at..],
                        "{name}: {point:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn zero_padding_longer_than_a_chunk_is_accepted_and_anything_else_refused() {
        let bytes = fixture("level1.tar.bz2");
        let out = decode(&mut decoder(&bytes, &BzPoint::start()), 65536).unwrap();
        let mut padded = bytes.clone();
        padded.resize(bytes.len() + 3 * (1 << 20) + 5, 0);
        let mut bz = decoder(&padded, &BzPoint::start());
        assert_eq!(decode(&mut bz, 65536).unwrap(), out);
        assert!(bz.input.bytes.len() <= 1 << 20);
        *padded.last_mut().unwrap() = 1;
        let err = decode(&mut decoder(&padded, &BzPoint::start()), 65536).unwrap_err();
        assert!(format!("{err:#}").contains("unexpected data follows"));
    }

    #[test]
    fn a_block_decodes_to_far_more_than_its_level_size() {
        let zeros = vec![0; 4_000_000];
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(1));
        std::io::Write::write_all(&mut enc, &zeros).unwrap();
        let bytes = enc.finish().unwrap();
        let mut bz = decoder(&bytes, &BzPoint::start());
        let mut buf = vec![0; 1 << 20];
        bz.read(&mut buf).unwrap();
        assert!(bz.output.len() > 100_000 * 30, "{}", bz.output.len());
        assert_eq!(
            decode(&mut decoder(&bytes, &BzPoint::start()), 65536).unwrap(),
            zeros
        );
    }

    /// A block has no length, so one damaged block in a large archive fails
    /// its CRC at its real end and at every later boundary, and the scan
    /// runs on to the size limit. Hitting the limit is therefore damage in
    /// practice, not a valid block this build can't read.
    #[test]
    fn a_damaged_block_in_a_large_archive_reaches_the_size_limit() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let noise: Vec<u8> = (0..600_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(1));
        std::io::Write::write_all(&mut enc, &noise).unwrap();
        let mut bytes = enc.finish().unwrap();
        bytes[2000] ^= 0xff;
        let err = decode(&mut decoder(&bytes, &BzPoint::start()), 65536).unwrap_err();
        assert!(
            format!("{err:#}").contains("larger than any bzip2 compressor writes"),
            "{err:#}"
        );
    }

    #[test]
    fn a_file_without_a_first_stream_is_refused() {
        for bytes in [&[][..], &[0; 32][..], &b"PK\x03\x04 not bzip2"[..]] {
            let err = decode(&mut decoder(bytes, &BzPoint::start()), 65536).unwrap_err();
            assert!(
                format!("{err:#}").contains("does not start with a bzip2 stream"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn a_block_full_of_planted_signatures_is_refused() {
        let mut bytes = b"BZh1".to_vec();
        bytes.extend_from_slice(&BLOCK.to_be_bytes()[2..]);
        bytes.extend_from_slice(&[0; 4]);
        for _ in 0..=MAX_CANDIDATES {
            bytes.extend_from_slice(&[0xff; 4]);
            bytes.extend_from_slice(&BLOCK.to_be_bytes()[2..]);
        }
        bytes.resize(bytes.len() + 64, 0xff);
        let err = decode(&mut decoder(&bytes, &BzPoint::start()), 65536).unwrap_err();
        assert!(
            format!("{err:#}").contains("false block signatures"),
            "{err:#}"
        );
    }

    #[test]
    fn bzip2_rejects_overflowing_archive_length_and_bit() {
        for end in [1u64 << 61, u64::MAX] {
            let err = Bzip2::new(Cursor::new(Vec::<u8>::new()), end, &BzPoint::start())
                .err()
                .unwrap();
            assert!(
                format!("{err:#}").contains("overflows bzip2 bit indexing"),
                "{end}: {err:#}"
            );
        }
        let past_end = BzPoint {
            bit: 801,
            stream_start: false,
            crc: 0,
            level: 1,
        };
        assert!(Bzip2::new(Cursor::new(vec![0u8; 100]), 100, &past_end).is_err());
    }

    #[test]
    fn a_resumed_stream_still_checks_its_combined_crc() {
        let bytes = fixture("level1.tar.bz2");
        let mut bz = decoder(&bytes, &BzPoint::start());
        let mut buf = vec![0; 50_000_000];
        bz.read(&mut buf).unwrap();
        let mut point = bz.restart_point().unwrap();
        assert!(!point.stream_start);
        point.crc ^= 1;
        let err = decode(&mut decoder(&bytes, &point), 65536).unwrap_err();
        assert!(format!("{err:#}").contains("combined CRC mismatch"));
    }

    #[test]
    fn parallel_decode_matches_serial_and_caches_block_map() {
        let dir = std::env::temp_dir().join(format!("hatchzip-bz2-par-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("multi.tar.bz2");

        // Build a multi-block tar.bz2 (level 1 = 100 KiB blocks) with >5 blocks.
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for i in 0..8u8 {
                let data: Vec<u8> = (0..120_000usize)
                    .map(|j| ((j.wrapping_mul(31) ^ (i as usize * 17)) & 0xff) as u8)
                    .collect();
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, format!("file-{i}.bin"), &data[..])
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(1));
        std::io::Write::write_all(&mut enc, &tar_bytes).unwrap();
        let bz2_bytes = enc.finish().unwrap();
        std::fs::write(&path, &bz2_bytes).unwrap();

        let storage = Arc::new(Storage::open(&path, false).unwrap());
        let opened = open(&storage, None).unwrap();
        let solid = opened.format.solid().unwrap();

        type WalkResult = (Vec<(String, Vec<u8>)>, Vec<(u64, u32, u64)>);
        let walk_all = |threads: usize| -> WalkResult {
            let mut w = solid.walk_with_threads(None, threads).unwrap();
            let mut entries = Vec::new();
            let mut points = Vec::new();
            let mut cur_name: Option<String> = None;
            let mut cur_buf = Vec::new();
            loop {
                match w.next(65536).unwrap() {
                    super::super::targz::Event::Entry { item, .. } => {
                        if let Some(name) = cur_name.take() {
                            entries.push((name, std::mem::take(&mut cur_buf)));
                        }
                        cur_name = Some(item.path.to_string_lossy().into_owned());
                    }
                    super::super::targz::Event::Data(b) => cur_buf.extend_from_slice(b),
                    super::super::targz::Event::FileEnd => {}
                    super::super::targz::Event::Point => {
                        let p = w.point().unwrap();
                        points.push((p.bit, p.crc, p.written));
                    }
                    super::super::targz::Event::End => {
                        if let Some(name) = cur_name.take() {
                            entries.push((name, std::mem::take(&mut cur_buf)));
                        }
                        break;
                    }
                }
            }
            (entries, points)
        };

        let (entries_1, points_1) = walk_all(1);
        let (entries_4, points_4) = walk_all(4);
        assert_eq!(entries_1.len(), 8);
        assert_eq!(entries_1, entries_4);
        assert!(points_1.len() >= 4, "expected multi-block resume points");
        assert_eq!(points_1, points_4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_decode_handles_concatenated_streams() {
        let data1: Vec<u8> = (0..150_000usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xff) as u8)
            .collect();
        let data2: Vec<u8> = (0..150_000usize)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 5) ^ 0x5a) & 0xff) as u8)
            .collect();
        let mut part1 = Vec::new();
        {
            let mut enc = bzip2::write::BzEncoder::new(&mut part1, bzip2::Compression::new(1));
            std::io::Write::write_all(&mut enc, &data1).unwrap();
            enc.finish().unwrap();
        }
        let mut part2 = Vec::new();
        {
            let mut enc = bzip2::write::BzEncoder::new(&mut part2, bzip2::Compression::new(1));
            std::io::Write::write_all(&mut enc, &data2).unwrap();
            enc.finish().unwrap();
        }
        let mut combined = part1;
        combined.extend_from_slice(&part2);

        let len = combined.len() as u64;
        let read_all = |bz: &mut Bzip2<Cursor<Vec<u8>>>| -> Vec<u8> {
            let mut out = Vec::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let n = bz.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        };
        let mut serial =
            Bzip2::new_with_threads(Cursor::new(combined.clone()), len, &BzPoint::start(), 1)
                .unwrap();
        let mut parallel =
            Bzip2::new_with_threads(Cursor::new(combined), len, &BzPoint::start(), 4).unwrap();
        let recorded = Arc::new(OnceLock::new());
        parallel.record_blocks(Arc::clone(&recorded));
        let out_1 = read_all(&mut serial);
        let out_4 = read_all(&mut parallel);
        assert_eq!(out_1.len(), 300_000);
        assert_eq!(out_1, out_4);
        assert!(recorded.get().unwrap().len() >= 4);
    }

    #[test]
    fn candidate_pool_reset_drops_stale_results() {
        let mut pool = CandidatePool::new(2);
        // Submit a dummy invalid candidate, then immediately reset so any
        // in-flight worker finishing the old generation must drop its result.
        let _old_id = pool.submit(vec![0u8; 32], 0, 64, 1, 0);
        pool.reset();
        // Give workers a brief moment to finish the old job.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let st = pool.inner.state.lock().unwrap();
        assert!(
            st.results.is_empty(),
            "stale generation result leaked into pool results"
        );
    }
}
