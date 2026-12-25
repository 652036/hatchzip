//! Dragging entries out of the contents tree into Explorer or the Finder.
//!
//! The entries are extracted the way "Extract selected…" extracts them: by
//! the engine, with the archive kept, so nothing here can change the archive
//! or write outside the folder it is given. What differs is where they go
//! and where the run keeps its journal: a drag never has a journal next to
//! the archive, so it can't be mistaken for a run to resume, and it never
//! starts while one is there.
//!
//! The platform code decides when the extraction runs. On Windows it is
//! when the button is released over a folder that takes the files, into a
//! folder of this process under the system's temporary folder, which the
//! file manager then copies from; those folders go when the app closes. On
//! macOS the Finder asks for each entry once it knows the folder, and the
//! entry is extracted next to it and moved into place.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use hatchzip_core::archive::storage::Reads;
use hatchzip_core::engine::{Outcome, Progress, Run};
use hatchzip_core::journal::Paths;
use hatchzip_core::session::{self, Output, State};

/// Every folder a drag writes has a name starting with this, so a drop of
/// one of them back onto the window can be told apart from a real archive.
const PREFIX: &str = "hatchzip-drag-";

/// What the entries are extracted from.
#[derive(Clone)]
pub struct Source {
    pub archive: PathBuf,
    /// The password the window opened the archive with, if it needed one.
    pub password: Option<String>,
    /// Free space the extraction leaves alone, as for any other.
    pub keep_free: u64,
}

/// One row being dragged: its path inside the archive.
pub struct Dragged {
    pub path: PathBuf,
    /// For the icon and the file type the Finder is promised.
    #[allow(dead_code)]
    pub dir: bool,
}

pub struct Drag {
    pub source: Source,
    pub entries: Vec<Dragged>,
}

/// The disk the entries would go to has no room for them.
#[derive(Debug)]
pub struct NoSpace;

impl std::fmt::Display for NoSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("there is not enough free space for the dragged entries")
    }
}

impl std::error::Error for NoSpace {}

static BUSY: AtomicUsize = AtomicUsize::new(0);

/// Held while entries are being extracted for a drop.
struct Busy;

impl Busy {
    fn start() -> Self {
        BUSY.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Entries are being extracted for a drop right now. The extraction only
/// reads the archive, so a run that changes it must wait: on macOS the
/// Finder's request is served on a thread of its own, after the drag ended.
pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst) > 0
}

/// The folder this process extracts dragged entries into, under the system's
/// temporary folder.
fn root() -> PathBuf {
    std::env::temp_dir().join(format!("{PREFIX}{}", std::process::id()))
}

/// Whether `path` lies in a folder a drag wrote.
pub fn is_ours(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(name) => name
            .to_str()
            .is_some_and(|n| n.trim_start_matches('.').starts_with(PREFIX)),
        _ => false,
    })
}

/// A new, empty folder for one drag, in this process's folder.
#[allow(dead_code)] // Only the platforms that extract before the drop use it.
pub fn new_work() -> Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let work = root().join(NEXT.fetch_add(1, Ordering::Relaxed).to_string());
    if work.exists() {
        fs::remove_dir_all(&work).with_context(|| format!("emptying {}", work.display()))?;
    }
    fs::create_dir_all(&work).with_context(|| format!("creating {}", work.display()))?;
    Ok(work)
}

/// Where [`extract`] into `work` puts the entries.
pub fn output(work: &Path) -> PathBuf {
    work.join("out")
}

/// Where `entry` is once [`extract`] into `work` is done, with the
/// system's separators: Explorer takes `a/b` for a name, not a path.
pub fn extracted(work: &Path, entry: &Path) -> PathBuf {
    let mut path = output(work);
    path.extend(entry.components().filter_map(|c| match c {
        Component::Normal(n) => Some(n),
        _ => None,
    }));
    path
}

/// Extracts `entries` from the archive, and everything inside the folders
/// among them, into [`output`] of `work`, keeping the archive. The run's
/// journal goes in `work` too and is gone once it is done.
pub fn extract(source: &Source, entries: &[PathBuf], work: &Path) -> Result<PathBuf> {
    let _busy = Busy::start();
    let (primary, beside) = session::locate(&source.archive)?;
    // That run may be shortening the archive, and its journal is what it
    // trusts; a drag must not read the one or touch the other.
    if beside.any_exist() {
        bail!(
            "this archive is partially extracted. Resume or restore it first, then drag the \
             entries again. Nothing was modified"
        );
    }
    fs::create_dir_all(work).with_context(|| format!("creating {}", work.display()))?;
    let paths = Paths {
        archive: primary.clone(),
        journal: work.join("journal"),
        tail: work.join("tail"),
        folders: work.join("folders"),
        stub: None,
    };
    let reads = Arc::new(Reads::default());
    // Read-only: no lock, so the window's own handle on it stays valid,
    // and nothing in it can be written. The folder is one this app worked
    // out, so it vouches for no journal; with this run's journal kept in
    // `work`, away from the archive, none is recorded as chosen either, and
    // one left in `work` by a crash is refused rather than resumed.
    let state = session::open(
        &primary,
        &paths,
        Output::Computed(output(work)),
        Some(entries),
        false,
        source.password.as_deref(),
        &reads,
    )?;
    let State::Fresh(job, out) = state else {
        bail!(
            "this archive is partially extracted. Resume or restore it first. Nothing was modified"
        );
    };
    job.check_password()?;
    let plan = session::plan(&job, &out, false, source.keep_free, true)?;
    if !plan.fits {
        return Err(NoSpace.into());
    }
    let journal = session::begin(&job, &paths, out.clone(), true, None)?;
    let stop = AtomicBool::new(false);
    let run = Run {
        job,
        journal,
        paths,
        stop: &stop,
        progress: Progress {
            on_bytes: Box::new(|_| {}),
            on_commit: Box::new(|_| {}),
        },
        keep_free: source.keep_free,
        existing: None,
    };
    match run.execute()? {
        Outcome::Finished(_) => Ok(out),
        Outcome::Paused => bail!("the extraction of the dragged entries stopped"),
    }
}

/// Extracts the dragged entries into `work` and checks that each is where
/// the file manager was told it would be.
#[allow(dead_code)] // Only the platforms that extract before the drop use it.
pub fn extract_all(drag: &Drag, work: &Path) -> Result<()> {
    let entries: Vec<PathBuf> = drag.entries.iter().map(|e| e.path.clone()).collect();
    extract(&drag.source, &entries, work)?;
    for e in &drag.entries {
        let path = extracted(work, &e.path);
        if !path.exists() {
            bail!("{} was not extracted", e.path.display());
        }
    }
    Ok(())
}

/// Coordinates all file promises from one drag gesture so the archive is
/// opened and extracted once into a shared staging folder on the destination
/// volume instead of once per promised entry.
#[allow(dead_code)] // Only the platforms with file promises use it.
pub struct PromiseBatch {
    source: Source,
    state: Mutex<BatchInner>,
}

#[allow(dead_code)]
struct BatchInner {
    stage: BatchStage,
    remaining: usize,
    pending_entries: Vec<PathBuf>,
}

#[allow(dead_code)]
enum BatchStage {
    Pending,
    Ready(PathBuf),
    Failed(BatchError),
    Cleaned,
}

#[allow(dead_code)]
enum BatchError {
    NoSpace,
    Other(String),
}

#[allow(dead_code)]
impl BatchError {
    fn to_error(&self) -> anyhow::Error {
        match self {
            Self::NoSpace => NoSpace.into(),
            Self::Other(msg) => anyhow::anyhow!("{msg}"),
        }
    }
}

#[allow(dead_code)]
impl BatchInner {
    fn drop_pending(&mut self, entry: &Path) {
        if let Some(pos) = self.pending_entries.iter().position(|e| e == entry) {
            self.pending_entries.remove(pos);
        }
    }

    fn finish_one(&mut self) -> Result<()> {
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0
            && let BatchStage::Ready(work) = std::mem::replace(&mut self.stage, BatchStage::Cleaned)
        {
            fs::remove_dir_all(&work).with_context(|| format!("removing {}", work.display()))?;
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl PromiseBatch {
    pub fn new(source: Source, entries: Vec<PathBuf>) -> Self {
        let remaining = entries.len();
        Self {
            source,
            state: Mutex::new(BatchInner {
                stage: BatchStage::Pending,
                remaining,
                pending_entries: entries,
            }),
        }
    }

    /// Writes `entry` to `dest` from the batch's shared staging folder,
    /// extracting all remaining entries in the batch on the first promise
    /// request.
    pub fn write(&self, entry: &Path, dest: &Path) -> Result<()> {
        if dest.symlink_metadata().is_ok() {
            let mut inner = self.state.lock().expect("drag batch lock poisoned");
            inner.drop_pending(entry);
            let _ = inner.finish_one();
            bail!("{} already exists", dest.display());
        }
        let Some(parent) = dest.parent() else {
            let mut inner = self.state.lock().expect("drag batch lock poisoned");
            inner.drop_pending(entry);
            let _ = inner.finish_one();
            bail!("{} has no folder to go in", dest.display());
        };
        let mut inner = self.state.lock().expect("drag batch lock poisoned");
        let work = match &inner.stage {
            BatchStage::Pending => {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let work = parent.join(format!(
                    ".{PREFIX}{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                let to_extract = inner.pending_entries.clone();
                match extract(&self.source, &to_extract, &work) {
                    Ok(_) => {
                        inner.stage = BatchStage::Ready(work.clone());
                        work
                    }
                    Err(e) => {
                        let _ = fs::remove_dir_all(&work);
                        let err = if e.is::<NoSpace>() {
                            BatchError::NoSpace
                        } else {
                            BatchError::Other(format!("{e:#}"))
                        };
                        inner.stage = BatchStage::Failed(err);
                        inner.remaining = inner.remaining.saturating_sub(1);
                        return Err(e);
                    }
                }
            }
            BatchStage::Ready(work) => work.clone(),
            BatchStage::Failed(err) => {
                let err = err.to_error();
                inner.remaining = inner.remaining.saturating_sub(1);
                return Err(err);
            }
            BatchStage::Cleaned => {
                bail!("drag staging folder was already cleaned up");
            }
        };
        let from = extracted(&work, entry);
        let moved = move_entry(&from, dest)
            .with_context(|| format!("moving {} to {}", from.display(), dest.display()));
        let cleanup = inner.finish_one();
        moved?;
        cleanup
    }

    /// Records that one promise in the batch will not be written (for example,
    /// when a drop target had no file URL), removing it from pending extraction
    /// and cleaning up staging once none remain.
    pub fn skip_one(&self, entry: &Path) {
        if let Ok(mut inner) = self.state.lock() {
            inner.drop_pending(entry);
            let _ = inner.finish_one();
        }
    }
}

#[allow(dead_code)]
fn move_entry(from: &Path, dest: &Path) -> io::Result<()> {
    match fs::rename(from, dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => copy_and_remove(from, dest),
        Err(e) => Err(e),
    }
}

#[allow(dead_code)]
fn copy_and_remove(from: &Path, dest: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    copy_recursive(from, dest, &meta)?;
    if meta.is_dir() {
        fs::remove_dir_all(from)
    } else {
        fs::remove_file(from)
    }
}

#[allow(dead_code)]
fn copy_recursive(from: &Path, dest: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() {
        copy_symlink(from, dest)
    } else if meta.is_dir() {
        fs::create_dir(dest)?;
        let res = (|| -> io::Result<()> {
            for entry in fs::read_dir(from)? {
                let entry = entry?;
                let child_from = entry.path();
                let child_dest = dest.join(entry.file_name());
                let child_meta = fs::symlink_metadata(&child_from)?;
                copy_recursive(&child_from, &child_dest, &child_meta)?;
            }
            let _ = fs::set_permissions(dest, meta.permissions());
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_dir_all(dest);
            return Err(e);
        }
        Ok(())
    } else {
        let mut src = fs::File::open(from)?;
        let mut dst = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)?;
        if let Err(e) = io::copy(&mut src, &mut dst) {
            drop(dst);
            let _ = fs::remove_file(dest);
            return Err(e);
        }
        let _ = dst.set_permissions(meta.permissions());
        Ok(())
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn copy_symlink(from: &Path, dest: &Path) -> io::Result<()> {
    let target = fs::read_link(from)?;
    std::os::unix::fs::symlink(&target, dest)
}

#[cfg(not(unix))]
#[allow(dead_code)]
fn copy_symlink(from: &Path, dest: &Path) -> io::Result<()> {
    use std::io::Write;
    let target = fs::read_link(from)?;
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    if let Err(e) = dst.write_all(target.to_string_lossy().as_bytes()) {
        drop(dst);
        let _ = fs::remove_file(dest);
        return Err(e);
    }
    Ok(())
}

impl Drop for PromiseBatch {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.state.lock()
            && let BatchStage::Ready(work) =
                std::mem::replace(&mut inner.stage, BatchStage::Cleaned)
        {
            let _ = fs::remove_dir_all(&work);
        }
    }
}

/// Writes `entry` to `dest`, a path that does not exist yet, as the Finder
/// asks for a file promise: extracts it into a hidden folder next to `dest`,
/// on the same disk, then moves it into place and removes the folder.
#[allow(dead_code)] // Only the platforms with file promises use it.
pub fn write_promise(source: &Source, entry: &Path, dest: &Path) -> Result<()> {
    PromiseBatch::new(source.clone(), vec![entry.to_path_buf()]).write(entry, dest)
}

/// Removes this process's folder of dragged entries. Called when the app
/// closes: the file manager may still be copying from it until then.
pub fn cleanup() {
    let _ = fs::remove_dir_all(root());
}

/// Removes the folders of dragged entries an earlier run of the app could
/// not, after a crash. A day old is long past any copy from them.
pub fn clean_stale() {
    clean_stale_in(&std::env::temp_dir(), Duration::from_secs(24 * 60 * 60));
}

fn clean_stale_in(dir: &Path, age: Duration) {
    let Ok(read) = fs::read_dir(dir) else { return };
    let ours = root();
    for entry in read.flatten() {
        let path = entry.path();
        let named = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(PREFIX));
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| SystemTime::now().duration_since(t).unwrap_or_default() >= age);
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        if named && old && is_dir && path != ours {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(dir: &Path) -> PathBuf {
        let path = dir.join("game.zip");
        let mut w = zip::ZipWriter::new(fs::File::create(&path).unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        w.add_directory("game/", opts).unwrap();
        w.add_directory("game/data/", opts).unwrap();
        w.start_file("game/readme.txt", opts).unwrap();
        w.write_all(b"hello\n").unwrap();
        for i in 0..3u8 {
            w.start_file(format!("game/data/{i}.bin"), opts).unwrap();
            w.write_all(&vec![i; 10_000]).unwrap();
        }
        w.finish().unwrap();
        path
    }

    /// Where the engine notes the folders extractions were started in while
    /// these tests run, away from the profile of whoever runs them.
    fn state_dir() -> PathBuf {
        static ONCE: std::sync::Once = std::sync::Once::new();
        let dir = std::env::temp_dir().join(format!("hatchzip-drag-tests-{}", std::process::id()));
        // SAFETY: set once, before any test of this binary reads it.
        ONCE.call_once(|| unsafe { std::env::set_var("HATCHZIP_STATE_DIR", &dir) });
        dir
    }

    /// Whether a record of a chosen folder names a path in `dir`.
    fn recorded_in(dir: &Path) -> bool {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        fs::read_dir(state_dir())
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| fs::read_to_string(e.path()).is_ok_and(|t| t.contains(&name)))
    }

    fn source(archive: &Path) -> Source {
        Source {
            archive: archive.to_path_buf(),
            password: None,
            keep_free: 0,
        }
    }

    #[test]
    fn extracts_only_the_dragged_entries_and_keeps_the_archive() {
        state_dir();
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let before = fs::read(&archive).unwrap();
        let work = dir.path().join(format!("{PREFIX}test"));
        let drag = Drag {
            source: source(&archive),
            entries: vec![
                Dragged {
                    path: "game/readme.txt".into(),
                    dir: false,
                },
                Dragged {
                    path: "game/data".into(),
                    dir: true,
                },
            ],
        };
        extract_all(&drag, &work).unwrap();
        assert_eq!(
            fs::read(extracted(&work, Path::new("game/readme.txt"))).unwrap(),
            b"hello\n"
        );
        for i in 0..3u8 {
            assert_eq!(
                fs::read(extracted(&work, Path::new(&format!("game/data/{i}.bin")))).unwrap(),
                vec![i; 10_000]
            );
        }
        assert_eq!(
            fs::read(&archive).unwrap(),
            before,
            "the archive is untouched"
        );
        let (_, beside) = session::locate(&archive).unwrap();
        assert!(!beside.exists(), "no journal next to the archive");
        for side in ["journal", "tail", "folders"] {
            assert!(!work.join(side).exists(), "{side} is removed");
        }
        assert!(is_ours(&extracted(&work, Path::new("game/readme.txt"))));
        assert!(!is_ours(&archive));
        // A record of the drag's folder would vouch for a journal planted
        // next to the archive that names it.
        assert!(!recorded_in(dir.path()), "no folder is recorded as chosen");
    }

    #[test]
    fn a_journal_left_in_the_work_folder_is_not_resumed() {
        state_dir();
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let work = dir.path().join("work");
        extract(&source(&archive), &["game/readme.txt".into()], &work).unwrap();
        // As a run that crashed would leave it, with the entry still to do.
        let paths = Paths {
            archive: session::locate(&archive).unwrap().0,
            journal: work.join("journal"),
            tail: work.join("tail"),
            folders: work.join("folders"),
            stub: None,
        };
        let state = session::open(
            &paths.archive,
            &paths,
            Output::Computed(output(&work)),
            None,
            false,
            None,
            &Arc::new(Reads::default()),
        )
        .unwrap();
        let State::Fresh(job, out) = state else {
            panic!("nothing was left to resume");
        };
        fs::remove_dir_all(&out).unwrap();
        session::begin(&job, &paths, out, true, None).unwrap();
        let err = extract(&source(&archive), &["game/readme.txt".into()], &work).unwrap_err();
        assert!(err.to_string().contains("no record"), "{err:#}");
        assert!(work.join("journal").exists(), "the journal is left alone");
        assert!(!output(&work).exists(), "nothing was extracted");
    }

    #[test]
    fn a_promise_moves_the_entry_into_place_and_leaves_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let before = fs::read(&archive).unwrap();
        let dest_dir = dir.path().join("Desktop");
        fs::create_dir(&dest_dir).unwrap();
        let dest = dest_dir.join("data");
        write_promise(&source(&archive), Path::new("game/data"), &dest).unwrap();
        assert_eq!(fs::read(dest.join("1.bin")).unwrap(), vec![1; 10_000]);
        let names: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["data"], "the hidden folder is gone");
        assert_eq!(fs::read(&archive).unwrap(), before);
        // Never over something already there.
        let err = write_promise(&source(&archive), Path::new("game/data"), &dest).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err:#}");
        assert_eq!(fs::read(dest.join("1.bin")).unwrap(), vec![1; 10_000]);
    }

    #[test]
    fn an_entry_not_in_the_archive_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let work = dir.path().join("work");
        assert!(extract(&source(&archive), &["../outside".into()], &work).is_err());
        assert!(extract(&source(&archive), &["missing".into()], &work).is_err());
        assert!(!dir.path().join("outside").exists());
    }

    #[test]
    fn a_partially_extracted_archive_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let (_, beside) = session::locate(&archive).unwrap();
        fs::write(&beside.journal, b"{}").unwrap();
        let err = extract(&source(&archive), &["game".into()], &dir.path().join("w")).unwrap_err();
        assert!(err.to_string().contains("partially extracted"), "{err:#}");
        assert_eq!(fs::read(&beside.journal).unwrap(), b"{}");
    }

    #[test]
    fn stale_folders_go_and_recent_ones_stay() {
        let dir = tempfile::tempdir().unwrap();
        let stale = dir.path().join(format!("{PREFIX}1"));
        let other = dir.path().join("unrelated");
        fs::create_dir(&stale).unwrap();
        fs::create_dir(&other).unwrap();
        clean_stale_in(dir.path(), Duration::from_secs(3600));
        assert!(stale.exists(), "recent");
        assert!(other.exists());
        clean_stale_in(dir.path(), Duration::ZERO);
        assert!(!stale.exists());
        assert!(other.exists(), "only the app's folders go");
    }

    #[test]
    fn extracted_paths_use_the_systems_separators() {
        let work = Path::new("w");
        let mut expected = output(work);
        expected.push("a");
        expected.push("b.txt");
        assert_eq!(extracted(work, Path::new("a/b.txt")), expected);
    }

    #[test]
    fn promise_batch_opens_archive_once_for_multiple_entries_and_cleans_up() {
        state_dir();
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let dest_dir = dir.path().join("Desktop");
        fs::create_dir(&dest_dir).unwrap();

        let entries = vec![
            PathBuf::from("game/readme.txt"),
            PathBuf::from("game/data/0.bin"),
            PathBuf::from("game/data/1.bin"),
            PathBuf::from("game/data/2.bin"),
        ];
        let batch = PromiseBatch::new(source(&archive), entries.clone());
        let opens_before = session::open_count();
        for entry in &entries {
            let dest = dest_dir.join(entry.file_name().unwrap());
            batch.write(entry, &dest).unwrap();
        }
        assert_eq!(
            session::open_count() - opens_before,
            1,
            "batched promises must open the archive only once"
        );
        assert_eq!(fs::read(dest_dir.join("readme.txt")).unwrap(), b"hello\n");
        for i in 0..3u8 {
            assert_eq!(
                fs::read(dest_dir.join(format!("{i}.bin"))).unwrap(),
                vec![i; 10_000]
            );
        }
        let mut names: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["0.bin", "1.bin", "2.bin", "readme.txt"],
            "shared staging folder must be removed once all promises finish"
        );
    }

    #[test]
    fn promise_batch_cleans_up_staging_on_error_and_partial_drop() {
        state_dir();
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let dest_dir = dir.path().join("Desktop");
        fs::create_dir(&dest_dir).unwrap();

        // Missing entry fails extraction once, cleans up staging, and fails remaining promises
        // without reopening the archive.
        let batch = PromiseBatch::new(
            source(&archive),
            vec![PathBuf::from("game/readme.txt"), PathBuf::from("missing")],
        );
        let opens_before = session::open_count();
        assert!(
            batch
                .write(Path::new("game/readme.txt"), &dest_dir.join("readme.txt"))
                .is_err()
        );
        assert!(
            batch
                .write(Path::new("missing"), &dest_dir.join("missing"))
                .is_err()
        );
        assert_eq!(session::open_count() - opens_before, 1);
        assert_eq!(fs::read_dir(&dest_dir).unwrap().count(), 0);

        // If Finder cancels after 1 of 2 promises, dropping the batch cleans up staging.
        {
            let batch = PromiseBatch::new(
                source(&archive),
                vec![
                    PathBuf::from("game/readme.txt"),
                    PathBuf::from("game/data/0.bin"),
                ],
            );
            batch
                .write(Path::new("game/readme.txt"), &dest_dir.join("readme.txt"))
                .unwrap();
        }
        let names: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["readme.txt"], "staging removed on batch drop");
    }

    #[test]
    fn promise_batch_skips_preexisting_entries_without_extracting_them() {
        state_dir();
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path());
        let dest_dir = dir.path().join("Desktop");
        fs::create_dir(&dest_dir).unwrap();

        // Pre-create the first target so its promise is skipped before staging
        // extraction runs. Using a nonexistent archive entry name proves it is
        // removed from pending_entries before extract() is called.
        let existing_dest = dest_dir.join("already.txt");
        fs::write(&existing_dest, b"keep-me").unwrap();
        let batch = PromiseBatch::new(
            source(&archive),
            vec![
                PathBuf::from("not-in-archive.txt"),
                PathBuf::from("also-skipped.txt"),
                PathBuf::from("game/readme.txt"),
            ],
        );

        let err = batch
            .write(Path::new("not-in-archive.txt"), &existing_dest)
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err:#}");
        batch.skip_one(Path::new("also-skipped.txt"));

        let opens_before = session::open_count();
        batch
            .write(Path::new("game/readme.txt"), &dest_dir.join("readme.txt"))
            .unwrap();
        assert_eq!(session::open_count() - opens_before, 1);
        assert_eq!(fs::read(&existing_dest).unwrap(), b"keep-me");
        assert_eq!(fs::read(dest_dir.join("readme.txt")).unwrap(), b"hello\n");
    }

    #[test]
    fn copy_and_remove_moves_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();

        let src_file = dir.path().join("src.txt");
        let dst_file = dir.path().join("dst.txt");
        fs::write(&src_file, b"payload").unwrap();
        copy_and_remove(&src_file, &dst_file).unwrap();
        assert!(!src_file.exists());
        assert_eq!(fs::read(&dst_file).unwrap(), b"payload");

        let src_dir = dir.path().join("src_dir");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        fs::write(src_dir.join("a.txt"), b"alpha").unwrap();
        fs::write(src_dir.join("nested/b.txt"), b"beta").unwrap();
        let dst_dir = dir.path().join("dst_dir");
        copy_and_remove(&src_dir, &dst_dir).unwrap();
        assert!(!src_dir.exists());
        assert_eq!(fs::read(dst_dir.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(dst_dir.join("nested/b.txt")).unwrap(), b"beta");
    }

    #[test]
    fn copy_and_remove_preserves_preexisting_dest_on_race() {
        let dir = tempfile::tempdir().unwrap();

        // Racing pre-existing file must not be overwritten or deleted.
        let src_file = dir.path().join("src.txt");
        let dst_file = dir.path().join("existing.txt");
        fs::write(&src_file, b"new").unwrap();
        fs::write(&dst_file, b"keep-file").unwrap();
        let err = copy_and_remove(&src_file, &dst_file).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&dst_file).unwrap(), b"keep-file");
        assert!(src_file.exists());

        // Racing pre-existing directory must not be deleted.
        let src_dir = dir.path().join("src_dir");
        fs::create_dir(&src_dir).unwrap();
        fs::write(src_dir.join("new.txt"), b"new").unwrap();
        let dst_dir = dir.path().join("existing_dir");
        fs::create_dir(&dst_dir).unwrap();
        fs::write(dst_dir.join("keep.txt"), b"keep-dir").unwrap();
        let err = copy_and_remove(&src_dir, &dst_dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(dst_dir.join("keep.txt")).unwrap(), b"keep-dir");
        assert!(src_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn copy_and_remove_recreates_symlinks_without_following() {
        let dir = tempfile::tempdir().unwrap();
        let target_file = dir.path().join("target.txt");
        fs::write(&target_file, b"target-data").unwrap();
        let target_dir = dir.path().join("target_dir");
        fs::create_dir(&target_dir).unwrap();

        let src_dir = dir.path().join("src_links");
        fs::create_dir(&src_dir).unwrap();
        std::os::unix::fs::symlink(&target_file, src_dir.join("file_link")).unwrap();
        std::os::unix::fs::symlink(&target_dir, src_dir.join("dir_link")).unwrap();
        std::os::unix::fs::symlink("missing/target", src_dir.join("broken_link")).unwrap();

        let dst_dir = dir.path().join("dst_links");
        copy_and_remove(&src_dir, &dst_dir).unwrap();
        assert!(!src_dir.exists());

        for (name, expected_target) in [
            ("file_link", target_file.as_path()),
            ("dir_link", target_dir.as_path()),
            ("broken_link", Path::new("missing/target")),
        ] {
            let p = dst_dir.join(name);
            let meta = fs::symlink_metadata(&p).unwrap();
            assert!(meta.file_type().is_symlink(), "{name} must stay a symlink");
            assert_eq!(fs::read_link(&p).unwrap(), expected_target);
        }

        // Racing pre-existing destination for a symlink must not be deleted.
        let src_link = dir.path().join("one_link");
        std::os::unix::fs::symlink(&target_file, &src_link).unwrap();
        let existing = dir.path().join("existing_for_link");
        fs::write(&existing, b"keep-me").unwrap();
        let err = copy_and_remove(&src_link, &existing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");
        assert!(fs::symlink_metadata(&src_link).is_ok());
    }
}
