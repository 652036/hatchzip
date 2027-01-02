//! What runs on the worker thread: the same steps as `hatchzip extract` and
//! `hatchzip test`, reporting through [`Update`]s instead of printing.
//!
//! Byte counts go through atomics that the UI samples on a timer, so a fast
//! extraction never floods the event loop with one message per write.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use hatchzip_core::archive::storage::Reads;
use hatchzip_core::archive::{Kind, PasswordNeeded, WrongPassword};
use hatchzip_core::engine::{self, Job, Outcome, Progress, Run};
use hatchzip_core::journal::{Journal, Paths};
use hatchzip_core::session::{self, Output, SpacePlan, State};

use crate::settings::Existing;

#[derive(Default)]
pub struct Counters {
    pub done: AtomicU64,
    pub total: AtomicU64,
    /// What is left of the archive on disk; zero while only testing.
    pub archive: AtomicU64,
    pub stop: AtomicBool,
    /// How far opening has read through the archive, while checking.
    pub reading: Arc<Reads>,
}

impl Counters {
    pub fn reset(&self) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(0, Ordering::Relaxed);
        self.archive.store(0, Ordering::Relaxed);
        self.stop.store(false, Ordering::Relaxed);
        self.reading.reset();
    }
}

/// The files a finished run wrote, made absolute.
pub type Written = Arc<HashSet<PathBuf>>;

/// An already-open read-only [`Job`] shared between the main window, space-plan
/// threads, and the worker thread so extract and test can reuse it without
/// re-opening the archive.
pub type SharedJob = Arc<Mutex<Option<Job>>>;

/// No `Debug`: a request can carry a password.
#[derive(Clone)]
pub enum Request {
    Extract {
        archive: PathBuf,
        /// [`Output::Default`] keeps what the archive's journal or name
        /// says. Only a folder the person picked is [`Output::Named`].
        output: Output,
        keep_free: u64,
        verify_first: bool,
        /// Extract without removing the archive. A half-extracted archive
        /// goes on the way its journal says, whatever this is.
        keep_archive: bool,
        password: Option<String>,
        /// "Extract here": next to the archive when it has one folder or file
        /// at its top, in a folder named after it otherwise. `output` is
        /// then unused.
        here: bool,
        /// Files already where entries go: ask, or answer for all of them
        /// up front as the command line's `--replace` and `--skip-existing`.
        existing: Existing,
        /// Only these entries, and everything inside the folders among them,
        /// which keeps the archive. `None` extracts every entry.
        only: Option<Vec<PathBuf>>,
        /// This run is itself one of the archives found inside another, with
        /// the files that run wrote, which the archive is checked against
        /// again before it starts. Its output is not scanned again, one
        /// level only.
        nested: Option<Written>,
        /// An open read-only job handed off from the main window.
        job: Option<SharedJob>,
    },
    Test {
        archive: PathBuf,
        password: Option<String>,
        /// An open read-only job borrowed from the main window.
        job: Option<SharedJob>,
    },
    /// Stops for good: turns a half-extracted archive back into a normal one.
    Restore { archive: PathBuf },
}

impl Request {
    pub fn archive(&self) -> &Path {
        match self {
            Self::Extract { archive, .. }
            | Self::Test { archive, .. }
            | Self::Restore { archive } => archive,
        }
    }

    pub fn password(&self) -> Option<&str> {
        match self {
            Self::Extract { password, .. } | Self::Test { password, .. } => password.as_deref(),
            Self::Restore { .. } => None,
        }
    }

    /// Changes how much free space an extraction leaves untouched. Returns
    /// false for anything else, which has no reserve to lower.
    pub fn set_keep_free(&mut self, bytes: u64) -> bool {
        match self {
            Self::Extract { keep_free, .. } => {
                *keep_free = bytes;
                true
            }
            _ => false,
        }
    }

    /// Remembers a password that worked, so a rerun after a pause doesn't
    /// ask again. It lives only in this process.
    pub fn set_password(&mut self, p: String) {
        match self {
            Self::Extract { password, .. } | Self::Test { password, .. } => *password = Some(p),
            Self::Restore { .. } => {}
        }
    }

    /// Attaches an already-open read-only job to this request.
    pub fn set_job(&mut self, shared: SharedJob) {
        match self {
            Self::Extract { job, .. } | Self::Test { job, .. } => *job = Some(shared),
            Self::Restore { .. } => {}
        }
    }
}

/// Asks the person for a password; the flag says the last one was wrong.
/// `None` means they gave up.
pub type Ask<'a> = &'a mut dyn FnMut(bool) -> Option<String>;

/// Asks the person what to do with these files already in this folder;
/// `None` means they gave up. The flag says the archive is removed as it is
/// extracted. Called before anything is touched.
pub type Confirm<'a> =
    &'a mut dyn FnMut(&[PathBuf], &Path, bool) -> Option<hatchzip_core::replace::Choices>;

pub enum Update {
    /// Opening the archive and checking the space.
    Checking,
    /// A password the person typed opened the archive.
    Unlocked(String),
    /// It fits; shown while the run starts.
    Planned(SpacePlan),
    NoSpace(SpacePlan),
    /// Reading every file to check it; nothing is written.
    Verifying,
    /// Extraction has started, into this folder, keeping the archive or not.
    Working {
        output: PathBuf,
        keep: bool,
    },
    Paused,
    Extracted {
        output: PathBuf,
        keep: bool,
        /// Only the entries chosen when the run started were extracted,
        /// whichever way it was resumed.
        selected: bool,
        warning: Option<String>,
        /// Archives among the files this run wrote, to offer extracting
        /// next. Only what the run itself produced, never a file that was
        /// already in the destination.
        nested: Vec<PathBuf>,
        /// The run resumed, so its entry list held only what was left: the
        /// offer does not cover files an earlier run extracted.
        nested_partial: bool,
        /// The files this run wrote, which each offered archive is checked
        /// against again when its own job starts.
        written: Written,
    },
    Tested(usize),
    /// The archive is whole again, holding this many entries; the ones
    /// already extracted stay in the folder. `kept`: it never stopped being
    /// whole, and only the progress was discarded. `set_aside` replaced
    /// files could not go back, since what was extracted at their paths is
    /// no longer in the archive.
    Restored {
        entries: usize,
        output: PathBuf,
        kept: bool,
        set_aside: usize,
    },
    Failed(Failure),
}

pub struct Failure {
    pub message: String,
    /// A journal exists, so running again continues instead of starting over.
    pub resumable: bool,
    /// The person closed the password or replace prompt before anything
    /// started. The window has its own translated sentence for this one.
    pub cancelled: bool,
}

/// Runs a request to the end, a pause or an error. Errors are reported as an
/// update, never returned, so the UI hears about every way this ends.
pub fn run(
    request: &Request,
    counters: &Arc<Counters>,
    send: &dyn Fn(Update),
    ask: Ask,
    replace: Confirm,
) {
    let result = match request {
        Request::Extract {
            archive,
            output,
            keep_free,
            verify_first,
            keep_archive,
            password,
            here,
            existing,
            only,
            nested,
            job,
        } => extract(
            archive,
            output.clone(),
            Choices {
                keep_free: *keep_free,
                verify_first: *verify_first,
                // The entries left out stay in the archive.
                keep_archive: *keep_archive || only.is_some(),
                here: *here,
                existing: *existing,
                only: only.clone(),
                nested: nested.clone(),
            },
            Secret {
                password: password.clone(),
                ask,
            },
            job.as_ref(),
            replace,
            counters,
            send,
        ),
        Request::Test {
            archive,
            password,
            job,
        } => test(
            archive,
            Secret {
                password: password.clone(),
                ask,
            },
            job.as_ref(),
            counters,
            send,
        ),
        Request::Restore { archive } => restore(archive, send),
    };
    if let Err(e) = result {
        let resumable = matches!(request, Request::Extract { .. })
            && session::locate(request.archive()).is_ok_and(|(_, paths)| paths.exists());
        let cancelled = e.is::<PasswordNeeded>() || e.is::<WrongPassword>();
        let message = if cancelled {
            // Only reached when the person closed the password prompt. The
            // window replaces this with its own translated sentence.
            String::new()
        } else {
            sentence(&format!("{e:#}"))
        };
        send(Update::Failed(Failure {
            message,
            resumable,
            cancelled,
        }));
    }
}

struct Secret<'a> {
    password: Option<String>,
    ask: Ask<'a>,
}

/// `session::open_encrypted`, reporting a password the person typed so a
/// rerun can use it.
#[allow(clippy::too_many_arguments)]
fn open(
    primary: &Path,
    paths: &Paths,
    output: Output,
    only: Option<&[PathBuf]>,
    writable: bool,
    secret: Secret,
    counters: &Counters,
    send: &dyn Fn(Update),
) -> Result<State> {
    let given = secret.password.clone();
    let opened = session::open_encrypted(
        primary,
        paths,
        output,
        only,
        writable,
        secret.password,
        &counters.reading,
        secret.ask,
    );
    // Extraction reads through the same counter; what follows the open is
    // not part of it.
    counters.reading.reset();
    let (state, used) = opened?;
    if let Some(p) = used
        && Some(&p) != given.as_ref()
    {
        send(Update::Unlocked(p));
    }
    Ok(state)
}

/// What the person chose for an extraction, besides where it goes.
struct Choices {
    keep_free: u64,
    verify_first: bool,
    keep_archive: bool,
    here: bool,
    existing: Existing,
    only: Option<Vec<PathBuf>>,
    nested: Option<Written>,
}

#[allow(clippy::too_many_arguments)]
fn extract(
    archive: &Path,
    output: Output,
    choices: Choices,
    secret: Secret,
    existing_job: Option<&SharedJob>,
    replace: Confirm,
    counters: &Arc<Counters>,
    send: &dyn Fn(Update),
) -> Result<()> {
    let Choices {
        keep_free,
        verify_first,
        keep_archive,
        here,
        existing,
        only,
        nested: nested_run,
    } = choices;
    // The file was an archive the run wrote whole when the offer was made.
    // It may have been replaced since, or a part the person had may have
    // joined its set, so it is checked again before anything is opened. A
    // paused nested run has its own journal, which the offer would refuse;
    // the journal then says what the set is.
    if let Some(written) = &nested_run {
        let (primary, paths) = session::locate(archive)?;
        let still = if paths.exists() {
            hatchzip_core::archive::nested_kind(archive).is_some()
        } else {
            session::nested_offer(archive, written).is_some_and(|p| p == primary)
        };
        if !still {
            bail!(
                "'{}' is no longer an archive that can be extracted inside, so it may have \
                 been replaced. Extract it from its folder instead. Nothing was modified",
                archive.display()
            );
        }
    }
    send(Update::Checking);
    let (primary, paths) = session::locate(archive)?;
    // Refused before the writable open, which would finish a truncation
    // the last run left pending.
    if keep_archive && paths.exists() {
        session::keeps_archive(&Journal::load(&paths)?.0, true)?;
    }
    // "Extract here" opens for the folder named after the archive, the safe
    // choice, and moves next to the archive once its contents allow.
    let output = if here { Output::Default } else { output };
    let kept: HashSet<PathBuf>;
    let mut resumed = false;
    // Try to take the shared job without blocking: if a concurrent Test or
    // space-plan thread holds the lock, fall back to a fresh open instead of
    // stalling in Checking.
    let reused = match existing_job.and_then(|s| s.try_lock().ok().and_then(|mut g| g.take())) {
        Some(job) => {
            session::promote_for_extract(job, &primary, &paths, output.clone(), only.as_deref())?
        }
        None => None,
    };
    let opened = match reused {
        Some((job, out)) => State::Fresh(job, out),
        None => open(
            &primary,
            &paths,
            output,
            only.as_deref(),
            true,
            secret,
            counters,
            send,
        )?,
    };
    let (job, journal) = match opened {
        State::Orphan(mut journal) => {
            let warning = engine::finish_orphaned(&mut journal, &paths)?;
            send(Update::Extracted {
                selected: journal.only.is_some(),
                output: journal.output,
                keep: journal.keep,
                warning,
                nested: Vec::new(),
                nested_partial: false,
                written: Arc::default(),
            });
            return Ok(());
        }
        State::Resume(job, journal) => {
            resumed = true;
            // The journal remembers the files the person kept or asked to
            // see beside the archive's copy; neither is the run's.
            kept = journal
                .replace
                .as_ref()
                .map(|r| r.keep.iter().chain(r.both.iter()).cloned().collect())
                .unwrap_or_default();
            let keep = session::keeps_archive(&journal, keep_archive)?;
            let plan = session::plan(&job, &journal.output, true, keep_free, keep)?;
            if !plan.fits {
                send(Update::NoSpace(plan));
                return Ok(());
            }
            send(Update::Planned(plan));
            session::clear_uncommitted(&job, &journal.output)?;
            (job, journal)
        }
        State::Fresh(job, out) => {
            let out = match out.parent() {
                Some(next_to) if here && session::single_root(&job) => {
                    session::retarget(&job, next_to)?
                }
                _ => out,
            };
            if !keep_archive && let Some(why) = job.in_place_refusal() {
                anyhow::bail!(
                    "{why}. Turn off \"Remove the archive during extraction\" to extract it and \
                     keep the archive"
                );
            }
            let found = session::existing(&job, &out)?;
            let choices = if found.is_empty() {
                None
            } else {
                match existing {
                    Existing::Ask => {
                        let Some(c) = replace(&found, &out, !keep_archive) else {
                            // Closing the prompt is how to change one's mind; the
                            // window has its own translated sentence for it.
                            send(Update::Failed(Failure {
                                message: String::new(),
                                resumable: false,
                                cancelled: true,
                            }));
                            return Ok(());
                        };
                        Some(c)
                    }
                    Existing::Replace => Some(hatchzip_core::replace::Choices::default()),
                    Existing::Skip => Some(hatchzip_core::replace::Choices {
                        keep: found,
                        both: Vec::new(),
                    }),
                }
            };
            kept = choices
                .as_ref()
                .map(|c| c.keep.iter().chain(c.both.iter()).cloned().collect())
                .unwrap_or_default();
            let plan = session::plan(&job, &out, false, keep_free, keep_archive)?;
            if !plan.fits {
                send(Update::NoSpace(plan));
                return Ok(());
            }
            send(Update::Planned(plan));
            let sfv = session::check_sfv(&job.storage, &|| counters.stop.load(Ordering::Relaxed));
            if sfv.is_err() && counters.stop.load(Ordering::Relaxed) {
                send(Update::Paused);
                return Ok(());
            }
            sfv?;
            if verify_first {
                verify(&job, counters, send)
                    .context("the archive is damaged; no files were extracted")?;
                if counters.stop.load(Ordering::Relaxed) {
                    send(Update::Paused);
                    return Ok(());
                }
            }
            let journal = session::begin(&job, &paths, out, keep_archive, choices.as_ref())?;
            (job, journal)
        }
    };

    // Every file this run may write, before the job moves into the run. A
    // nested archive is one of these: a folder scan would also find archives
    // the person already had there.
    let candidates: Vec<PathBuf> = if nested_run.is_some() {
        Vec::new()
    } else {
        job.units
            .iter()
            .flat_map(|u| &u.items)
            .filter(|i| {
                i.kind == Kind::File && hatchzip_core::archive::may_be_nested_candidate(&i.path)
            })
            .map(|i| i.path.clone())
            .collect()
    };
    let output = journal.output.clone();
    let keep = journal.keep;
    let selected = journal.only.is_some();
    counters.total.store(journal.total_size, Ordering::Relaxed);
    counters.done.store(
        journal.total_size.saturating_sub(job.remaining_size()),
        Ordering::Relaxed,
    );
    // A kept archive never shrinks, so there is nothing to count down.
    if !keep {
        counters
            .archive
            .store(journal.committed_len, Ordering::Relaxed);
    }
    send(Update::Working {
        output: output.clone(),
        keep,
    });

    let (c1, c2) = (counters.clone(), counters.clone());
    let run = Run {
        job,
        journal,
        paths,
        stop: &counters.stop,
        progress: Progress {
            on_bytes: Box::new(move |n| {
                c1.done.fetch_add(n, Ordering::Relaxed);
            }),
            on_commit: Box::new(move |len| c2.archive.store(len, Ordering::Relaxed)),
        },
        keep_free,
    };
    match run.execute()? {
        Outcome::Finished(warning) => {
            counters.archive.store(0, Ordering::Relaxed);
            let (nested, written) = if candidates.is_empty() {
                (Vec::new(), Arc::default())
            } else {
                let parent_primary = session::locate(archive).ok().map(|(p, _)| p);
                let written_ordered: Vec<PathBuf> = candidates
                    .into_iter()
                    .filter(|path| !kept.contains(path))
                    .filter_map(|path| std::path::absolute(output.join(path)).ok())
                    .collect();
                let written: HashSet<PathBuf> = written_ordered.iter().cloned().collect();
                let mut seen = HashSet::new();
                let nested: Vec<PathBuf> = written_ordered
                    .into_iter()
                    .filter_map(|path| {
                        // A split set is one archive, named by its first volume,
                        // and only when the run wrote all of it; the parent
                        // archive is never offered back.
                        let primary = session::nested_offer(&path, &written)?;
                        if parent_primary.as_ref() == Some(&primary)
                            || !seen.insert(primary.clone())
                        {
                            return None;
                        }
                        Some(primary)
                    })
                    .collect();
                let written = if nested.is_empty() {
                    Arc::default()
                } else {
                    Arc::new(written)
                };
                (nested, written)
            };
            send(Update::Extracted {
                output,
                keep,
                selected,
                warning,
                nested_partial: resumed && !nested.is_empty(),
                nested,
                written,
            });
        }
        Outcome::Paused => send(Update::Paused),
    }
    Ok(())
}

fn test(
    archive: &Path,
    secret: Secret,
    existing_job: Option<&SharedJob>,
    counters: &Arc<Counters>,
    send: &dyn Fn(Update),
) -> Result<()> {
    send(Update::Checking);
    let (primary, paths) = session::locate(archive)?;
    let outcome = if let Some(shared) = existing_job
        && let Some(job) = shared.try_lock().ok().and_then(|mut guard| guard.take())
    {
        struct Restore<'a>(&'a SharedJob, Option<Job>);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                if let Some(job) = self.1.take()
                    && let Ok(mut guard) = self.0.lock()
                    && guard.is_none()
                {
                    *guard = Some(job);
                }
            }
        }
        let restore = Restore(shared, Some(job));
        let job = restore.1.as_ref().expect("job present");
        if session::can_reuse_for_test(job, &primary, &paths) {
            Some(run_test_job(job, counters, send)?)
        } else {
            None
        }
    } else {
        None
    };
    let outcome = match outcome {
        Some(outcome) => outcome,
        None => {
            let job = match open(
                &primary,
                &paths,
                Output::Default,
                None,
                false,
                secret,
                counters,
                send,
            )? {
                State::Fresh(job, _) => job,
                _ => bail!(
                    "this archive is partially extracted and cannot be tested. Resume or restore \
                     it first"
                ),
            };
            run_test_job(&job, counters, send)?
        }
    };
    match outcome {
        Some(count) => send(Update::Tested(count)),
        None => send(Update::Paused),
    }
    Ok(())
}

fn run_test_job(
    job: &Job,
    counters: &Arc<Counters>,
    send: &dyn Fn(Update),
) -> Result<Option<usize>> {
    let sfv = session::check_sfv(&job.storage, &|| counters.stop.load(Ordering::Relaxed));
    if sfv.is_err() && counters.stop.load(Ordering::Relaxed) {
        return Ok(None);
    }
    sfv?;
    verify(job, counters, send).context("the archive is damaged")?;
    Ok(Some(job.item_count()))
}

fn restore(archive: &Path, send: &dyn Fn(Update)) -> Result<()> {
    send(Update::Checking);
    let r = hatchzip_core::restore::restore(archive, None)?;
    send(Update::Restored {
        entries: r.entries,
        output: r.output,
        kept: r.kept,
        set_aside: r.set_aside,
    });
    Ok(())
}

fn verify(job: &Job, counters: &Arc<Counters>, send: &dyn Fn(Update)) -> Result<()> {
    counters
        .total
        .store(job.remaining_size(), Ordering::Relaxed);
    counters.done.store(0, Ordering::Relaxed);
    send(Update::Verifying);
    job.verify(&|n| {
        counters.done.fetch_add(n, Ordering::Relaxed);
    })
}

/// The engine's errors are written to follow "error:" on a terminal; on
/// their own they read better as a sentence.
pub fn sentence(message: &str) -> String {
    let mut chars = message.trim_end().chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if out.ends_with(|c: char| c.is_alphanumeric() || c == ')') {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn lowering_the_reserve_leaves_other_requests_alone() {
        let mut extract = Request::Extract {
            archive: "/games/game.zip".into(),
            output: Output::Default,
            keep_free: 2_000_000_000,
            verify_first: false,
            keep_archive: false,
            password: None,
            here: false,
            existing: Existing::Ask,
            only: None,
            nested: None,
            job: None,
        };
        assert!(extract.set_keep_free(500_000_000));
        match extract {
            Request::Extract { keep_free, .. } => assert_eq!(keep_free, 500_000_000),
            _ => panic!("still an extraction"),
        }
        let mut test = Request::Test {
            archive: "/games/game.zip".into(),
            password: None,
            job: None,
        };
        assert!(!test.set_keep_free(0));
    }

    #[test]
    fn cancelled_sfv_does_not_start_extraction() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let before = std::fs::read(&archive).unwrap();
        // A cancellation must be observed before even a wrong checksum is read.
        std::fs::write(dir.path().join("game.sfv"), "game.zip 00000000\n").unwrap();
        let counters = Arc::new(Counters::default());
        counters.stop.store(true, Ordering::Relaxed);
        let request = extract(&archive, Some(dir.path().join("out")), false);
        let updates = collect(&request, &counters);
        assert_eq!(updates, ["checking", "planned", "paused"]);
        assert!(!session::locate(&archive).unwrap().1.exists());
        assert_eq!(std::fs::read(&archive).unwrap(), before);
        assert!(!dir.path().join("out").exists());
    }

    #[test]
    fn cancelled_sfv_test_pauses_without_reporting_failure_or_success() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let before = std::fs::read(&archive).unwrap();
        std::fs::write(dir.path().join("game.sfv"), "game.zip 00000000\n").unwrap();
        let counters = Arc::new(Counters::default());
        counters.stop.store(true, Ordering::Relaxed);
        let request = Request::Test {
            archive: archive.clone(),
            password: None,
            job: None,
        };
        assert_eq!(collect(&request, &counters), ["checking", "paused"]);
        assert!(!session::locate(&archive).unwrap().1.exists());
        assert_eq!(std::fs::read(&archive).unwrap(), before);
    }

    #[test]
    fn errors_read_as_sentences() {
        assert_eq!(sentence("not a zip"), "Not a zip.");
        assert_eq!(
            sentence("pick another folder; or not."),
            "Pick another folder; or not."
        );
        assert_eq!(sentence(""), "");
    }

    fn zip_with(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let path = dir.join(name);
        let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (file, data) in files {
            w.start_file(*file, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
        path
    }

    fn inner_zip() -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        w.start_file("inside.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"inside").unwrap();
        w.finish().unwrap().into_inner()
    }

    fn person_zip() -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        w.start_file("mine.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"mine").unwrap();
        w.finish().unwrap().into_inner()
    }

    /// Only what this run wrote, and only a real archive with an archive
    /// name: a text file called `.zip` and a real ZIP called `.dat` are not
    /// offers.
    #[test]
    fn a_finished_extraction_reports_the_archives_inside() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(
            dir.path(),
            "game.zip",
            &[
                ("inner.zip", &inner),
                ("notes.zip", b"not an archive"),
                ("patch.dat", &inner),
            ],
        );
        let out = dir.path().join("out");
        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |_, _, _| panic!("nothing is replaced in a fresh folder"),
        );
        let nested = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted { nested, .. } => Some(nested),
                _ => None,
            })
            .expect("the extraction finished");
        assert_eq!(nested, [out.join("inner.zip")]);
    }

    /// Keep both leaves the person's file at the entry path and renames the
    /// run's copy beside it. The offer must follow the run's copy, not the
    /// person's file, so the entry path is not offered.
    #[test]
    fn a_kept_both_file_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(dir.path(), "game.zip", &[("inner.zip", &inner)]);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let person = person_zip();
        std::fs::write(out.join("inner.zip"), &person).unwrap();

        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |found, _, _| {
                Some(hatchzip_core::replace::Choices {
                    both: found.to_vec(),
                    ..Default::default()
                })
            },
        );
        let nested = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted { nested, .. } => Some(nested),
                _ => None,
            })
            .expect("the extraction finished");
        assert!(nested.is_empty(), "the person's file is not offered");
        assert_eq!(std::fs::read(out.join("inner.zip")).unwrap(), person);
    }

    /// A resumed run only knows the entries it still had, so the offer is
    /// marked partial; the archive left in the output is still offered.
    #[test]
    fn a_resumed_run_offers_the_remaining_archives_as_partial() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(
            dir.path(),
            "game.zip",
            &[("inner.zip", &inner), ("data/big.bin", &vec![7u8; 200_000])],
        );
        let out = dir.path().join("out");
        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        counters.stop.store(true, Ordering::Relaxed);
        run(
            &request,
            &counters,
            &|_| {},
            &mut |_| None,
            &mut |_, _, _| panic!("nothing is replaced in a fresh folder"),
        );

        counters.reset();
        let updates = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| updates.lock().unwrap().push(u),
            &mut |_| None,
            &mut |_, _, _| panic!("nothing is replaced in a fresh folder"),
        );
        let (nested, partial) = updates
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted {
                    nested,
                    nested_partial,
                    ..
                } => Some((nested, nested_partial)),
                _ => None,
            })
            .expect("the resumed extraction finished");
        assert_eq!(nested, [out.join("inner.zip")]);
        assert!(partial, "an earlier run may have left more");
    }

    /// A resume reads the replace choices from the journal: the person's
    /// kept file at a nested archive's path is still not the run's.
    #[test]
    fn a_resumed_run_remembers_the_file_it_kept() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(
            dir.path(),
            "game.zip",
            &[("inner.zip", &inner), ("data/big.bin", &vec![7u8; 200_000])],
        );
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let person = person_zip();
        std::fs::write(out.join("inner.zip"), &person).unwrap();
        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        counters.stop.store(true, Ordering::Relaxed);
        run(
            &request,
            &counters,
            &|_| {},
            &mut |_| None,
            &mut |found, _, _| {
                Some(hatchzip_core::replace::Choices {
                    keep: found.to_vec(),
                    ..Default::default()
                })
            },
        );

        counters.reset();
        let updates = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| updates.lock().unwrap().push(u),
            &mut |_| None,
            &mut |_, _, _| panic!("the journal decides"),
        );
        let nested = updates
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted { nested, .. } => Some(nested),
                _ => None,
            })
            .expect("the resumed extraction finished");
        assert!(nested.is_empty(), "the person's file is not offered");
        assert_eq!(std::fs::read(out.join("inner.zip")).unwrap(), person);
    }

    /// The person's own file at a nested archive's path is not this run's,
    /// so replacing it with Skip must not offer it as if it were.
    #[test]
    fn a_skipped_file_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(dir.path(), "game.zip", &[("inner.zip", &inner)]);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let person = person_zip();
        std::fs::write(out.join("inner.zip"), &person).unwrap();

        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |found, _, _| {
                Some(hatchzip_core::replace::Choices {
                    keep: found.to_vec(),
                    ..Default::default()
                })
            },
        );
        let nested = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted { nested, .. } => Some(nested),
                _ => None,
            })
            .expect("the extraction finished");
        assert!(nested.is_empty(), "the person's file is not offered");
        assert_eq!(std::fs::read(out.join("inner.zip")).unwrap(), person);
    }

    /// A `.zip` this run wrote next to the person's own `.z01` names a split
    /// set whose first part is theirs. Extracting it in place would remove
    /// their file, so it is not offered.
    #[test]
    fn a_set_whose_first_part_was_already_there_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let theirs = b"the first part of someone else's set".to_vec();
        std::fs::write(out.join("set.z01"), &theirs).unwrap();

        let inner = inner_zip();
        let archive = zip_with(dir.path(), "game.zip", &[("set.zip", &inner)]);
        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |_, _, _| panic!("nothing is replaced in a fresh folder"),
        );
        let nested = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted { nested, .. } => Some(nested),
                _ => None,
            })
            .expect("the extraction finished");
        assert!(nested.is_empty(), "the person's set is not offered");
        assert_eq!(std::fs::read(out.join("set.z01")).unwrap(), theirs);
        assert_eq!(std::fs::read(out.join("set.zip")).unwrap(), inner);
    }

    /// [`inner_zip`] as a native split ZIP laid out the way `zip -s` starts
    /// one: the split marker and every entry in `set.z01`, and the index
    /// alone in `set.zip`, the second and last disk.
    fn split_inner() -> [(&'static str, Vec<u8>); 2] {
        let zip = inner_zip();
        let short = |b: &[u8], i: usize| usize::from(u16::from_le_bytes([b[i], b[i + 1]]));
        let word = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let eocd = zip.len() - 22;
        let count = short(&zip, eocd + 10);
        let cd_len = word(&zip, eocd + 12);
        let cd_at = word(&zip, eocd + 16) as usize;
        let mut first = b"PK\x07\x08".to_vec();
        first.extend_from_slice(&zip[..cd_at]);
        let mut index = zip[cd_at..cd_at + cd_len as usize].to_vec();
        let mut at = 0;
        for _ in 0..count {
            // Every entry is on disk 0, behind the marker.
            let offset = word(&index, at + 42) + 4;
            index[at + 42..at + 46].copy_from_slice(&offset.to_le_bytes());
            at += 46 + short(&index, at + 28) + short(&index, at + 30) + short(&index, at + 32);
        }
        let count = u16::try_from(count).unwrap();
        // The end record: this is disk 1, the index starts on it, and it
        // holds every record.
        index.extend_from_slice(b"PK\x05\x06");
        for field in [1u16, 1, count, count] {
            index.extend_from_slice(&field.to_le_bytes());
        }
        index.extend_from_slice(&cd_len.to_le_bytes());
        index.extend_from_slice(&0u32.to_le_bytes());
        index.extend_from_slice(&0u16.to_le_bytes());
        [("set.z01", first), ("set.zip", index)]
    }

    /// What a finished extraction offers to extract inside, and the files it
    /// wrote, keeping the person's file at every path the run finds taken
    /// when `keep` is set.
    fn offered(request: &Request, keep: bool) -> (Vec<PathBuf>, Written) {
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |found, _, _| {
                assert!(keep, "nothing is replaced in a fresh folder");
                Some(hatchzip_core::replace::Choices {
                    keep: found.to_vec(),
                    ..Default::default()
                })
            },
        );
        seen.into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted {
                    nested, written, ..
                } => Some((nested, written)),
                _ => None,
            })
            .expect("the extraction finished")
    }

    /// Every one of `files` is in `dir` as it was written.
    fn assert_files(dir: &Path, files: &[(&str, &[u8])]) {
        for (name, bytes) in files {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), *bytes, "{name}");
        }
    }

    /// A native split ZIP the run wrote whole is one archive, offered by its
    /// `.z01`, whose split marker is no ZIP signature, and extracted as a
    /// set: every segment is gone afterwards.
    #[test]
    fn a_split_zip_inside_is_offered_once_and_extracted_as_a_set() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let archive = zip_with(dir.path(), "game.zip", &[(z01, &first), (zip, &last)]);
        let out = dir.path().join("out");
        let (nested, written) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert_eq!(nested, [out.join("set.z01")]);

        let (_, request) = crate::task_window::nested_job(&nested[0], written, false, 0, false);
        let counters = Arc::new(Counters::default());
        let updates = collect(&request, &counters);
        assert_eq!(
            std::fs::read(out.join("set/inside.txt")).unwrap(),
            b"inside",
            "{updates:?}"
        );
        assert!(
            !out.join(z01).exists() && !out.join(zip).exists(),
            "every segment is removed in place"
        );
    }

    /// The set was the run's when it was offered. A segment the person puts
    /// next to it before the job starts would be removed with it, so the job
    /// refuses the set and changes nothing.
    #[test]
    fn a_split_zip_that_gains_a_segment_before_its_job_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let archive = zip_with(dir.path(), "game.zip", &[(z01, &first), (zip, &last)]);
        let out = dir.path().join("out");
        let (nested, written) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert_eq!(nested, [out.join("set.z01")]);
        let theirs: &[u8] = b"the person's own second segment";
        std::fs::write(out.join("set.z02"), theirs).unwrap();

        let (_, request) = crate::task_window::nested_job(&nested[0], written, false, 0, false);
        let counters = Arc::new(Counters::default());
        let updates = collect(&request, &counters);
        assert_eq!(updates.len(), 1, "{updates:?}");
        assert!(updates[0].contains("no longer an archive"), "{updates:?}");
        assert_files(&out, &[(z01, &first), ("set.z02", theirs), (zip, &last)]);
        assert!(!out.join("set").exists(), "nothing was extracted");
    }

    /// A segment the person had, kept in place of the run's copy, would be
    /// removed with the set, so the set is not offered.
    #[test]
    fn a_split_zip_with_a_kept_segment_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let archive = zip_with(dir.path(), "game.zip", &[(z01, &first), (zip, &last)]);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let mut theirs = last.clone();
        theirs.extend_from_slice(b"the person's copy");
        std::fs::write(out.join(zip), &theirs).unwrap();

        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), true);
        assert!(nested.is_empty(), "the person's segment is not offered");
        assert_files(&out, &[(z01, &first), (zip, &theirs)]);
    }

    /// A `.zip` the run wrote that is a ZIP on its own still names the set
    /// of the person's `.z01` next to it, which is not offered.
    #[test]
    fn a_split_zip_whose_first_segment_is_the_persons_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, _)] = split_inner();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join(z01), &first).unwrap();
        let inner = inner_zip();
        let archive = zip_with(dir.path(), "game.zip", &[(zip, &inner)]);

        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert!(nested.is_empty(), "the person's set is not offered");
        assert_files(&out, &[(z01, &first), (zip, &inner)]);
    }

    /// The person's own `.z02` between the run's `.z01` and `.zip` makes the
    /// set partly theirs, so it is not offered.
    #[test]
    fn a_split_zip_with_the_persons_middle_segment_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let theirs: &[u8] = b"the person's own second segment";
        std::fs::write(out.join("set.z02"), theirs).unwrap();
        let archive = zip_with(dir.path(), "game.zip", &[(z01, &first), (zip, &last)]);

        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert!(
            nested.is_empty(),
            "a set partly the person's is not offered"
        );
        assert_files(&out, &[(z01, &first), ("set.z02", theirs), (zip, &last)]);
    }

    /// `.z01`, `.z03` and `.zip` are a set with a segment missing, not a set
    /// of three, so it is not offered.
    #[test]
    fn a_split_zip_missing_a_middle_segment_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let third: &[u8] = b"the third segment";
        let archive = zip_with(
            dir.path(),
            "game.zip",
            &[(z01, &first), ("set.z03", third), (zip, &last)],
        );
        let out = dir.path().join("out");
        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert!(nested.is_empty(), "a set with a hole is not offered");
        assert_files(&out, &[(z01, &first), ("set.z03", third), (zip, &last)]);
    }

    /// A `.z01` without its `.zip`, which holds the index, is no set.
    #[test]
    fn a_split_zip_first_segment_alone_is_not_offered_inside() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), _] = split_inner();
        let archive = zip_with(dir.path(), "game.zip", &[(z01, &first)]);
        let out = dir.path().join("out");
        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert!(nested.is_empty(), "a lone first segment is not offered");
        assert_files(&out, &[(z01, &first)]);
    }

    /// An archive with progress files next to it would resume from what they
    /// say, so neither a set nor a single archive with them is offered. An
    /// archive can't carry such files itself (it is refused), so they are
    /// already in the destination here.
    #[test]
    fn an_archive_with_progress_files_next_to_it_is_not_offered() {
        let dir = tempfile::tempdir().unwrap();
        let [(z01, first), (zip, last)] = split_inner();
        let inner = inner_zip();
        let journal: &[u8] = b"{}";
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let planted: [(&str, &[u8]); 2] =
            [("set.z01.hatchzip", journal), ("foo.zip.hatchzip", journal)];
        for (name, bytes) in planted {
            std::fs::write(out.join(name), bytes).unwrap();
        }
        let files: [(&str, &[u8]); 3] = [(z01, &first), (zip, &last), ("foo.zip", &inner)];
        let archive = zip_with(dir.path(), "game.zip", &files);
        let (nested, _) = offered(&extract(&archive, Some(out.clone()), false), false);
        assert!(nested.is_empty(), "{nested:?}");
        assert_files(&out, &files);
        assert_files(&out, &planted);
    }

    /// The file was an archive when it was offered. If it is replaced before
    /// the nested job starts, the job refuses it rather than opening the new
    /// file.
    #[test]
    fn a_nested_archive_replaced_before_it_starts_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inner.zip");
        let replaced = b"no longer an archive".to_vec();
        std::fs::write(&path, &replaced).unwrap();
        let mut request = extract(&path, Some(dir.path().join("out")), false);
        if let Request::Extract { nested, .. } = &mut request {
            *nested = Some(Arc::default());
        }
        let counters = Arc::new(Counters::default());
        let updates = collect(&request, &counters);
        assert_eq!(updates.len(), 1, "{updates:?}");
        assert!(updates[0].contains("no longer an archive"), "{updates:?}");
        assert_eq!(std::fs::read(&path).unwrap(), replaced);
    }

    fn make_zip(dir: &Path, password: Option<&str>) -> PathBuf {
        let path = dir.join("game.zip");
        let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let mut opts = zip::write::SimpleFileOptions::default();
        if let Some(p) = password {
            opts = opts.with_aes_encryption(zip::AesMode::Aes256, p);
        }
        w.add_directory("data/", zip::write::SimpleFileOptions::default())
            .unwrap();
        for i in 0..20 {
            w.start_file(format!("data/file{i}.bin"), opts).unwrap();
            w.write_all(&vec![i as u8; 10_000 + i * 100]).unwrap();
        }
        w.finish().unwrap();
        path
    }

    fn name(u: Update) -> String {
        match u {
            Update::Checking => "checking".to_string(),
            Update::Unlocked(p) => format!("unlocked {p}"),
            Update::Planned(_) => "planned".to_string(),
            Update::NoSpace(_) => "no space".to_string(),
            Update::Verifying => "verifying".to_string(),
            Update::Working { keep: false, .. } => "working".to_string(),
            Update::Working { keep: true, .. } => "working, keeping the archive".to_string(),
            Update::Paused => "paused".to_string(),
            Update::Extracted { keep: false, .. } => "extracted".to_string(),
            Update::Extracted { keep: true, .. } => "extracted, archive kept".to_string(),
            Update::Tested(n) => format!("tested {n}"),
            Update::Restored {
                entries,
                kept: false,
                set_aside: 0,
                ..
            } => format!("restored {entries}"),
            Update::Restored {
                entries,
                kept: false,
                set_aside,
                ..
            } => format!("restored {entries}, {set_aside} set aside"),
            Update::Restored { kept: true, .. } => "progress discarded".to_string(),
            Update::Failed(f) if f.cancelled => "failed: cancelled".to_string(),
            Update::Failed(f) => format!("failed: {}", f.message),
        }
    }

    #[test]
    fn a_paused_run_gives_the_archive_back() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let counters = Arc::new(Counters::default());
        // Paused before the first batch: the journal exists, so the archive
        // counts as half extracted.
        let request = extract(&archive, Some(dir.path().join("out")), false);
        counters.stop.store(true, Ordering::Relaxed);
        collect(&request, &counters);
        assert!(session::locate(&archive).unwrap().1.exists());

        let restore = Request::Restore {
            archive: archive.clone(),
        };
        assert_eq!(collect(&restore, &counters), ["checking", "restored 21"]);
        assert!(!session::locate(&archive).unwrap().1.exists());
        // A normal archive again: testing it needs no journal.
        counters.reset();
        let test = Request::Test {
            archive,
            password: None,
            job: None,
        };
        assert_eq!(
            collect(&test, &counters),
            ["checking", "verifying", "tested 21"]
        );
    }

    /// Runs `request`, answering password prompts from `answers` in order
    /// and recording whether each prompt said the last one was wrong.
    fn collect_asking(
        request: &Request,
        counters: &Arc<Counters>,
        answers: &[Option<&str>],
    ) -> (Vec<String>, Vec<bool>) {
        let seen = Mutex::new(Vec::new());
        let mut asked = Vec::new();
        let mut answers = answers.iter();
        run(
            request,
            counters,
            &|u| seen.lock().unwrap().push(name(u)),
            &mut |wrong| {
                asked.push(wrong);
                answers.next().copied().flatten().map(str::to_string)
            },
            &mut |found, _, _| panic!("asked to replace {} files", found.len()),
        );
        (seen.into_inner().unwrap(), asked)
    }

    /// Runs `request`, answering the replace prompt with `yes` and recording
    /// how many files each prompt counted.
    fn collect_replacing(
        request: &Request,
        counters: &Arc<Counters>,
        yes: bool,
    ) -> (Vec<String>, Vec<usize>) {
        let seen = Mutex::new(Vec::new());
        let mut asked = Vec::new();
        run(
            request,
            counters,
            &|u| seen.lock().unwrap().push(name(u)),
            &mut |_| None,
            &mut |found, _, _| {
                asked.push(found.len());
                yes.then(Default::default)
            },
        );
        (seen.into_inner().unwrap(), asked)
    }

    fn collect(request: &Request, counters: &Arc<Counters>) -> Vec<String> {
        let (updates, asked) = collect_asking(request, counters, &[]);
        assert!(asked.is_empty(), "a plain archive never asks");
        updates
    }

    fn extract(archive: &Path, out: Option<PathBuf>, verify_first: bool) -> Request {
        Request::Extract {
            archive: archive.to_path_buf(),
            output: out.map_or(Output::Default, Output::Named),
            keep_free: 0,
            verify_first,
            keep_archive: false,
            password: None,
            here: false,
            existing: Existing::Ask,
            only: None,
            nested: None,
            job: None,
        }
    }

    fn keep(archive: &Path, out: Option<PathBuf>) -> Request {
        Request::Extract {
            archive: archive.to_path_buf(),
            output: out.map_or(Output::Default, Output::Named),
            keep_free: 0,
            verify_first: false,
            keep_archive: true,
            password: None,
            here: false,
            existing: Existing::Ask,
            only: None,
            nested: None,
            job: None,
        }
    }

    /// Keeping the archive goes through the same steps, pauses and resumes
    /// the same way, and leaves the archive exactly as it was.
    #[test]
    fn a_kept_archive_pauses_resumes_and_stays_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let before = std::fs::read(&archive).unwrap();
        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());

        counters.stop.store(true, Ordering::Relaxed);
        assert_eq!(
            collect(&keep(&archive, Some(out.clone())), &counters),
            [
                "checking",
                "planned",
                "working, keeping the archive",
                "paused"
            ]
        );
        assert!(session::locate(&archive).unwrap().1.exists());

        // Resumed without asking to keep it: the journal decides.
        counters.reset();
        assert_eq!(
            collect(&extract(&archive, None, false), &counters),
            [
                "checking",
                "planned",
                "working, keeping the archive",
                "extracted, archive kept"
            ]
        );
        assert_eq!(std::fs::read(&archive).unwrap(), before);
        assert_eq!(counters.archive.load(Ordering::Relaxed), 0);
        assert_eq!(std::fs::read_dir(out.join("data")).unwrap().count(), 20);
        assert!(!session::locate(&archive).unwrap().1.exists());
    }

    /// Paused while keeping the archive, then stopped for good: nothing to
    /// rebuild, only the progress goes.
    #[test]
    fn giving_up_on_a_kept_archive_discards_the_progress() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let before = std::fs::read(&archive).unwrap();
        let counters = Arc::new(Counters::default());
        counters.stop.store(true, Ordering::Relaxed);
        collect(&keep(&archive, Some(dir.path().join("out"))), &counters);

        let restore = Request::Restore {
            archive: archive.clone(),
        };
        assert_eq!(
            collect(&restore, &counters),
            ["checking", "progress discarded"]
        );
        assert_eq!(std::fs::read(&archive).unwrap(), before);
        assert!(!session::locate(&archive).unwrap().1.exists());
    }

    #[test]
    fn test_then_extract_a_real_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let counters = Arc::new(Counters::default());

        let updates = collect(
            &Request::Test {
                archive: archive.clone(),
                password: None,
                job: None,
            },
            &counters,
        );
        assert_eq!(updates, ["checking", "verifying", "tested 21"]);
        assert_eq!(
            counters.done.load(Ordering::Relaxed),
            counters.total.load(Ordering::Relaxed)
        );

        counters.reset();
        let out = dir.path().join("out");
        let updates = collect(&extract(&archive, Some(out.clone()), true), &counters);
        assert_eq!(
            updates,
            ["checking", "planned", "verifying", "working", "extracted"]
        );
        assert!(!archive.exists());
        assert_eq!(
            std::fs::read(out.join("data/file3.bin")).unwrap(),
            vec![3u8; 10_300]
        );
        assert_eq!(
            counters.done.load(Ordering::Relaxed),
            counters.total.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn extracts_next_to_other_files_and_over_them_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        std::fs::write(dir.path().join("notes.txt"), b"mine").unwrap();
        let counters = Arc::new(Counters::default());
        // The folder holds the archive and a file of its own: extract here.
        let here = extract(&archive, Some(dir.path().to_path_buf()), false);
        assert_eq!(
            collect(&here, &counters),
            ["checking", "planned", "working", "extracted"]
        );
        assert_eq!(
            std::fs::read(dir.path().join("notes.txt")).unwrap(),
            b"mine"
        );
        assert!(dir.path().join("data/file19.bin").exists());

        // Again, now every file would land on one that is there: asked once,
        // with the real count, and a no changes nothing.
        std::fs::write(dir.path().join("data/file3.bin"), b"old").unwrap();
        let again = make_zip(dir.path(), None);
        let request = extract(&again, Some(dir.path().to_path_buf()), false);
        counters.reset();
        let (updates, asked) = collect_replacing(&request, &counters, false);
        assert_eq!(asked, [20]);
        assert_eq!(updates, ["checking", "failed: cancelled"]);
        assert!(again.exists(), "a refused run leaves the archive alone");
        assert_eq!(
            std::fs::read(dir.path().join("data/file3.bin")).unwrap(),
            b"old"
        );

        counters.reset();
        let (updates, asked) = collect_replacing(&request, &counters, true);
        assert_eq!(asked, [20]);
        assert_eq!(updates, ["checking", "planned", "working", "extracted"]);
        assert!(!again.exists());
        assert_eq!(
            std::fs::read(dir.path().join("data/file3.bin")).unwrap(),
            vec![3u8; 10_300]
        );
        assert!(!hatchzip_core::replace::folder(dir.path()).exists());
    }

    /// "When a file already exists" set to Replace or Skip answers for every
    /// file without asking, as `--replace` and `--skip-existing` do.
    #[test]
    fn existing_files_are_replaced_or_kept_without_asking_when_set() {
        for existing in [Existing::Replace, Existing::Skip] {
            let dir = tempfile::tempdir().unwrap();
            let archive = make_zip(dir.path(), None);
            let out = dir.path().join("out");
            std::fs::create_dir_all(out.join("data")).unwrap();
            std::fs::write(out.join("data/file3.bin"), b"old").unwrap();
            let mut request = extract(&archive, Some(out.clone()), false);
            if let Request::Extract { existing: e, .. } = &mut request {
                *e = existing;
            }
            let counters = Arc::new(Counters::default());
            let (updates, asked) = collect_replacing(&request, &counters, false);
            assert!(asked.is_empty(), "{existing:?} never asks");
            assert_eq!(updates, ["checking", "planned", "working", "extracted"]);
            let kept = std::fs::read(out.join("data/file3.bin")).unwrap();
            match existing {
                Existing::Skip => assert_eq!(kept, b"old"),
                _ => assert_eq!(kept, vec![3u8; 10_300]),
            }
            assert!(out.join("data/file19.bin").exists());
            assert!(!hatchzip_core::replace::folder(&out).exists());
        }
    }

    /// Paused after the files were moved aside, then stopped for good: they
    /// go back, and the resumed run is not asked again.
    #[test]
    fn a_paused_replacing_run_resumes_without_asking_or_gives_the_files_back() {
        for give_back in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let archive = make_zip(dir.path(), None);
            let out = dir.path().join("out");
            std::fs::create_dir_all(out.join("data")).unwrap();
            std::fs::write(out.join("data/file7.bin"), b"old").unwrap();
            let request = extract(&archive, Some(out.clone()), false);
            let counters = Arc::new(Counters::default());

            counters.stop.store(true, Ordering::Relaxed);
            let (updates, asked) = collect_replacing(&request, &counters, true);
            assert_eq!(asked, [1]);
            assert_eq!(updates, ["checking", "planned", "working", "paused"]);
            assert!(!out.join("data/file7.bin").exists(), "moved aside");

            counters.reset();
            if give_back {
                let restore = Request::Restore { archive };
                assert_eq!(collect(&restore, &counters), ["checking", "restored 21"]);
                assert_eq!(std::fs::read(out.join("data/file7.bin")).unwrap(), b"old");
            } else {
                let (updates, asked) = collect_replacing(&request, &counters, false);
                assert!(asked.is_empty(), "the journal decides");
                assert_eq!(updates, ["checking", "planned", "working", "extracted"]);
                assert_eq!(
                    std::fs::read(out.join("data/file7.bin")).unwrap(),
                    vec![7u8; 10_700]
                );
            }
            assert!(!hatchzip_core::replace::folder(&out).exists());
        }
    }

    #[test]
    fn a_stop_before_the_first_batch_pauses_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let request = extract(&archive, Some(out.clone()), false);

        counters.stop.store(true, Ordering::Relaxed);
        assert_eq!(
            collect(&request, &counters),
            ["checking", "planned", "working", "paused"]
        );
        // Paused before anything was truncated: the journal is there to
        // continue from.
        assert!(archive.exists());
        assert!(session::locate(&archive).unwrap().1.exists());

        counters.reset();
        assert_eq!(
            collect(&request, &counters),
            ["checking", "planned", "working", "extracted"]
        );
        assert!(!archive.exists());
        assert_eq!(std::fs::read_dir(out.join("data")).unwrap().count(), 20);
    }

    #[test]
    fn not_enough_space_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let counters = Arc::new(Counters::default());
        let request = Request::Extract {
            archive: archive.clone(),
            output: Output::Default,
            keep_free: u64::MAX / 4,
            verify_first: false,
            keep_archive: false,
            password: None,
            here: false,
            existing: Existing::Ask,
            only: None,
            nested: None,
            job: None,
        };
        assert_eq!(collect(&request, &counters), ["checking", "no space"]);
        assert!(!session::locate(&archive).unwrap().1.exists());
    }

    #[test]
    fn failures_say_what_happened() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("notes.zip");
        std::fs::write(&bogus, b"not an archive").unwrap();
        let counters = Arc::new(Counters::default());
        let request = Request::Test {
            archive: bogus,
            password: None,
            job: None,
        };
        let updates = collect(&request, &counters);
        assert_eq!(updates.len(), 2);
        assert!(updates[1].starts_with("failed: "), "{updates:?}");
    }

    #[test]
    fn asks_for_a_password_until_it_is_right() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), Some("hunter2"));
        let counters = Arc::new(Counters::default());
        let test = Request::Test {
            archive: archive.clone(),
            password: None,
            job: None,
        };
        let (updates, asked) = collect_asking(&test, &counters, &[Some("nope"), Some("hunter2")]);
        assert_eq!(asked, [false, true], "first needed, then wrong");
        assert_eq!(
            updates,
            ["checking", "unlocked hunter2", "verifying", "tested 21"]
        );

        // Closing the prompt gives up without touching anything.
        let mut request = extract(&archive, Some(dir.path().join("out")), false);
        let (updates, _) = collect_asking(&request, &counters, &[None]);
        assert_eq!(updates, ["checking", "failed: cancelled"]);
        assert!(archive.exists());

        // A remembered password isn't asked for again.
        request.set_password("hunter2".into());
        counters.reset();
        let (updates, asked) = collect_asking(&request, &counters, &[]);
        assert!(asked.is_empty());
        assert_eq!(updates, ["checking", "planned", "working", "extracted"]);
        assert_eq!(
            std::fs::read(dir.path().join("out/data/file7.bin")).unwrap(),
            vec![7u8; 10_700]
        );
    }

    #[test]
    #[ignore]
    fn bench_compressed_tar_handoff() {
        use std::process::Command;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir(&src).unwrap();
        // 32 MiB of repetitive text compresses small and takes measurable CPU to decode.
        let line = b"The quick brown fox jumps over the lazy dog 0123456789abcdef\n";
        let mut payload = Vec::with_capacity(4 * 1024 * 1024);
        while payload.len() < 4 * 1024 * 1024 {
            payload.extend_from_slice(line);
        }
        for i in 0..8 {
            std::fs::write(src.join(format!("chunk_{i}.txt")), &payload).unwrap();
        }
        let archive = dir.path().join("sample.tar.gz");
        let status = Command::new("tar")
            .args([
                "-czf",
                archive.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                ".",
            ])
            .status()
            .expect("tar command available");
        assert!(status.success());
        let archive_size = std::fs::metadata(&archive).unwrap().len();

        let (primary, paths) = session::locate(&archive).unwrap();
        let load_reads = Arc::new(Reads::default());
        let t_load = Instant::now();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &load_reads,
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh state");
        };
        let load_elapsed = t_load.elapsed();
        let load_bytes = load_reads.done.load(Ordering::Relaxed);
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        // Measure Test startup (from start of work::run until Update::Verifying).
        let counters = Arc::new(Counters::default());
        let test_req = Request::Test {
            archive: archive.clone(),
            password: None,
            job: Some(shared.clone()),
        };
        let t_test = Instant::now();
        let test_startup = Mutex::new(None);
        let opens_before_test = session::open_count();
        run(
            &test_req,
            &counters,
            &|u| {
                if matches!(u, Update::Verifying) {
                    *test_startup.lock().unwrap() = Some(t_test.elapsed());
                }
            },
            &mut |_| None,
            &mut |_, _, _| None,
        );
        let test_opens = session::open_count() - opens_before_test;
        let test_startup = test_startup.lock().unwrap().unwrap();
        assert_eq!(test_opens, 0, "test should reuse open job");

        // Measure Extract startup (from start of work::run until Update::Working).
        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let extract_req = Request::Extract {
            archive: archive.clone(),
            output: Output::Named(out),
            keep_free: 0,
            verify_first: false,
            keep_archive: true,
            password: None,
            here: false,
            existing: Existing::Replace,
            only: None,
            nested: None,
            job: Some(shared),
        };
        let t_ext = Instant::now();
        let extract_startup = Mutex::new(None);
        let opens_before_extract = session::open_count();
        run(
            &extract_req,
            &counters,
            &|u| {
                if matches!(u, Update::Working { .. }) {
                    *extract_startup.lock().unwrap() = Some(t_ext.elapsed());
                }
            },
            &mut |_| None,
            &mut |_, _, _| None,
        );
        let extract_opens = session::open_count() - opens_before_extract;
        let extract_startup = extract_startup.lock().unwrap().unwrap();
        assert_eq!(extract_opens, 0, "extract should reuse open job");

        println!(
            "bench_compressed_tar_handoff (archive={} bytes): load={:?} (read {} bytes), test_to_verifying={:?} (opens={}), extract_to_working={:?} (opens={})",
            archive_size,
            load_elapsed,
            load_bytes,
            test_startup,
            test_opens,
            extract_startup,
            extract_opens
        );
    }

    #[test]
    fn reusing_open_job_avoids_reopening_for_test_and_extract() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        // Test borrows the open job without calling session::open and leaves it reusable.
        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let test_req = Request::Test {
            archive: archive.clone(),
            password: None,
            job: Some(shared.clone()),
        };
        assert_eq!(
            collect(&test_req, &counters),
            ["checking", "verifying", "tested 21"]
        );
        assert_eq!(
            session::open_count() - opens_before,
            0,
            "test must reuse the open read-only job"
        );
        assert!(
            shared.lock().unwrap().is_some(),
            "test must leave the job available for back/extract"
        );

        // Extract promotes the same job in place without calling session::open.
        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let mut ext_req = extract(&archive, Some(out.clone()), false);
        ext_req.set_job(shared);
        assert_eq!(
            collect(&ext_req, &counters),
            ["checking", "planned", "working", "extracted"]
        );
        assert_eq!(
            session::open_count() - opens_before,
            0,
            "extract must promote the open job without reopening"
        );
        assert!(!archive.exists());
        assert_eq!(
            std::fs::read(out.join("data/file7.bin")).unwrap(),
            vec![7u8; 10_700]
        );
    }

    #[test]
    fn reusing_open_job_supports_partial_selection_without_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let archive = make_zip(dir.path(), None);
        let before = std::fs::read(&archive).unwrap();
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let req = Request::Extract {
            archive: archive.clone(),
            output: Output::Named(out.clone()),
            keep_free: 0,
            verify_first: false,
            keep_archive: true,
            password: None,
            here: false,
            existing: Existing::Ask,
            only: Some(vec![PathBuf::from("data/file3.bin")]),
            nested: None,
            job: Some(shared),
        };
        assert_eq!(
            collect(&req, &counters),
            [
                "checking",
                "planned",
                "working, keeping the archive",
                "extracted, archive kept"
            ]
        );
        assert_eq!(
            session::open_count() - opens_before,
            0,
            "partial extract must reuse the open job"
        );
        assert_eq!(std::fs::read(&archive).unwrap(), before);
        assert_eq!(
            std::fs::read(out.join("data/file3.bin")).unwrap(),
            vec![3u8; 10_300]
        );
        assert!(!out.join("data/file0.bin").exists());
    }

    #[test]
    fn modified_archive_between_load_and_extract_falls_back_to_fresh_open() {
        let dir = tempfile::tempdir().unwrap();
        let archive = zip_with(dir.path(), "game.zip", &[("old.txt", b"old")]);
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        // Replace the archive on disk with a different length and contents.
        let _ = zip_with(
            dir.path(),
            "game.zip",
            &[("new.txt", b"fresh replacement payload")],
        );

        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let mut req = keep(&archive, Some(out.clone()));
        req.set_job(shared);
        assert_eq!(
            collect(&req, &counters),
            [
                "checking",
                "planned",
                "working, keeping the archive",
                "extracted, archive kept"
            ]
        );
        assert_eq!(
            session::open_count() - opens_before,
            1,
            "stale archive must fall back to a fresh open"
        );
        assert_eq!(
            std::fs::read(out.join("new.txt")).unwrap(),
            b"fresh replacement payload"
        );
        assert!(!out.join("old.txt").exists());
    }

    #[test]
    fn journal_added_between_load_and_test_falls_back_to_fresh_open() {
        let dir = tempfile::tempdir().unwrap();
        let archive = zip_with(dir.path(), "game.zip", &[("a.txt", b"hello")]);
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        // A journal appears next to the archive after load.
        std::fs::write(&paths.journal, b"{}").unwrap();

        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let req = Request::Test {
            archive: archive.clone(),
            password: None,
            job: Some(shared),
        };
        let updates = collect(&req, &counters);
        assert_eq!(
            session::open_count() - opens_before,
            1,
            "journal presence must trigger fallback to fresh open"
        );
        assert!(updates.last().is_some_and(|u| u.starts_with("failed: ")));
    }

    #[test]
    fn extract_does_not_block_when_shared_job_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let archive = zip_with(dir.path(), "game.zip", &[("a.txt", b"hello")]);
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        // Simulate an in-flight Test holding the SharedJob mutex.
        let _held = shared.lock().unwrap();

        let out = dir.path().join("out");
        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let mut req = keep(&archive, Some(out.clone()));
        req.set_job(shared.clone());
        assert_eq!(
            collect(&req, &counters),
            [
                "checking",
                "planned",
                "working, keeping the archive",
                "extracted, archive kept"
            ]
        );
        assert_eq!(
            session::open_count() - opens_before,
            1,
            "locked SharedJob must fall back to a fresh open instead of blocking"
        );
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"hello");
    }

    #[test]
    fn test_does_not_hold_shared_job_mutex_during_verification() {
        let dir = tempfile::tempdir().unwrap();
        let archive = zip_with(dir.path(), "game.zip", &[("a.txt", b"hello")]);
        let (primary, paths) = session::locate(&archive).unwrap();
        let (State::Fresh(job, _), _) = session::open_encrypted(
            &primary,
            &paths,
            Output::Default,
            None,
            false,
            None,
            &Arc::default(),
            |_| None,
        )
        .unwrap() else {
            panic!("expected fresh job");
        };
        let shared: SharedJob = Arc::new(Mutex::new(Some(job)));

        let counters = Arc::new(Counters::default());
        let opens_before = session::open_count();
        let saw_verifying = AtomicBool::new(false);
        let saw_tested = AtomicBool::new(false);
        let req = Request::Test {
            archive: archive.clone(),
            password: None,
            job: Some(shared.clone()),
        };
        run(
            &req,
            &counters,
            &|u| match u {
                Update::Verifying => {
                    saw_verifying.store(true, Ordering::Relaxed);
                    // Space-plan threads use blocking `lock()`; the mutex must
                    // not be held while `run_test_job` is running.
                    let guard = shared
                        .try_lock()
                        .expect("SharedJob mutex must not be held during verification");
                    assert!(
                        guard.is_none(),
                        "Job should be taken out of SharedJob while testing"
                    );
                }
                Update::Tested(1) => {
                    saw_tested.store(true, Ordering::Relaxed);
                    // Job must already be restored before Tested is delivered.
                    let guard = shared
                        .try_lock()
                        .expect("SharedJob mutex must be unlocked when Tested is sent");
                    assert!(
                        guard.is_some(),
                        "Job should be restored to SharedJob before Tested is sent"
                    );
                }
                _ => {}
            },
            &mut |_| None,
            &mut |_, _, _| None,
        );
        assert!(saw_verifying.load(Ordering::Relaxed));
        assert!(saw_tested.load(Ordering::Relaxed));
        assert_eq!(
            session::open_count() - opens_before,
            0,
            "Test should still reuse the open Job without reopening"
        );
        assert!(shared.lock().unwrap().is_some());
    }

    #[test]
    fn extraction_without_nested_archives_sends_empty_written_set() {
        let dir = tempfile::tempdir().unwrap();
        let archive = zip_with(
            dir.path(),
            "plain.zip",
            &[("a.txt", b"hello"), ("sub/b.txt", b"world")],
        );
        let out = dir.path().join("out");
        let request = extract(&archive, Some(out), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |_, _, _| panic!("nothing is replaced in a fresh folder"),
        );
        let (nested, written) = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted {
                    nested, written, ..
                } => Some((nested, written)),
                _ => None,
            })
            .expect("the extraction finished");
        assert!(nested.is_empty());
        assert!(
            written.is_empty(),
            "written set should stay empty when there are no nested offers"
        );
    }

    #[test]
    fn skip_existing_excludes_skipped_nested_archives_and_preserves_order() {
        let dir = tempfile::tempdir().unwrap();
        let inner = inner_zip();
        let archive = zip_with(
            dir.path(),
            "bundle.zip",
            &[
                ("b.zip", &inner),
                ("a.zip", &inner),
                ("skip.zip", &inner),
                ("readme.txt", b"hi"),
            ],
        );
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let person = person_zip();
        std::fs::write(out.join("skip.zip"), &person).unwrap();

        let request = extract(&archive, Some(out.clone()), false);
        let counters = Arc::new(Counters::default());
        let seen = Mutex::new(Vec::new());
        run(
            &request,
            &counters,
            &|u| seen.lock().unwrap().push(u),
            &mut |_| None,
            &mut |found, _, _| {
                Some(hatchzip_core::replace::Choices {
                    keep: found.to_vec(),
                    ..Default::default()
                })
            },
        );
        let (nested, written) = seen
            .into_inner()
            .unwrap()
            .into_iter()
            .find_map(|u| match u {
                Update::Extracted {
                    nested, written, ..
                } => Some((nested, written)),
                _ => None,
            })
            .expect("the extraction finished");
        assert_eq!(nested, [out.join("a.zip"), out.join("b.zip")]);
        assert!(!written.contains(&out.join("skip.zip")));
        assert!(written.contains(&out.join("a.zip")));
        assert!(written.contains(&out.join("b.zip")));
    }

    #[test]
    fn queued_nested_archive_deleted_before_worker_runs_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("vanished.zip");
        let mut written = HashSet::new();
        written.insert(missing.clone());
        let req = Request::Extract {
            archive: missing.clone(),
            output: Output::Computed(dir.path().join("vanished")),
            only: None,
            keep_archive: false,
            keep_free: 0,
            verify_first: false,
            password: None,
            here: false,
            existing: Default::default(),
            nested: Some(Arc::new(written)),
            job: None,
        };
        let counters = Arc::new(Counters::default());
        let updates = collect(&req, &counters);
        assert!(
            updates.iter().any(|u| u.starts_with("failed:")),
            "deleted nested archive must fail cleanly on worker: {updates:?}"
        );
    }
}
