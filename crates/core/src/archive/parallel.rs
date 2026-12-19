//! Bounded parallel ordered prefetch pipeline for multi-block compressed tar
//! streams (`.tar.xz`, `.tar.zst`, `.tar.bz2`).
//!
//! Independent blocks or frames are decoded concurrently on worker threads
//! while the consumer drains verified results in strict archive order. Both
//! in-flight block count and total buffered uncompressed bytes are capped so
//! memory stays bounded; dropping the pipeline cancels workers promptly and
//! joins every thread.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use anyhow::Result;

/// Default total uncompressed bytes buffered ahead of the consumer.
pub(crate) const DEFAULT_BYTE_BUDGET: usize = 64 * 1024 * 1024;

/// Default maximum uncompressed size of a single prefetched block or frame.
/// Blocks larger than this fall back to direct serial streaming so a single
/// huge block never spikes memory.
pub(crate) const DEFAULT_MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Default worker thread count for compressed tar operations.
pub(crate) fn default_threads() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

struct Shared<O> {
    next_dispatch: usize,
    next_consume: usize,
    in_flight: usize,
    buffered_bytes: usize,
    ready: BTreeMap<usize, Result<O>>,
    stopped_at: Option<usize>,
    cancelled: bool,
    panic_err: Option<String>,
}

struct Inner<O> {
    state: Mutex<Shared<O>>,
    work_cv: Condvar,
    ready_cv: Condvar,
}

/// Ordered parallel prefetch queue over `0..total`.
pub(crate) struct Prefetch<O: Send + 'static> {
    inner: Arc<Inner<O>>,
    total: usize,
    handles: Vec<JoinHandle<()>>,
}

impl<O: Send + 'static> Prefetch<O> {
    /// Spawns up to `threads.min(total)` workers to execute `decode(idx, &mut scratch)`
    /// for `idx in 0..total`, bounded by `max_in_flight` and `byte_budget`.
    /// `byte_len` reports the buffered byte size of each decoded item.
    pub(crate) fn spawn<S, Init, Decode, ByteLen>(
        total: usize,
        threads: usize,
        byte_budget: usize,
        init_scratch: Init,
        decode: Decode,
        byte_len: ByteLen,
    ) -> Self
    where
        S: 'static,
        Init: Fn() -> S + Send + Sync + 'static,
        Decode: Fn(usize, &mut S) -> Result<O> + Send + Sync + 'static,
        ByteLen: Fn(&O) -> usize + Send + Sync + 'static,
    {
        let workers = threads.clamp(1, total.max(1));
        let max_in_flight = (workers * 2).max(2);
        let inner = Arc::new(Inner {
            state: Mutex::new(Shared {
                next_dispatch: 0,
                next_consume: 0,
                in_flight: 0,
                buffered_bytes: 0,
                ready: BTreeMap::new(),
                stopped_at: None,
                cancelled: false,
                panic_err: None,
            }),
            work_cv: Condvar::new(),
            ready_cv: Condvar::new(),
        });

        let init_scratch = Arc::new(init_scratch);
        let decode = Arc::new(decode);
        let byte_len = Arc::new(byte_len);

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let inner = Arc::clone(&inner);
            let init_scratch = Arc::clone(&init_scratch);
            let decode = Arc::clone(&decode);
            let byte_len = Arc::clone(&byte_len);
            handles.push(thread::spawn(move || {
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut scratch = init_scratch();
                    loop {
                        let idx = {
                            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if st.cancelled {
                                    return;
                                }
                                let stop = st.stopped_at.unwrap_or(total);
                                if st.next_dispatch >= stop {
                                    return;
                                }
                                let is_head = st.next_dispatch == st.next_consume;
                                let slots_ok = st.in_flight < max_in_flight;
                                let bytes_ok = is_head || st.buffered_bytes < byte_budget;
                                if slots_ok && bytes_ok {
                                    let idx = st.next_dispatch;
                                    st.next_dispatch += 1;
                                    st.in_flight += 1;
                                    break idx;
                                }
                                st = inner.work_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                        };

                        let res = decode(idx, &mut scratch);
                        let bytes = res.as_ref().map_or(0, &*byte_len);

                        let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.cancelled {
                            st.in_flight = st.in_flight.saturating_sub(1);
                            return;
                        }
                        if res.is_err() {
                            st.stopped_at = Some(st.stopped_at.map_or(idx, |e| e.min(idx)));
                            inner.work_cv.notify_all();
                        }
                        st.buffered_bytes = st.buffered_bytes.saturating_add(bytes);
                        st.ready.insert(idx, res);
                        if idx == st.next_consume {
                            inner.ready_cv.notify_one();
                        }
                    }
                }));
                if run.is_err() {
                    let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.cancelled = true;
                    st.panic_err
                        .get_or_insert_with(|| "parallel worker panicked".to_string());
                    inner.work_cv.notify_all();
                    inner.ready_cv.notify_all();
                }
            }));
        }

        Self {
            inner,
            total,
            handles,
        }
    }

    /// Receives the next item in strict index order. Returns `None` once all
    /// `total` items have been consumed.
    pub(crate) fn recv<ByteLen>(&mut self, byte_len: ByteLen) -> Option<Result<O>>
    where
        ByteLen: Fn(&O) -> usize,
    {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.next_consume >= self.total {
            return None;
        }
        if st.cancelled {
            return st.panic_err.take().map(|msg| Err(anyhow::anyhow!("{msg}")));
        }
        let want = st.next_consume;
        while !st.ready.contains_key(&want) {
            if st.cancelled {
                return st.panic_err.take().map(|msg| Err(anyhow::anyhow!("{msg}")));
            }
            st = self
                .inner
                .ready_cv
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
        let res = st.ready.remove(&want)?;
        st.next_consume += 1;
        st.in_flight = st.in_flight.saturating_sub(1);
        let bytes = res.as_ref().map_or(0, byte_len);
        st.buffered_bytes = st.buffered_bytes.saturating_sub(bytes);
        if res.is_err() {
            st.cancelled = true;
        }
        self.inner.work_cv.notify_all();
        Some(res)
    }
}

impl<O: Send + 'static> Drop for Prefetch<O> {
    fn drop(&mut self) {
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.cancelled = true;
            st.ready.clear();
            self.inner.work_cv.notify_all();
            self.inner.ready_cv.notify_all();
        }
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn yields_items_in_strict_order_and_respects_error_ordering() {
        let mut p = Prefetch::spawn(
            8,
            4,
            DEFAULT_BYTE_BUDGET,
            || (),
            |idx, _| {
                // Reverse sleep so later indices finish before earlier ones.
                thread::sleep(Duration::from_millis((8 - idx) as u64 * 5));
                if idx == 3 {
                    anyhow::bail!("err at 3");
                }
                if idx == 5 {
                    anyhow::bail!("err at 5");
                }
                Ok(vec![idx as u8; 16])
            },
            Vec::len,
        );

        for i in 0..3 {
            let got = p.recv(Vec::len).unwrap().unwrap();
            assert_eq!(got, vec![i as u8; 16]);
        }
        let err = p.recv(Vec::len).unwrap().unwrap_err();
        assert!(err.to_string().contains("err at 3"), "{err}");
        // After error, consumer stops cleanly.
        assert!(p.recv(Vec::len).is_none());
    }

    #[test]
    fn early_drop_cancels_and_joins_workers_promptly() {
        let started = Arc::new(AtomicUsize::new(0));
        let started_w = Arc::clone(&started);
        let mut p = Prefetch::spawn(
            100,
            4,
            1024,
            || (),
            move |idx, _| {
                started_w.fetch_add(1, Ordering::Relaxed);
                Ok(vec![idx as u8; 512])
            },
            Vec::len,
        );
        let first = p.recv(Vec::len).unwrap().unwrap();
        assert_eq!(first, vec![0u8; 512]);
        drop(p);
        // Because byte_budget is 1024 and max_in_flight is 8, dropping after 1 item
        // should prevent dispatching all 100 items.
        assert!(started.load(Ordering::Relaxed) < 50);
    }

    #[test]
    fn worker_panic_does_not_deadlock_recv() {
        let mut p: Prefetch<Vec<u8>> = Prefetch::spawn(
            4,
            2,
            DEFAULT_BYTE_BUDGET,
            || (),
            |idx, _| {
                if idx == 1 {
                    panic!("simulated worker panic");
                }
                Ok(vec![idx as u8; 8])
            },
            Vec::len,
        );
        let mut saw_err = false;
        while let Some(res) = p.recv(Vec::len) {
            if let Err(e) = res {
                assert!(e.to_string().contains("panicked"), "{e}");
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "expected worker panic to surface as an error");
    }
}
