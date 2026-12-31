//! Vector checks, KAT runs and "Run all" of the Vectors and KAT tab. The work is done
//! without the [`Session`], so it can run on its own thread; the results are then taken
//! into the session and the log.

use super::{
    Done, KatData, KatRow, KatRun, RegRow, Session, VectorRow, done, first_diff, kat_algorithms,
    kat_file,
};
use crate::log::{self, Took};
use calc_core::kat::{
    KatRecord, SigKatRecord, load_sig_kat, mismatches, parse_rsp, replay, replay_sig,
    sig_mismatches,
};
use calc_core::sig::with_large_stack;
use calc_core::testvec::{self, VectorReport};
use calc_core::{SIGNATURES, kem_by_name, sig_by_name};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// What to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckTask {
    /// Replay a KAT file (first `limit` records, all if `None`).
    Kat {
        /// Algorithm.
        alg: String,
        /// The file.
        file: PathBuf,
        /// Records.
        limit: Option<usize>,
    },
    /// Check every vector folder under this one (the CLI's `testdata`).
    Vectors(PathBuf),
    /// Every vector folder under `vectors`, and the first `records` KAT records of each
    /// algorithm with a KAT file under `base`.
    All {
        /// Folder of vector folders.
        vectors: PathBuf,
        /// Repository root.
        base: PathBuf,
        /// Records per KAT file.
        records: usize,
    },
}

/// Shared by a check and the window.
#[derive(Default)]
struct Progress {
    done: AtomicUsize,
    total: AtomicUsize,
    stop: AtomicBool,
}

impl Progress {
    fn expect(&self, n: usize) {
        self.total.fetch_add(n, Ordering::Relaxed);
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// `f` of every item, until the user stops.
    fn each<T, R>(&self, items: impl IntoIterator<Item = T>, mut f: impl FnMut(T) -> R) -> Vec<R> {
        let mut out = Vec::new();
        for i in items {
            if self.stopped() {
                break;
            }
            out.push(f(i));
            self.done.fetch_add(1, Ordering::Relaxed);
        }
        out
    }
}

type VectorsResult = Result<(Vec<VectorRow>, Duration), String>;
type KatResult = Result<KatRun, String>;

/// What a check computed.
enum Computed {
    Kat(String, KatResult),
    Vectors(PathBuf, VectorsResult),
    /// `None`: the KAT file is missing.
    All(
        PathBuf,
        VectorsResult,
        Vec<(&'static str, Option<KatResult>)>,
    ),
}

/// A running check.
pub struct CheckJob {
    /// What is checked.
    pub task: CheckTask,
    progress: Arc<Progress>,
    handle: JoinHandle<Computed>,
}

impl CheckJob {
    /// Records and folders done, and how many there are.
    #[must_use]
    pub fn progress(&self) -> (usize, usize) {
        (
            self.progress.done.load(Ordering::Relaxed),
            self.progress.total.load(Ordering::Relaxed),
        )
    }

    /// Asks the check to end after the current record.
    pub fn stop(&self) {
        self.progress.stop.store(true, Ordering::Relaxed);
    }
}

fn compute(task: CheckTask, p: &Progress) -> Computed {
    match task {
        CheckTask::Kat { alg, file, limit } => {
            let r = kat(&alg, &file, limit, p);
            Computed::Kat(alg, r)
        }
        CheckTask::Vectors(root) => {
            let r = vectors(&root, p);
            Computed::Vectors(root, r)
        }
        CheckTask::All {
            vectors: root,
            base,
            records,
        } => {
            let v = vectors(&root, p);
            let kats = kat_algorithms()
                .filter_map(|a| kat_file(a).map(|f| (a, base.join(f))))
                .map(|(a, f)| {
                    (
                        a,
                        f.is_file().then(|| {
                            if p.stopped() {
                                Err("stopped".into())
                            } else {
                                kat(a, &f, Some(records), p)
                            }
                        }),
                    )
                });
            let kats = kats.collect();
            Computed::All(root, v, kats)
        }
    }
}

fn vectors(root: &Path, p: &Progress) -> VectorsResult {
    let vs = testvec::load_all(root).map_err(|e| e.to_string())?;
    if vs.is_empty() {
        return Err(format!(
            "{}: no vector folders (with alg.txt)",
            root.display()
        ));
    }
    p.expect(vs.len());
    let row = |v: &testvec::VectorDir| VectorRow {
        name: v.name(),
        alg: v.alg.clone(),
        result: testvec::check(v).map_err(|e| e.to_string()),
    };
    Ok(log::timed(|| p.each(&vs, row)))
}

fn kat(alg: &str, file: &Path, limit: Option<usize>, p: &Progress) -> KatResult {
    let limit = limit.unwrap_or(usize::MAX);
    let (rows, wanted) = if SIGNATURES.contains(&alg) {
        with_large_stack(|| replay_sig_file(alg, file, limit, p))?
    } else {
        replay_kem_file(alg, file, limit, p)?
    };
    let stopped = rows.len() < wanted;
    Ok(KatRun {
        alg: alg.to_string(),
        rows,
        stopped,
    })
}

/// The rows, and how many there would be without a stop.
type Rows = Result<(Vec<KatRow>, usize), String>;

fn replay_kem_file(alg: &str, file: &Path, limit: usize, p: &Progress) -> Rows {
    let kem = kem_by_name(alg).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut recs = parse_rsp(&text).map_err(|e| e.to_string())?;
    recs.truncate(limit);
    let n = recs.len();
    p.expect(n);
    let row = |rec: KatRecord| {
        let (got, took) = log::timed(|| replay(kem.as_ref(), &rec));
        let got = got.map_err(|e| format!("count {}: {e}", rec.count))?;
        Ok(KatRow {
            bad: mismatches(&rec, &got),
            data: KatData::Kem(rec, got),
            took,
        })
    };
    p.each(recs, row)
        .into_iter()
        .collect::<Result<_, String>>()
        .map(|r| (r, n))
}

fn replay_sig_file(alg: &str, file: &Path, limit: usize, p: &Progress) -> Rows {
    let alg = sig_by_name(alg).map_err(|e| e.to_string())?;
    let mut recs = load_sig_kat(file).map_err(|e| e.to_string())?;
    recs.truncate(limit);
    let n = recs.len();
    p.expect(n);
    let row = |rec: SigKatRecord| {
        let (got, took) = log::timed(|| replay_sig(alg.as_ref(), &rec));
        let got = got.map_err(|e| format!("count {}: {e}", rec.count))?;
        Ok(KatRow {
            bad: sig_mismatches(&rec, &got),
            data: KatData::Sig(rec, got),
            took,
        })
    };
    p.each(recs, row)
        .into_iter()
        .collect::<Result<_, String>>()
        .map(|r| (r, n))
}

const fn ok(b: bool) -> &'static str {
    if b { "ok" } else { "FAIL" }
}

impl Session {
    /// Starts a check on its own thread; [`Session::check_tick`] takes the result.
    pub fn check_start(&mut self, task: CheckTask) {
        if self.check.is_some() {
            return;
        }
        let progress = Arc::new(Progress::default());
        let (t, p) = (task.clone(), progress.clone());
        let handle = std::thread::spawn(move || compute(t, &p));
        self.check = Some(CheckJob {
            task,
            progress,
            handle,
        });
    }

    /// Once per frame: takes the result of a finished check, and tells which one it was.
    pub fn check_tick(&mut self) -> Option<CheckTask> {
        if !self.check.as_ref()?.handle.is_finished() {
            return None;
        }
        let job = self.check.take()?;
        match job.handle.join() {
            Ok(c) => self.take_check(c),
            Err(_) => self
                .log
                .push("check", "", "the check failed".into(), None, true),
        }
        Some(job.task)
    }

    fn take_check(&mut self, c: Computed) {
        match c {
            Computed::Kat(alg, r) => self.take_kat(&alg, r),
            Computed::Vectors(root, r) => self.take_vectors(&root, r),
            Computed::All(root, v, kats) => self.take_all(&root, v, kats),
        }
    }

    /// Runs a check and waits for it.
    #[cfg(any(test, feature = "shot"))]
    pub fn check_now(&mut self, task: CheckTask) {
        self.take_check(compute(task, &Progress::default()));
    }

    /// Checks every vector folder under `root` and waits.
    #[cfg(any(test, feature = "shot"))]
    pub fn run_vectors(&mut self, root: &Path) {
        self.check_now(CheckTask::Vectors(root.into()));
    }

    /// Replays a KAT file for `alg` and waits.
    #[cfg(any(test, feature = "shot"))]
    pub fn run_kat(&mut self, alg: &str, file: &Path, limit: Option<usize>) {
        self.check_now(CheckTask::Kat {
            alg: alg.into(),
            file: file.into(),
            limit,
        });
    }

    /// The regression run; waits.
    #[cfg(any(test, feature = "shot"))]
    pub fn run_all(&mut self, vectors: &Path, base: &Path, records: usize) {
        self.check_now(CheckTask::All {
            vectors: vectors.into(),
            base: base.into(),
            records,
        });
    }

    fn take_vectors(&mut self, root: &Path, r: VectorsResult) {
        let r = r.and_then(|(rows, took)| {
            for row in &rows {
                let (detail, err) = match &row.result {
                    Ok(rep) => (
                        format!(
                            "answer {}, keygen {}, round trip {}",
                            ok(rep.answer),
                            ok(rep.keygen_pk),
                            ok(rep.round_trip)
                        ),
                        !rep.passed(),
                    ),
                    Err(e) => (e.clone(), true),
                };
                self.log.push("vector", &row.name, detail, None, err);
            }
            self.vectors = rows;
            let good = self
                .vectors
                .iter()
                .filter(|r| r.result.as_ref().is_ok_and(VectorReport::passed))
                .count();
            let all = self.vectors.len();
            if good == all && all > 0 {
                Ok(done(format!("{good}/{all} passed"), took))
            } else {
                Err(format!("{good}/{all} passed"))
            }
        });
        self.log_result("vectors", &root.display().to_string(), r);
    }

    fn take_kat(&mut self, alg: &str, r: KatResult) {
        let r = r.and_then(|run| {
            for row in run.rows.iter().filter(|r| !r.bad.is_empty()) {
                let d = row.bad.iter().map(|n| {
                    let (e, g) = row.data.pair(n);
                    let hash = if row.data.is_hash(n) {
                        " (SHA-256)"
                    } else {
                        ""
                    };
                    first_diff(e, g).map_or_else(
                        || (*n).to_string(),
                        |d| format!("{n}{hash} at byte {}", d.at),
                    )
                });
                let d = d.collect::<Vec<_>>().join(", ");
                self.log.push(
                    "kat",
                    alg,
                    format!("count {}: {d}", row.data.count()),
                    None,
                    true,
                );
            }
            let runs: Vec<Duration> = run.rows.iter().map(|r| r.took).collect();
            let stopped = if run.stopped { "stopped: " } else { "" };
            let msg = format!(
                "{stopped}{}/{} records passed (time per record)",
                run.passed(),
                run.rows.len()
            );
            let good = run.passed() == run.rows.len() && !run.rows.is_empty();
            self.kat = Some(run);
            if good {
                Ok(Done {
                    detail: msg,
                    took: Some(Took::from_runs(&runs)),
                })
            } else {
                Err(msg)
            }
        });
        self.log_result("kat", alg, r);
    }

    fn take_all(
        &mut self,
        root: &Path,
        v: VectorsResult,
        kats: Vec<(&'static str, Option<KatResult>)>,
    ) {
        let keep = self.kat.take();
        self.vectors.clear();
        self.take_vectors(root, v);
        let good = self
            .vectors
            .iter()
            .filter(|r| r.result.as_ref().is_ok_and(VectorReport::passed))
            .count();
        let mut out = vec![RegRow {
            name: format!("test vectors ({})", root.display()),
            passed: good,
            checked: self.vectors.len(),
            error: self
                .vectors
                .is_empty()
                .then(|| "no vector folders".to_string()),
        }];
        for (alg, r) in kats {
            let row = |passed, checked, error| RegRow {
                name: format!("KAT {alg}"),
                passed,
                checked,
                error,
            };
            let Some(r) = r else {
                out.push(row(
                    0,
                    0,
                    Some(format!("{} not found", kat_file(alg).unwrap_or_default())),
                ));
                continue;
            };
            self.kat = None;
            self.take_kat(alg, r);
            out.push(match &self.kat {
                None => row(0, 0, Some(self.log.last_text())),
                Some(k) => row(
                    k.passed(),
                    k.rows.len(),
                    k.stopped.then(|| "stopped".into()),
                ),
            });
        }
        let total = out.len();
        let good = out
            .iter()
            .filter(|r| r.error.is_none() && r.passed == r.checked)
            .count();
        self.regression = out;
        self.kat = keep;
        let text = format!("{good}/{total} groups passed");
        let r = if good == total {
            Ok(Done {
                detail: text,
                took: None,
            })
        } else {
            Err(text)
        };
        self.log_result("run all", "regression", r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn wait(s: &mut Session) -> CheckTask {
        loop {
            if let Some(t) = s.check_tick() {
                return t;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A KAT run in the background: progress, result, and a stop that keeps what was done.
    #[test]
    fn a_kat_runs_in_the_background_and_stops() {
        let file = repo().join(kat_file("aimer-128f").unwrap());
        if !file.is_file() {
            eprintln!("SKIP: {} not found", file.display());
            return;
        }
        let mut s = Session::default();
        let task = |alg: &str, limit| CheckTask::Kat {
            alg: alg.into(),
            file: repo().join(kat_file(alg).unwrap()),
            limit,
        };
        s.check_start(task("aimer-128f", Some(3)));
        s.check_start(CheckTask::Vectors(repo()));
        assert_eq!(
            wait(&mut s),
            task("aimer-128f", Some(3)),
            "the second start is ignored"
        );
        let k = s.kat.as_ref().unwrap();
        assert_eq!(
            (k.passed(), k.rows.len(), k.stopped),
            (3, 3, false),
            "{}",
            s.log.text(false)
        );

        s.check_start(task("aimer-256s", None));
        while s.check.as_ref().unwrap().progress().0 < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(s.check.as_ref().unwrap().progress().1, 100);
        s.check.as_ref().unwrap().stop();
        wait(&mut s);
        let k = s.kat.as_ref().unwrap();
        assert!(k.stopped && k.rows.len() >= 2 && k.rows.len() < 100 && k.passed() == k.rows.len());
        assert!(
            s.log.last_text().contains("stopped: "),
            "{}",
            s.log.last_text()
        );

        s.check_start(CheckTask::Kat {
            alg: "aimer-128f".into(),
            file: "none.txt".into(),
            limit: None,
        });
        wait(&mut s);
        assert!(s.last_failed());
    }
}
