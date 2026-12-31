//! The log panel's data: one line per operation, with wall-clock time (ms) and the
//! time the operation took (ms, µs resolution). Never holds secret values: only
//! lengths, match results, and short prefixes of public values.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// One log line.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Local time of day, `HH:MM:SS.mmm`.
    pub time: String,
    /// Operation (`keygen`, `encap ×100`, ...).
    pub op: String,
    /// Algorithm or file the operation was on.
    pub subject: String,
    /// What came out (sizes, match, error message).
    pub detail: String,
    /// Time the operation took, if measured.
    pub took: Option<Took>,
    /// The operation failed.
    pub error: bool,
    /// Result of a signature verification. "Not valid" is a result, not an error.
    pub verdict: Option<bool>,
}

/// Measured time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Took {
    /// One run, in ms.
    Once(f64),
    /// Repeated runs: median, min, max in ms.
    Repeated { median: f64, min: f64, max: f64 },
}

impl Took {
    /// Stats of repeated runs (`runs` must not be empty).
    #[must_use]
    pub fn from_runs(runs: &[Duration]) -> Self {
        let mut ms: Vec<f64> = runs.iter().map(|d| d.as_secs_f64() * 1e3).collect();
        ms.sort_by(f64::total_cmp);
        if ms.len() == 1 {
            return Self::Once(ms[0]);
        }
        let n = ms.len();
        let median = if n % 2 == 1 {
            ms[n / 2]
        } else {
            f64::midpoint(ms[n / 2 - 1], ms[n / 2])
        };
        Self::Repeated {
            median,
            min: ms[0],
            max: ms[n - 1],
        }
    }

    /// `0.412 ms` or `median 0.281  min 0.270  max 0.402 ms`.
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::Once(t) => format!("{t:.3} ms"),
            Self::Repeated { median, min, max } => {
                format!("median {median:.3}  min {min:.3}  max {max:.3} ms")
            }
        }
    }
}

/// Runs `f` and returns its result and how long it took.
pub fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed())
}

impl Entry {
    /// The line as text (for copy and save).
    #[must_use]
    pub fn line(&self) -> String {
        let took = self.took.map(Took::text).unwrap_or_default();
        let res = if let Some(valid) = self.verdict {
            if valid { "VALID" } else { "NOT VALID" }
        } else if self.error {
            "ERROR"
        } else if self.op == "info" {
            ""
        } else {
            "OK"
        };
        format!(
            "{}  {:<11} {:<24} {:<44} {:>12}  {res}",
            self.time, self.op, self.subject, self.detail, took
        )
    }
}

/// Short prefix of a public value for the log: first 8 bytes in hex.
#[must_use]
pub fn prefix(bytes: &[u8]) -> String {
    let n = bytes.len().min(8);
    let more = if bytes.len() > n { "…" } else { "" };
    format!("{}{more}", hex::encode(&bytes[..n]))
}

/// The log.
#[derive(Debug, Default)]
pub struct Log {
    /// Lines, oldest first.
    pub entries: Vec<Entry>,
    /// Lines ever added, also those cleared or dropped since (for readers that follow
    /// the log, such as the Guide window).
    pub total: u64,
}

/// Most lines kept; older ones are dropped.
pub const MAX_ENTRIES: usize = 5000;

impl Log {
    /// Adds a line stamped with the local time.
    pub fn push(
        &mut self,
        op: &str,
        subject: &str,
        detail: String,
        took: Option<Took>,
        error: bool,
    ) {
        self.add(op, subject, detail, took, error, None);
    }

    /// Adds the result of a signature verification.
    pub fn push_verdict(
        &mut self,
        op: &str,
        subject: &str,
        detail: String,
        took: Option<Took>,
        valid: bool,
    ) {
        self.add(op, subject, detail, took, false, Some(valid));
    }

    fn add(
        &mut self,
        op: &str,
        subject: &str,
        detail: String,
        took: Option<Took>,
        error: bool,
        verdict: Option<bool>,
    ) {
        let time = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
        self.entries.push(Entry {
            time,
            op: op.into(),
            subject: subject.into(),
            detail,
            took,
            error,
            verdict,
        });
        self.total += 1;
        if self.entries.len() > MAX_ENTRIES {
            self.entries.drain(..self.entries.len() - MAX_ENTRIES);
        }
    }

    /// Adds an informational line without a result column.
    pub fn info(&mut self, text: &str) {
        self.push("info", "", text.into(), None, false);
    }

    /// Removes all lines.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The last line.
    #[cfg(test)]
    #[must_use]
    pub fn last(&self) -> Option<&Entry> {
        self.entries.last()
    }

    /// The detail of the last line (empty if none).
    #[must_use]
    pub fn last_text(&self) -> String {
        self.entries
            .last()
            .map(|e| e.detail.clone())
            .unwrap_or_default()
    }

    /// All lines (or only errors) as text.
    #[must_use]
    pub fn text(&self, errors_only: bool) -> String {
        let mut s = String::new();
        for e in self.entries.iter().filter(|e| !errors_only || e.error) {
            let _ = writeln!(s, "{}", e.line());
        }
        s
    }
}

/// `release build` or `debug build (timings 10-50x slower)`.
#[must_use]
pub const fn build_kind() -> &'static str {
    if cfg!(debug_assertions) {
        "debug build: timings are 10-50x slower"
    } else {
        "release build"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_of_runs() {
        let d = |us| Duration::from_micros(us);
        assert_eq!(Took::from_runs(&[d(412)]).text(), "0.412 ms");
        let t = Took::from_runs(&[d(300), d(100), d(200), d(400)]);
        assert_eq!(
            t,
            Took::Repeated {
                median: 0.25,
                min: 0.1,
                max: 0.4
            }
        );
        assert_eq!(t.text(), "median 0.250  min 0.100  max 0.400 ms");
    }

    #[test]
    fn log_lines() {
        let mut l = Log::default();
        l.push(
            "encap",
            "smaug-t-3",
            "ct 992 B".into(),
            Some(Took::Once(0.287)),
            false,
        );
        l.push("load", "pk.pem", "bad".into(), None, true);
        let e = l.last().unwrap();
        assert_eq!(e.time.len(), "14:02:31.482".len());
        assert!(l.text(false).lines().count() == 2 && l.text(true).lines().count() == 1);
        assert!(l.text(false).contains("0.287 ms  OK"));
        assert_eq!(prefix(&[0xab; 20]), "abababababababab…");
        assert_eq!(prefix(&[1, 2]), "0102");
        l.clear();
        assert!(l.last().is_none());
    }
}
