//! The Guide window's content: test paths for the KEM, Hybrid and Signature tabs, one
//! step per action, and how far the user got. A step is done when its action shows up
//! in the log (or, for a step that checks a result, when the session shows it), so
//! the guide follows what the user clicks and never clicks for them.

use crate::log::Entry;
use crate::session::sig::{SigRole, SignMode, Target as SigTarget};
use crate::session::{Role, Session};

/// The tab a set of paths belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    /// KEM tab.
    Kem,
    /// Hybrid tab.
    Hybrid,
    /// Signature tab.
    Sig,
    /// Vectors and KAT tab.
    Vectors,
}

/// What the step checks look at: the session and the Vectors and KAT tab's choices.
pub struct View<'a> {
    /// The session.
    pub s: &'a Session,
    /// Test vectors (not Official KAT) is chosen in the Vectors and KAT tab.
    pub vectors: bool,
    /// The folder of test vectors.
    pub folder: &'a str,
}

/// The folder of test vectors the program starts with.
pub const DEFAULT_FOLDER: &str = "apps/kpqc-cli/testdata";

impl Area {
    const fn index(self) -> usize {
        match self {
            Self::Kem => 0,
            Self::Hybrid => 1,
            Self::Sig => 2,
            Self::Vectors => 3,
        }
    }

    /// Name in the window title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Kem => "KEM",
            Self::Hybrid => "Hybrid",
            Self::Sig => "Signature",
            Self::Vectors => "Vectors and KAT",
        }
    }

    /// The paths of this tab.
    #[must_use]
    pub const fn paths(self) -> &'static [Path] {
        match self {
            Self::Kem => KEM,
            Self::Hybrid => HYBRID,
            Self::Sig => SIG,
            Self::Vectors => VECTORS,
        }
    }
}

/// A control the current step asks for; it gets an outline in the left panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spot {
    /// Algorithm list (KEM, Signature) or the "P-256 +" list (Hybrid).
    Algorithm,
    /// Role buttons.
    Role,
    /// KeyGen button.
    KeyGen,
    /// Rand / Seed next to KeyGen.
    KeySource,
    /// Timer next to KeyGen.
    TimeKeyGen,
    /// Encap button.
    Encap,
    /// Rand m / Fix m next to Encap.
    EncapInput,
    /// Timer next to Encap.
    TimeEncap,
    /// Decap button.
    Decap,
    /// Timer next to Decap.
    TimeDecap,
    /// Flip ct byte (KEM) or Flip ct_PQ (Hybrid).
    FlipCt,
    /// Flip eph_pk (Hybrid).
    FlipEph,
    /// Compare KDFs (Hybrid).
    CompareKdfs,
    /// Sign button.
    Sign,
    /// Rand / Det / KAT next to Sign.
    SignMode,
    /// Timer next to Sign.
    TimeSign,
    /// Verify button.
    Verify,
    /// The list of what Flip byte changes.
    FlipTarget,
    /// Flip byte (Signature).
    FlipByte,
    /// Restore button (Signature).
    Restore,
    /// The Vectors and KAT tab button.
    VectorsTab,
    /// Official KAT / Test vectors.
    Source,
    /// Run KAT.
    RunKat,
    /// Check (test vectors).
    Check,
    /// The folder button of the test vectors.
    Folder,
    /// Run all (regression).
    RunAll,
}

/// When a step counts as done.
#[derive(Clone, Copy)]
pub enum Done {
    /// A log line of this operation without an error.
    Op(&'static str),
    /// A log line of this operation, error or not.
    Tried(&'static str),
    /// A timing line (`op ×N`) of this operation.
    Timed(&'static str),
    /// A verification with this result.
    Verdict(bool),
    /// An info line containing this text.
    Info(&'static str),
    /// The session or the tab shows this.
    State(fn(&View) -> bool),
}

impl Done {
    fn matches(self, e: &Entry) -> bool {
        let op = e.op.as_str();
        match self {
            Self::Op(o) => op == o && !e.error,
            Self::Tried(o) => op == o,
            Self::Timed(o) => !e.error && op.strip_prefix(o).is_some_and(|r| r.starts_with(" ×")),
            Self::Verdict(v) => op == "verify" && e.verdict == Some(v),
            Self::Info(t) => op == "info" && e.detail.contains(t),
            Self::State(_) => false,
        }
    }
}

/// One step: what to do, where, and when it is done.
pub struct Step {
    /// What to do (one line).
    pub text: &'static str,
    /// The control to outline.
    pub spot: Option<Spot>,
    /// When it is done.
    pub done: Done,
}

/// One test path.
pub struct Path {
    /// Name in the list.
    pub title: &'static str,
    /// What the path shows (one sentence).
    pub about: &'static str,
    /// The steps, in order.
    pub steps: &'static [Step],
    /// What to look at when all steps are done.
    pub note: &'static str,
    /// A command for the other side, made from the session (copy button).
    pub cli: Option<fn(&Session) -> String>,
}

const fn step(text: &'static str, spot: Spot, done: Done) -> Step {
    Step {
        text,
        spot: Some(spot),
        done,
    }
}

const fn look(text: &'static str, done: Done) -> Step {
    Step {
        text,
        spot: None,
        done,
    }
}

const KEYGEN: Step = step(
    "Click KeyGen: pk and sk fill in.",
    Spot::KeyGen,
    Done::Op("keygen"),
);
const ENCAP: Step = step(
    "Click Encap: ct and the sender's shared key appear.",
    Spot::Encap,
    Done::Op("encap"),
);
const DECAP: Step = step(
    "Click Decap: the receiver's shared key appears.",
    Spot::Decap,
    Done::Op("decap"),
);
const DECAP_ANY: Step = step("Click Decap.", Spot::Decap, Done::Tried("decap"));
const SAME_KEY: Step = look(
    "Check the Shared key badge: sender = receiver.",
    Done::State(|v| v.s.ss_match() == Some(true)),
);
const OTHER_KEM: Step = step(
    "Pick another algorithm.",
    Spot::Algorithm,
    Done::Op("select"),
);
const TIME_ENCAP: Step = step(
    "Click the timer next to Encap: N runs, timed.",
    Spot::TimeEncap,
    Done::Timed("encap"),
);
const SAVE_PK: Step = look(
    "Save pk with the disk icon of Public key, and give the file to the sender.",
    Done::Op("save"),
);
const LOAD_CT: Step = look(
    "Load the ct you get back with the folder icon of Ciphertext.",
    Done::Op("load"),
);
const EXPECTED: Step = look(
    "Paste the sender's shared key into Expected: the badge shows = expected.",
    Done::State(|v| v.s.expected_match() == Some(true)),
);
const RUN_KAT: Step = step(
    "In Vectors and KAT, choose Official KAT and this algorithm, then click Run KAT.",
    Spot::VectorsTab,
    Done::Op("kat"),
);

/// Damaged ciphertext: another key (implicit rejection) or an error (explicit).
fn rejected(v: &View) -> bool {
    let s = v.s;
    s.ss_match() == Some(false)
        || s.log
            .entries
            .last()
            .is_some_and(|e| e.op == "decap" && e.error)
}

fn kem_cli(s: &Session) -> String {
    format!(
        "kpqc-calc kem encap --alg {} --pk \"@pk.pem\" --ct-out ct.bin",
        s.alg
    )
}

fn hybrid_cli(s: &Session) -> String {
    let (kem, kdf) = s.hybrid_parts().map_or_else(
        || ("smaug-t-3".into(), "hkdf-sha256"),
        |(p, k)| (p, k.name()),
    );
    format!("kpqc-calc hybrid encap --kem {kem} --kdf {kdf} --pk \"@pk.pem\" --ct-out ct.bin")
}

fn sig_cli(s: &Session) -> String {
    format!(
        "kpqc-calc sig verify --alg {} --pk \"@pk.pem\" --msg \"@message.bin\" --sig \"@sig.pem\"",
        s.sig.alg
    )
}

/// KEM tab.
pub const KEM: &[Path] = &[
    Path {
        title: "Basic path",
        about: "Make a key pair, encapsulate, decapsulate, and check that both sides got the same shared key.",
        steps: &[
            step(
                "Set Role to Both.",
                Spot::Role,
                Done::State(|v| v.s.role == Role::Both),
            ),
            KEYGEN,
            ENCAP,
            DECAP,
            SAME_KEY,
        ],
        note: "The eye icon (Secrets hidden) shows the key values; the badges work while they are hidden.",
        cli: None,
    },
    Path {
        title: "Tamper with ct",
        about: "Change one byte of the ciphertext and see how the KEM rejects it.",
        steps: &[
            KEYGEN,
            ENCAP,
            step(
                "Click Flip ct byte: the last byte of ct changes.",
                Spot::FlipCt,
                Done::Op("flip ct"),
            ),
            DECAP_ANY,
            look(
                "See the result: sender ≠ receiver, or an error.",
                Done::State(rejected),
            ),
        ],
        note: "SMAUG-T and ML-KEM return another shared key (implicit rejection); NTRU+ returns an \
               error (explicit rejection). Neither gives the sender's key.",
        cli: None,
    },
    Path {
        title: "Measure speed",
        about: "Time each operation over N runs (runs, next to ACTIONS; 100 by default).",
        steps: &[
            KEYGEN,
            step(
                "Click the timer next to KeyGen.",
                Spot::TimeKeyGen,
                Done::Timed("keygen"),
            ),
            step(
                "Click the timer next to Encap.",
                Spot::TimeEncap,
                Done::Timed("encap"),
            ),
            step(
                "Click the timer next to Decap.",
                Spot::TimeDecap,
                Done::Timed("decap"),
            ),
        ],
        note: "The log shows median, min and max in ms. Times mean something only in a release build \
               (top right of the window).",
        cli: None,
    },
    Path {
        title: "Compare algorithms",
        about: "Put sizes and times of two algorithms side by side in the log.",
        steps: &[
            OTHER_KEM,
            KEYGEN,
            TIME_ENCAP,
            step(
                "Pick a second algorithm.",
                Spot::Algorithm,
                Done::Op("select"),
            ),
            KEYGEN,
            TIME_ENCAP,
        ],
        note: "Each select line lists pk, sk, ct and shared key sizes; each timer line the times.",
        cli: None,
    },
    Path {
        title: "Check against the KAT",
        about: "Reproduce a record of the official KAT file and compare the shared key.",
        steps: &[
            RUN_KAT,
            look(
                "Click Open in KEM on a row: its seed, m and shared key come over.",
                Done::Info("opened in the KEM tab"),
            ),
            KEYGEN,
            ENCAP,
            DECAP,
            EXPECTED,
        ],
        note: "Seed next to KeyGen holds the KAT's 48-byte seed and Fix m its m, so pk and ct equal the \
               file's. The default seed is that of count 0.",
        cli: None,
    },
    Path {
        title: "Exchange files",
        about: "Be the receiver: hand over pk, get ct back, and compare the keys. Files are those of the kpqc-calc CLI.",
        steps: &[
            step(
                "Set Role to Receiver.",
                Spot::Role,
                Done::State(|v| v.s.role == Role::Receiver),
            ),
            KEYGEN,
            SAVE_PK,
            LOAD_CT,
            DECAP,
            EXPECTED,
        ],
        note: "The other side may be this program (Role Sender) or the CLI command below, which prints \
               the shared key.",
        cli: Some(kem_cli),
    },
];

/// Hybrid tab.
pub const HYBRID: &[Path] = &[
    Path {
        title: "Basic path",
        about: "Run the hybrid KEM and follow it step by step: keys, PQC, ECDH, KDF.",
        steps: &[KEYGEN, ENCAP, DECAP, SAME_KEY],
        note: "Read the table from the top: each row is one part of the combination, sender on the \
               left, receiver on the right.",
        cli: None,
    },
    Path {
        title: "Compare KDFs",
        about: "See the same K_T and K_PQ through HKDF and through the one-step KDF.",
        steps: &[
            KEYGEN,
            ENCAP,
            DECAP,
            step(
                "Click Compare KDFs (above the table).",
                Spot::CompareKdfs,
                Done::State(|v| v.s.hy.compare_kdf),
            ),
        ],
        note: "Both KDFs take the same K_Z and FixedInfo; only the last row differs.",
        cli: None,
    },
    Path {
        title: "Tamper with ct",
        about: "Damage the PQC part, then the ECDH part, and see which row changes.",
        steps: &[
            KEYGEN,
            ENCAP,
            step("Click Flip ct_PQ.", Spot::FlipCt, Done::Op("flip ct")),
            DECAP_ANY,
            look(
                "See the result: the hybrid key differs, or an error.",
                Done::State(rejected),
            ),
            step(
                "Click Encap again for a fresh ct.",
                Spot::Encap,
                Done::Op("encap"),
            ),
            step("Click Flip eph_pk.", Spot::FlipEph, Done::Op("flip eph")),
            DECAP_ANY,
        ],
        note: "ct_PQ changes K_PQ (NTRU+ gives an error instead); eph_pk changes K_T. Either way the \
               hybrid key is not the sender's.",
        cli: None,
    },
    Path {
        title: "Change the PQC part",
        about: "Combine P-256 with another KEM and compare sizes and times.",
        steps: &[
            step(
                "Pick another KEM in P-256 +.",
                Spot::Algorithm,
                Done::Op("select"),
            ),
            KEYGEN,
            TIME_ENCAP,
            step(
                "Pick a second KEM in P-256 +.",
                Spot::Algorithm,
                Done::Op("select"),
            ),
            KEYGEN,
            TIME_ENCAP,
        ],
        note: "A hybrid adds 65 B (P-256 point) to pk and ct and 32 B to sk; the select lines in the \
               log show the totals.",
        cli: None,
    },
    Path {
        title: "Reproduce with fixed inputs",
        about: "Fix the random inputs so that keys, ct and the key come out the same every time.",
        steps: &[
            step(
                "Choose Seed next to KeyGen.",
                Spot::KeySource,
                Done::State(|v| v.s.use_seed),
            ),
            step(
                "Choose Fix m next to Encap.",
                Spot::EncapInput,
                Done::State(|v| v.s.fixed_m),
            ),
            KEYGEN,
            ENCAP,
            DECAP,
            step(
                "In Vectors and KAT, choose Test vectors and click Check: the locked vectors.",
                Spot::VectorsTab,
                Done::Op("vector"),
            ),
        ],
        note: "Hybrids have no official KAT; the locked vectors are made this way, from a fixed seed.",
        cli: None,
    },
    Path {
        title: "Exchange files",
        about: "Be the receiver: hand over pk, get ct back, and compare the keys. Files are those of the kpqc-calc CLI.",
        steps: &[
            step(
                "Set Role to Receiver.",
                Spot::Role,
                Done::State(|v| v.s.role == Role::Receiver),
            ),
            KEYGEN,
            SAVE_PK,
            LOAD_CT,
            DECAP,
            EXPECTED,
        ],
        note: "Both sides must pick the same KEM and KDF: the name goes into FixedInfo.",
        cli: Some(hybrid_cli),
    },
];

const SIG_KEYGEN: Step = step(
    "Click KeyGen: pk and sk fill in.",
    Spot::KeyGen,
    Done::Op("keygen"),
);
const SIGN: Step = step(
    "Click Sign: the signature fills in.",
    Spot::Sign,
    Done::Op("sign"),
);
const VERIFY_OK: Step = step(
    "Click Verify: Valid signature.",
    Spot::Verify,
    Done::Verdict(true),
);
const VERIFY_BAD: Step = step(
    "Click Verify: Not valid.",
    Spot::Verify,
    Done::Verdict(false),
);
const FLIP: Step = step("Click Flip byte.", Spot::FlipByte, Done::Op("change"));
const OTHER_SIG: Step = step(
    "Pick another algorithm.",
    Spot::Algorithm,
    Done::Op("select"),
);
const TIME_SIGN: Step = step(
    "Click the timer next to Sign.",
    Spot::TimeSign,
    Done::Timed("sign"),
);

/// Signature tab.
pub const SIG: &[Path] = &[
    Path {
        title: "Basic path",
        about: "Make a key pair, sign the message, and verify the signature.",
        steps: &[
            step(
                "Set Role to Both.",
                Spot::Role,
                Done::State(|v| v.s.sig.role == SigRole::Both),
            ),
            SIG_KEYGEN,
            SIGN,
            VERIFY_OK,
        ],
        note: "Change the message text and verify again: Not valid. Message, context, pk and signature \
               all go into the check.",
        cli: None,
    },
    Path {
        title: "Tamper",
        about: "Change one byte of the signature, message, context or public key, then put it back.",
        steps: &[
            SIG_KEYGEN,
            SIGN,
            look(
                "Pick what to change in the list on the last row (Signature by default).",
                Done::State(|_| true),
            ),
            FLIP,
            VERIFY_BAD,
            step(
                "Click the restore arrow: the byte goes back.",
                Spot::Restore,
                Done::Op("restore"),
            ),
            VERIFY_OK,
        ],
        note: "Any single changed byte makes the check fail; the restore arrow undoes it exactly.",
        cli: None,
    },
    Path {
        title: "Context",
        about: "Bind a signature to a context: the same message under another context does not verify.",
        steps: &[
            look(
                "Open Context under the message and type one.",
                Done::State(|v| !v.s.sig.ctx.text.is_empty()),
            ),
            SIG_KEYGEN,
            SIGN,
            VERIFY_OK,
            step(
                "Pick Context in the list on the last row.",
                Spot::FlipTarget,
                Done::State(|v| v.s.sig.target == SigTarget::Context),
            ),
            FLIP,
            VERIFY_BAD,
        ],
        note: "A context separates uses of one key (for example \"invoice\" and \"login\"). Up to 255 bytes.",
        cli: None,
    },
    Path {
        title: "Random and deterministic",
        about: "Sign the same message twice in each mode and compare the signatures.",
        steps: &[
            SIG_KEYGEN,
            step(
                "Choose Rand next to Sign.",
                Spot::SignMode,
                Done::State(|v| v.s.sig.mode == SignMode::Random),
            ),
            SIGN,
            step("Click Sign again.", Spot::Sign, Done::Op("sign")),
            step(
                "Choose Det next to Sign.",
                Spot::SignMode,
                Done::State(|v| v.s.sig.mode == SignMode::Deterministic),
            ),
            SIGN,
            step("Click Sign again.", Spot::Sign, Done::Op("sign")),
        ],
        note: "Look at the start of each sig in the log: Rand gives a new signature every time, Det the \
               same one. Both verify.",
        cli: None,
    },
    Path {
        title: "Compare algorithms",
        about: "Put sizes and times of two algorithms side by side in the log (HAETAE, AIMer f and s).",
        steps: &[
            OTHER_SIG,
            SIG_KEYGEN,
            TIME_SIGN,
            step(
                "Pick a second algorithm.",
                Spot::Algorithm,
                Done::Op("select"),
            ),
            SIG_KEYGEN,
            TIME_SIGN,
        ],
        note: "HAETAE has short signatures; AIMer has tiny keys and long signatures, f signs faster, \
               s gives shorter signatures.",
        cli: None,
    },
    Path {
        title: "Check against the KAT",
        about: "Reproduce a signature of the official KAT file.",
        steps: &[
            RUN_KAT,
            look(
                "Click Open in Signature on a row: its keys, message and random bytes come over.",
                Done::Info("opened in the Signature tab"),
            ),
            SIGN,
            VERIFY_OK,
        ],
        note: "Sign uses the KAT mode with the file's random bytes, so the signature equals the file's; \
               the Signature card shows = KAT file.",
        cli: None,
    },
    Path {
        title: "Exchange files",
        about: "Be the signer: hand over pk, message and signature. Files are those of the kpqc-calc CLI.",
        steps: &[
            step(
                "Set Role to Signer.",
                Spot::Role,
                Done::State(|v| v.s.sig.role == SigRole::Signer),
            ),
            SIG_KEYGEN,
            SIGN,
            look(
                "Save pk with the disk icon of Public key.",
                Done::Op("save"),
            ),
            look(
                "Save the signature with the disk icon of Signature.",
                Done::Op("save"),
            ),
        ],
        note: "The other side verifies with Role Verifier or the CLI command below. Long signatures go \
               in files: they do not fit on a command line.",
        cli: Some(sig_cli),
    },
];

/// Vectors and KAT tab.
pub const VECTORS: &[Path] = &[
    Path {
        title: "Official KAT",
        about: "Compare with the answer file of the algorithm's authors: 100 records, each a seed and the \
                bytes it must give. Same seed, same bytes means the implementation agrees with theirs.",
        steps: &[
            step(
                "Choose Official KAT under SOURCE, then an algorithm: its KAT file fills in.",
                Spot::Source,
                Done::State(|v| !v.vectors),
            ),
            step(
                "Keep First 10 (quick) and click Run KAT.",
                Spot::RunKat,
                Done::Op("kat"),
            ),
            look(
                "Click Open in KEM (or Open in Signature) on a row: the record goes to that tab.",
                Done::Info("opened in the"),
            ),
        ],
        note: "Every value should be ok (equal to the file). A row with differs gets a Diff button: the \
               first differing byte, and which step to suspect. In the KEM or Signature tab, KeyGen (Seed), \
               Encap (Fix m) or Sign (KAT) then remake the record by hand.",
        cli: None,
    },
    Path {
        title: "Test vectors",
        about: "A test vector is one worked example kept as files: an algorithm, its inputs and the right \
                outputs. Each folder of apps/kpqc-cli/testdata holds one: alg.txt, seed.txt, pk and sk, then \
                ct and ss (KEM) or msg, ctx and sig (signature). SOURCE.txt says where it comes from: an \
                official KAT record, or made with this calculator.",
        steps: &[
            step(
                "Choose Test vectors under SOURCE (folder apps/kpqc-cli/testdata).",
                Spot::Source,
                Done::State(|v| v.vectors),
            ),
            step(
                "Click Check: every folder is checked three ways.",
                Spot::Check,
                Done::Op("vectors"),
            ),
        ],
        note: "answer: the files agree with each other (decapsulating ct with sk gives ss; sig verifies \
               with pk). seed → pk: seed.txt makes the same pk. round trip: fresh values made with these \
               keys work (a new encapsulation, or a new signature). All 10 folders should be ok in all three.",
        cli: None,
    },
    Path {
        title: "Check another program's files",
        about: "Files made elsewhere (another library, a smart card) checked the same way: put them in a \
                folder laid out like those in testdata.",
        steps: &[
            step(
                "Choose Test vectors under SOURCE.",
                Spot::Source,
                Done::State(|v| v.vectors),
            ),
            step(
                "Pick the folder that holds your vector folders (folder button).",
                Spot::Folder,
                Done::State(|v| v.folder != DEFAULT_FOLDER),
            ),
            step("Click Check.", Spot::Check, Done::Op("vectors")),
        ],
        note: "Copy a folder of testdata as a model: alg.txt names the algorithm, the other files hold \
               hex, base64 or PEM-like text as the kpqc-calc CLI writes it. A failed check names the file.",
        cli: None,
    },
    Path {
        title: "Regression run",
        about: "Before a commit or a release: all test vectors and the first 10 records of every KAT file, \
                in one run.",
        steps: &[step(
            "Click Run all (regression).",
            Spot::RunAll,
            Done::Op("run all"),
        )],
        note: "One line per group, such as 10/10 passed, also in the log. Save the log to keep the record.",
        cli: None,
    },
];

/// How far the user got in the selected path of one tab.
#[derive(Debug, Clone, Copy, Default)]
struct Progress {
    path: usize,
    step: usize,
    /// Log lines read so far ([`crate::log::Log::total`]).
    seen: u64,
    /// The tab's paths were shown before: earlier log lines are not this path's.
    started: bool,
}

/// The Guide window's state.
#[derive(Debug, Default)]
pub struct Guide {
    /// The window is open.
    pub open: bool,
    /// The tab whose paths are shown.
    pub area: Option<Area>,
    progress: [Progress; 4],
}

impl Guide {
    fn progress(&self) -> Option<(Area, Progress)> {
        self.area.map(|a| (a, self.progress[a.index()]))
    }

    /// The selected path and the number of steps done.
    #[must_use]
    pub fn current(&self) -> Option<(Area, usize, usize)> {
        self.progress().map(|(a, p)| (a, p.path, p.step))
    }

    /// Starts `path` of the shown tab from its first step.
    pub fn start(&mut self, path: usize, s: &Session) {
        if let Some(a) = self.area {
            self.progress[a.index()] = Progress {
                path,
                step: 0,
                seen: s.log.total,
                started: true,
            };
        }
    }

    /// The control the current step asks for, if the window is open on `area`.
    #[must_use]
    pub fn spot(&self, area: Area) -> Option<Spot> {
        let (a, p) = self.progress()?;
        if !self.open || a != area {
            return None;
        }
        a.paths()[p.path].steps.get(p.step)?.spot
    }

    /// Reads the new log lines and the session, and moves on past the steps done.
    /// What happens while the window is closed does not count.
    pub fn update(&mut self, v: &View) {
        let s = v.s;
        if !self.open {
            for p in &mut self.progress {
                p.seen = s.log.total;
            }
            return;
        }
        let Some(a) = self.area else { return };
        let p = &mut self.progress[a.index()];
        if !p.started {
            p.started = true;
            p.seen = s.log.total;
        }
        let steps = a.paths()[p.path].steps;
        let new = usize::try_from(s.log.total - p.seen)
            .unwrap_or(usize::MAX)
            .min(s.log.entries.len());
        let skip_states = |p: &mut Progress| {
            while let Some(Step {
                done: Done::State(f),
                ..
            }) = steps.get(p.step)
            {
                if !f(v) {
                    break;
                }
                p.step += 1;
            }
        };
        for e in &s.log.entries[s.log.entries.len() - new..] {
            skip_states(p);
            if steps.get(p.step).is_some_and(|st| st.done.matches(e)) {
                p.step += 1;
            }
        }
        skip_states(p);
        p.seen = s.log.total;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_is_complete() {
        for a in [Area::Kem, Area::Hybrid, Area::Sig, Area::Vectors] {
            if a == Area::Vectors {
                assert_eq!(a.paths().len(), 4);
                continue;
            }
            assert!(a.paths().len() >= 6, "{}", a.title());
            for p in a.paths() {
                assert!(
                    !p.steps.is_empty() && !p.about.is_empty() && !p.note.is_empty(),
                    "{}",
                    p.title
                );
                for st in p.steps {
                    assert!(
                        st.text.ends_with('.') || st.text.ends_with(':'),
                        "{}: {}",
                        p.title,
                        st.text
                    );
                }
            }
        }
    }

    fn view(s: &Session) -> View<'_> {
        View {
            s,
            vectors: false,
            folder: DEFAULT_FOLDER,
        }
    }

    #[test]
    fn steps_follow_the_log_and_the_session() {
        let mut s = Session::default();
        let mut g = Guide {
            area: Some(Area::Kem),
            ..Guide::default()
        };
        s.run(crate::session::Action::Keygen);
        g.update(&view(&s));
        g.open = true;
        g.update(&view(&s));
        assert_eq!(
            g.current(),
            Some((Area::Kem, 0, 1)),
            "a KeyGen before opening does not count"
        );
        g.start(0, &s);
        g.update(&view(&s));
        assert_eq!(g.current(), Some((Area::Kem, 0, 1)), "Role is Both already");
        assert_eq!(g.spot(Area::Kem), Some(Spot::KeyGen));
        assert_eq!(g.spot(Area::Sig), None);
        s.run(crate::session::Action::Encap);
        g.update(&view(&s));
        assert_eq!(
            g.current().unwrap().2,
            1,
            "Encap before KeyGen does not count"
        );
        for a in [
            crate::session::Action::Keygen,
            crate::session::Action::Encap,
            crate::session::Action::Decap,
        ] {
            s.run(a);
        }
        g.update(&view(&s));
        assert_eq!(g.current().unwrap().2, 5, "all done, the badge included");
        assert_eq!(g.spot(Area::Kem), None);
        s.log.clear();
        g.start(1, &s);
        for a in [
            crate::session::Action::Keygen,
            crate::session::Action::Encap,
            crate::session::Action::FlipCt,
            crate::session::Action::Decap,
        ] {
            s.run(a);
        }
        g.update(&view(&s));
        assert_eq!(g.current().unwrap().2, 5, "tampering: rejection seen");
    }
}
