//! HAETAE verification runner.
//!
//! ```text
//! haetae-verify gen     --baseline DIR [--param 2|3|5] [--suite S]   expected results from C (needs c-ref)
//! haetae-verify check   --baseline DIR --target c|c32|rust [--suite T1|T2|..|ACC] [--param p] [--func f] [--acc-max N]
//! haetae-verify diff    --a c --b c32|rust [--seconds S] [--seed X] [--param p] [--func f]   differential test
//! haetae-verify selfcheck                                            C API that our crate does not have
//! haetae-verify stack   [--targets c,rust] [--ops keygen,load,sign,verify] [--param p]    stack depth, bytes
//! haetae-verify bench   [--targets c,rust] [--n N] [--rounds R] [--param p]    time per operation
//! haetae-verify ct      --target c|c32|rust [--param p] [--func f]   constant-time check, under Valgrind
//! haetae-verify catalog                                              function list (table for the design document)
//! ```
//! Target `c32` is the C code built with the paths of 32-bit targets. Target `rust` is crates/haetae-sig.
//! `cargo test` checks the baseline without T2. Design: docs/haetae/3-test-design.md.

use haetae_tests::baseline::{self, SEARCHED};
use haetae_tests::catalog::FUNCS;
use haetae_tests::inputs::Gen;
use haetae_tests::rng::Rng;
#[cfg(feature = "c-ref")]
use haetae_tests::suites::{self, ACC_CHECKPOINTS, ACC_LANES};
use haetae_tests::suites::SUITES;
use haetae_tests::target::{call_guarded, CallError, Target};
use haetae_tests::{hex, kat, par_map, Param};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn target(name: &str) -> Box<dyn Target> {
    match name {
        #[cfg(feature = "c-ref")]
        "c" => Box::new(haetae_tests::target_c::CRef(haetae_ref::Form::Native)),
        #[cfg(feature = "c-ref")]
        "c32" => Box::new(haetae_tests::target_c::CRef(haetae_ref::Form::Word32)),
        #[cfg(feature = "rust-impl")]
        "rust" => Box::new(haetae_tests::target_rust::RustImpl),
        _ => {
            eprintln!("target '{name}' is not available (c and c32 need feature c-ref, rust needs rust-impl)");
            std::process::exit(2)
        }
    }
}

/// Implementation that builds valid keys and signatures: C if linked, else the target
fn builder(t: &str) -> Box<dyn Target> {
    if cfg!(feature = "c-ref") { target("c") } else { target(t) }
}

struct Args(HashMap<String, String>);
impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(|s| s.as_str())
    }
    fn want(&self, suite: &str) -> bool {
        self.get("suite").is_none_or(|x| x == suite)
    }
    fn params(&self) -> Vec<Param> {
        match self.get("param") {
            Some(m) => vec![Param::from_name(m).expect("param: 2|3|5")],
            None => Param::ALL.to_vec(),
        }
    }
    fn dir(&self) -> PathBuf {
        PathBuf::from(self.get("baseline").unwrap_or("../baseline/haetae"))
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut kv = HashMap::new();
    let mut it = argv.iter().skip(1);
    while let Some(k) = it.next() {
        kv.insert(k.trim_start_matches("--").to_string(), it.next().cloned().unwrap_or_default());
    }
    let a = Args(kv);
    let ok = match argv.first().map(|s| s.as_str()) {
        Some("gen") => cmd_gen(&a),
        Some("check") => check(&a),
        Some("diff") => diff(&a),
        Some("selfcheck") => selfcheck(),
        Some("catalog") => catalog(),
        Some("stack") => stack(&a),
        Some("stack-probe") => stack_probe(&a),
        Some("bench") => bench(&a),
        Some("ct") => ct(&a),
        _ => {
            eprintln!("usage: haetae-verify gen|check|diff|selfcheck|stack|bench|ct|catalog ...");
            return ExitCode::from(2);
        }
    };
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn catalog() -> bool {
    println!("| Function | C file | Hazmat | Modes | Output | T2 |\n|---|---|---|---|---|---|");
    for f in FUNCS {
        let (h, m) = (if f.required { "required" } else { "optional" }, if f.common { "2 (common)" } else { "all" });
        println!("| `{}` | {} | {h} | {m} | {} | {} |", f.name, f.c_file, f.out, f.t2);
    }
    true
}

#[cfg(not(feature = "c-ref"))]
fn cmd_gen(_: &Args) -> bool {
    eprintln!("gen needs the C reference code (feature c-ref)");
    false
}
#[cfg(not(feature = "c-ref"))]
fn selfcheck() -> bool {
    eprintln!("selfcheck needs the C reference code (feature c-ref)");
    false
}

/// crypto_sign, crypto_sign_open, overlapping buffers, RNG failure: C only
#[cfg(feature = "c-ref")]
fn selfcheck() -> bool {
    use haetae_tests::codec::W;
    let mut ok = true;
    for t in ["c", "c32"] {
        let t = target(t);
        for p in Param::ALL {
            for (c, m) in [(0, 0), (0, 1), (255, 100), (3, 5000)] {
                let o = t.call(p, "x_signed_message", &W::new().var(&vec![1; c]).var(&vec![2; m]).done()).unwrap();
                ok &= o == [0];
                if o != [0] {
                    println!("selfcheck {} mode {} ctx {c} msg {m}: failed checks {:08b}", t.name(), p.name(), o[0]);
                }
            }
        }
    }
    println!("selfcheck: {}", if ok { "PASS" } else { "FAIL" });
    ok
}

#[cfg(feature = "c-ref")]
fn cmd_gen(a: &Args) -> bool {
    let dir = a.dir();
    let t = target("c");
    let c = t.as_ref();
    let mut ok = true;
    if a.want("T1") {
        for p in a.params() {
            let kd = dir.join("kat");
            let text = std::fs::read_to_string(kat::rsp_path(&kd, p)).expect("official .rsp (gen.sh copies it)");
            let mut s = String::from("# count key-seed rnd context  (bytes drawn by PQCgenKAT_sign.c from the DRBG seeded with the .rsp seed; - = empty)\n");
            for e in kat::parse_rsp(&text) {
                s += &kat::derive_inputs(e.count, &e.seed).render();
            }
            std::fs::write(kat::inputs_path(&kd, p), s).unwrap();
            let r = kat::check(c, p, &kd).unwrap();
            println!("T1 {} KAT {}/{}", p.name(), r.pass, r.entries);
            r.failures.iter().take(5).for_each(|f| println!("    {f}"));
            ok &= r.pass == r.entries;
        }
    }
    for p in a.params() {
        let g = Gen::new(p, c);
        for suite in SUITES.into_iter().chain([SEARCHED]).filter(|s| a.want(s)) {
            let t0 = Instant::now();
            let sub = dir.join(suite).join(p.name());
            std::fs::create_dir_all(&sub).unwrap();
            let groups = if suite == SEARCHED { haetae_tests::search::groups(&g) } else { suites::groups(suite, &g, &dir) };
            let mut n = 0;
            for g in &groups {
                let outs = par_map(&g.cases, |(l, i)| call_guarded(c, p, g.func, i).unwrap_or_else(|e| panic!("C {} {l}: {e:?}", g.id)));
                n += outs.len();
                std::fs::write(sub.join(format!("{}.txt", g.id)), baseline::render(suite, p, g.func, &g.cases, &outs)).unwrap();
                // how often the checks of malformed input accept and reject
                if suite == "T4" || suite == SEARCHED {
                    let zero = outs.iter().filter(|o| o.first() == Some(&0)).count();
                    println!("  {suite} {} {:<32} {:>5} cases, first output byte 0: {zero}", p.name(), g.id, outs.len());
                }
            }
            println!("{suite} {} groups {} cases {n} ({:.1}s)", p.name(), groups.len(), t0.elapsed().as_secs_f32());
        }
    }
    if a.want("ACC") {
        std::fs::create_dir_all(dir.join("ACC")).unwrap();
        for p in a.params() {
            let lanes: Vec<usize> = (0..ACC_LANES).collect();
            let mut s = String::from("# accumulated vector: lane, iterations, SHA-256 (suites.rs accumulate)\n");
            for (l, r) in par_map(&lanes, |&l| (l, suites::accumulate(c, p, l, &ACC_CHECKPOINTS).unwrap())) {
                r.iter().for_each(|(n, h)| s += &format!("{l} {n} {}\n", hex(h)));
            }
            std::fs::write(dir.join("ACC").join(format!("{}.txt", p.name())), s).unwrap();
            println!("ACC {} done", p.name());
        }
    }
    ok
}

fn check(a: &Args) -> bool {
    let dir = a.dir();
    let tname = a.get("target").unwrap_or("c");
    let (t, b) = (target(tname), builder(tname));
    let t = t.as_ref();
    let mut all_ok = true;
    let mut totals = [0usize; 4];
    if a.want("T1") {
        for p in a.params() {
            match kat::check(t, p, &dir.join("kat")) {
                Ok(r) => {
                    println!("T1 {} KAT {}/{} (unsupported calls {})", p.name(), r.pass, r.entries, r.unsupported);
                    r.failures.iter().take(5).for_each(|f| println!("    {f}"));
                    all_ok &= r.pass == r.entries;
                }
                Err(e) => {
                    println!("T1 {} FAIL: {e}", p.name());
                    all_ok = false;
                }
            }
        }
    }
    for p in a.params() {
        let g = Gen::new(p, b.as_ref());
        for suite in SUITES.into_iter().chain([SEARCHED]).filter(|s| a.want(s)) {
            let t0 = Instant::now();
            for (id, r) in baseline::check_suite(t, &g, suite, &dir, a.get("func")) {
                let st = if !r.ok() { "FAIL" } else if r.unsupported > 0 { "SKIP" } else { "ok" };
                for (x, y) in totals.iter_mut().zip([r.pass, r.fail, r.unsupported, r.panics]) {
                    *x += y;
                }
                if st != "ok" || a.get("verbose").is_some() {
                    println!("{suite} {} {id:<32} {st} pass {} fail {} unsupported {} panic {}", p.name(), r.pass, r.fail, r.unsupported, r.panics);
                    r.first_failures.iter().for_each(|f| println!("    {f}"));
                }
                all_ok &= r.ok();
            }
            println!("{suite} {} done ({:.1}s)", p.name(), t0.elapsed().as_secs_f32());
        }
    }
    if a.want("ACC") {
        let max: usize = a.get("acc-max").map_or(1000, |s| s.parse().unwrap());
        for p in a.params() {
            let r = baseline::check_accumulated(t, p, &dir, max);
            println!("ACC {} up to {max}: {}", p.name(), r.as_ref().map_or_else(|e| format!("FAIL {e}"), |n| format!("ok ({n} values)")));
            all_ok &= r.is_ok();
        }
    }
    let [pass, fail, unsup, panics] = totals;
    println!("total: pass {pass} fail {fail} unsupported {unsup} panic {panics} -> {}", if all_ok { "PASS" } else { "FAIL" });
    all_ok
}

/// T7 differential test: T2 inputs from fresh seeds to both implementations, for a while
fn diff(a: &Args) -> bool {
    let bn = a.get("b").unwrap_or("c32");
    let (ta, tb, bld) = (target(a.get("a").unwrap_or("c")), target(bn), builder(bn));
    let secs: u64 = a.get("seconds").map_or(10, |s| s.parse().unwrap());
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let seed: u64 = a.get("seed").map_or_else(now, |s| s.parse().unwrap());
    println!("diff {} vs {} seed {seed} {secs}s", ta.name(), tb.name());
    let gens: Vec<Gen> = a.params().into_iter().map(|p| Gen::new(p, bld.as_ref())).collect();
    let end = Instant::now() + Duration::from_secs(secs);
    let ids: Vec<u64> = (0..haetae_tests::threads() as u64).collect();
    let res = par_map(&ids, |id| {
        let mut rng = Rng::from_label(&format!("T7/{seed}/{id}"));
        let (mut n, mut bad, mut unsup) = (0u64, Vec::new(), 0u64);
        while Instant::now() < end && bad.len() < 5 {
            let g = &gens[rng.below(gens.len() as u64) as usize];
            let mut f = FUNCS[rng.below(FUNCS.len() as u64) as usize];
            if !f.applies(g.param) || a.get("func").is_some_and(|x| x != f.name) {
                continue;
            }
            f.t2 = f.t2.min(4);
            for (_, input) in g.t2(&f, &format!("{}", rng.next_u64())) {
                let (x, y) = (call_guarded(ta.as_ref(), g.param, f.name, &input), call_guarded(tb.as_ref(), g.param, f.name, &input));
                n += 1;
                if y == Err(CallError::Unsupported) {
                    unsup += 1;
                } else if x != y || x.is_err() {
                    bad.push(format!("{} {} {}", g.param.name(), f.name, hex(&input)));
                }
            }
        }
        (n, bad, unsup)
    });
    let bad: Vec<&String> = res.iter().flat_map(|r| &r.1).collect();
    bad.iter().take(5).for_each(|b| println!("DIFFERENT {}", &b[..b.len().min(4000)]));
    println!("cases {} different {} unsupported {}", res.iter().map(|r| r.0).sum::<u64>(), bad.len(), res.iter().map(|r| r.2).sum::<u64>());
    bad.is_empty()
}

/// Stack used by one operation: `measure::stack_depth` in a child process each, so that no
/// operation profits from code that already ran (lazy binding, caches). Largest of `--reps` runs.
fn stack(a: &Args) -> bool {
    let exe = std::env::current_exe().unwrap();
    let targets: Vec<&str> = a.get("targets").unwrap_or("c,rust").split(',').collect();
    let ops: Vec<&str> = a.get("ops").unwrap_or("none,keygen,keygen-np,load,load-np,sign,sign-np,verify,verify-np").split(',').collect();
    let reps: usize = a.get("reps").map_or(3, |s| s.parse().unwrap());
    println!("| mode | operation | {} |", targets.join(" (bytes) | "));
    let jobs: Vec<(Param, &str, &str)> = a.params().into_iter().flat_map(|p| ops.iter().flat_map(move |o| [(p, *o)])).flat_map(|(p, o)| targets.iter().map(move |t| (p, o, *t))).collect();
    let res = par_map(&jobs, |&(p, op, t)| {
        let one = || {
            let o = std::process::Command::new(&exe).args(["stack-probe", "--target", t, "--param", p.name(), "--op", op]).output().unwrap();
            assert!(o.status.success(), "{op}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8(o.stdout).unwrap().trim().parse::<usize>().unwrap()
        };
        (0..reps).map(|_| one()).max().unwrap()
    });
    for (j, r) in jobs.chunks(targets.len()).zip(res.chunks(targets.len())) {
        let cells: Vec<String> = r.iter().map(ToString::to_string).collect();
        println!("| {} | {} | {} |", j[0].0.name(), j[0].1, cells.join(" | "));
    }
    true
}

fn stack_probe(a: &Args) -> bool {
    let t = a.get("target").unwrap();
    let b = builder(t);
    let g = Gen::new(a.params()[0], b.as_ref());
    let f = haetae_tests::measure::stack_op(t, &g, a.get("op").unwrap());
    println!("{}", haetae_tests::measure::stack_depth(f));
    true
}

/// Mean time of the same inputs, the smallest of `--rounds` rounds, targets in turn
fn bench(a: &Args) -> bool {
    let names: Vec<&str> = a.get("targets").unwrap_or("c,rust").split(',').collect();
    let ts: Vec<Box<dyn Target>> = names.iter().map(|t| target(t)).collect();
    let n: usize = a.get("n").map_or(200, |s| s.parse().unwrap());
    let rounds: usize = a.get("rounds").map_or(7, |s| s.parse().unwrap());
    println!("| mode | operation | {} (us) | last / first |", names.join(" (us) | "));
    for p in a.params() {
        let g = Gen::new(p, ts[0].as_ref());
        for op in ["keygen", "load", "sign", "verify"] {
            let (f, inputs) = haetae_tests::measure::bench_inputs(&g, op, n);
            let mut best = vec![f64::MAX; ts.len()];
            for _ in 0..rounds {
                for (t, b) in ts.iter().zip(&mut best) {
                    let t0 = Instant::now();
                    inputs.iter().for_each(|i| drop(std::hint::black_box(t.call(p, f, i).unwrap())));
                    *b = b.min(t0.elapsed().as_secs_f64() * 1e6 / n as f64);
                }
            }
            let cells: Vec<String> = best.iter().map(|x| format!("{x:.1}")).collect();
            println!("| {} | {op} | {} | {:.2} |", p.name(), cells.join(" | "), best[best.len() - 1] / best[0]);
        }
    }
    true
}

fn ct(a: &Args) -> bool {
    let name = a.get("target").unwrap_or("rust");
    let (t, b) = (target(name), builder(name));
    for p in a.params() {
        haetae_tests::measure::ct(t.as_ref(), &Gen::new(p, b.as_ref()), a.get("func"));
    }
    true
}
