//! AIMer verification runner.
//!
//! ```text
//! aimer-verify gen       --baseline DIR --kat-dir DIR [--param P] [--suite S]  expected results from C (needs c-ref)
//! aimer-verify check     --baseline DIR --target c|c-alt [--suite T1|T2|..|T5S|ACC] [--param P] [--func f] [--acc-max N]
//! aimer-verify diff      --a c --b c-alt [--seconds S] [--seed X] [--param P] [--func f]   differential test
//! aimer-verify faults    --baseline DIR [--param P]          every group must catch a corrupted output
//! aimer-verify selfcheck                                      C-only checks (hooks against composites, crypto_sign)
//! aimer-verify catalog                                        function list (table for the design document)
//! aimer-verify stack     [--targets c,rust] [--ops keygen,sign,..] [--param P] [--reps N]   stack depth, bytes
//! aimer-verify bench     [--targets c,rust] [--n N] [--rounds R] [--param P]   time per operation
//! aimer-verify ct        [--target rust] [--param P] [--func f]   constant-time check, run under Valgrind memcheck
//! ```
//! P is 128f, 128s, 192f, 192s, 256f, 256s, or a list such as 128f,256s. Target `c-alt` is the C code built with another
//! compiler; target `rust` is crates/aimer-sig (feature rust-impl). Design: docs/aimer/3-test-design.md.

use aimer_tests::baseline::{self, SEARCHED};
use aimer_tests::catalog::{Kind, FUNCS};
use aimer_tests::inputs::Gen;
use aimer_tests::rng::Rng;
use aimer_tests::suites::{self, SUITES};
use aimer_tests::target::{call_guarded, CallError, Faulty, Target};
use aimer_tests::{hex, kat, par_map, Param};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn target(name: &str) -> Box<dyn Target> {
    match name {
        #[cfg(feature = "c-ref")]
        "c" => Box::new(aimer_tests::target_c::CRef(aimer_ref::Form::Main)),
        #[cfg(feature = "c-ref")]
        "c-alt" => Box::new(aimer_tests::target_c::CRef(aimer_ref::Form::Alt)),
        #[cfg(feature = "rust-impl")]
        "rust" => Box::new(aimer_tests::target_rust::RustImpl),
        _ => {
            eprintln!("target '{name}' is not available (c and c-alt need feature c-ref, rust needs feature rust-impl)");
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
            // one set or a list: --param 128f,192f
            Some(m) => m.split(',').map(|x| Param::from_name(x).expect("param: 128f|128s|192f|192s|256f|256s")).collect(),
            None => Param::ALL.to_vec(),
        }
    }
    fn dir(&self) -> PathBuf {
        PathBuf::from(self.get("baseline").unwrap_or("../baseline/aimer"))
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
        Some("faults") => faults(&a),
        Some("selfcheck") => selfcheck(&a),
        Some("catalog") => catalog(),
        Some("stack") => stack(&a),
        Some("stack-probe") => stack_probe(&a),
        Some("bench") => bench(&a),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        Some("ct") => ct(&a),
        _ => {
            eprintln!("usage: aimer-verify gen|check|diff|faults|selfcheck|stack|bench|ct|catalog ...");
            return ExitCode::from(2);
        }
    };
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn catalog() -> bool {
    println!("| Function | C | Kind | Sets | Output | T2 (f / s) |\n|---|---|---|---|---|---|");
    for f in FUNCS {
        let k = match f.kind {
            Kind::Hazmat => "hazmat",
            Kind::Public => "public API",
            Kind::Optional => "optional",
        };
        let sets = if f.common { "128f (common)" } else { "all" };
        println!("| `{}` | {} | {k} | {sets} | {} | {} / {} |", f.name, f.c, f.out, f.t2.0, f.t2.1);
    }
    true
}

#[cfg(not(feature = "c-ref"))]
fn cmd_gen(_: &Args) -> bool {
    eprintln!("gen needs the C reference code (feature c-ref)");
    false
}
#[cfg(not(feature = "c-ref"))]
fn selfcheck(_: &Args) -> bool {
    eprintln!("selfcheck needs the C reference code (feature c-ref)");
    false
}

/// The hooks of the shim against its composites, and crypto_sign / crypto_sign_open: C only
#[cfg(feature = "c-ref")]
fn selfcheck(a: &Args) -> bool {
    use aimer_tests::codec::W;
    let mut ok = true;
    for tn in ["c", "c-alt"] {
        let t = target(tn);
        for p in a.params() {
            let g = Gen::new(p, t.as_ref());
            let b = g.p.b;
            let mut r = Rng::from_label(&format!("SELF/{}", p.name()));
            let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
            for (i, k) in g.keys.iter().enumerate() {
                cases.push((format!("key{i}"), k.sk.clone()));
            }
            cases.push(("random-key".into(), r.bytes(g.p.sk_bytes)));
            let mut n = 0;
            for (l, sk) in &cases {
                for (c, m) in [(0, 0), (1, 1), (255, 300), (7, 5000)] {
                    let o = t.call(p, "x_trace_check", &W::new().bytes(sk).bytes(&r.bytes(b)).var(&vec![1; c]).var(&vec![2; m]).done());
                    n += 1;
                    if o != Ok(vec![0]) {
                        ok = false;
                        println!("selfcheck {tn} {} {l} ctx {c} msg {m}: trace check {o:?}", p.name());
                    }
                }
                if l.starts_with("key") {
                    for (c, m) in [(0, 0), (255, 100), (3, 5000)] {
                        let o = t.call(p, "x_signed_message", &W::new().bytes(sk).var(&vec![1; c]).var(&vec![2; m]).bytes(&r.bytes(b)).done());
                        n += 1;
                        if o != Ok(vec![0]) {
                            ok = false;
                            println!("selfcheck {tn} {} {l} ctx {c} msg {m}: signed message {o:?}", p.name());
                        }
                    }
                }
            }
            println!("selfcheck {tn} {}: {n} checks", p.name());
        }
    }
    println!("selfcheck: {}", if ok { "PASS" } else { "FAIL" });
    ok
}

#[cfg(feature = "c-ref")]
fn gen_kat(p: Param, dir: &std::path::Path, katdir: &std::path::Path) -> Result<(), String> {
    use aimer_tests::codec::W;
    use aimer_tests::target_c::c;
    let pp = p.params();
    let b = pp.b;
    let read = |f: PathBuf| std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()));
    let req = kat::parse_req(&read(kat::req_path(dir))?);
    let rsp = kat::parse_rsp(&read(katdir.join(p.full_name()).join(format!("PQCsignKAT_{}.rsp", pp.sk_bytes)))?);
    if req.len() != 100 || rsp.len() != 100 {
        return Err("100 counts expected".into());
    }
    let entries: Vec<_> = req.iter().zip(&rsp).collect();
    let lines = par_map(&entries, |((count, seed, msg), (count2, pk, sk, sm))| -> Result<String, String> {
        if count != count2 || sm.len() != msg.len() + pp.sig_bytes || &sm[..msg.len()] != msg.as_slice() {
            return Err(format!("count {count}: request and response files differ"));
        }
        let mut d = kat::Drbg::new(seed);
        let mut drawn = Vec::new();
        let ct = loop {
            let (pt, iv) = (d.draw(b), d.draw(b));
            drawn.extend_from_slice(&pt);
            drawn.extend_from_slice(&iv);
            let o = c(p, "keypair_internal", &W::new().bytes(&pt).bytes(&iv).done());
            if o[0] == 0 {
                break o[1..].to_vec();
            }
        };
        let rnd = d.draw(b);
        let n = drawn.len();
        if sk[..b] != drawn[n - 2 * b..n - b] || sk[b..2 * b] != drawn[n - b..] || pk[b..] != ct[..] || sk[b..] != pk[..] {
            return Err(format!("count {count}: key differs from the DRBG bytes"));
        }
        drawn.extend_from_slice(&rnd);
        let sig = &sm[msg.len()..];
        let o = c(p, "sign_internal", &W::new().bytes(sk).bytes(&rnd).var(b"").var(msg).done());
        if o[0] != 0 || &o[1..] != sig {
            return Err(format!("count {count}: C does not give the signature of the .rsp"));
        }
        let e = kat::KatEntry { count: *count, msg: vec![], drawn, sig_sha256: aimer_tests::sha256(sig).to_vec(), pk: pk.clone(), sk: sk.clone() };
        Ok(kat::render(&e))
    });
    let mut s = String::from("# count drawn sig-sha256 pk sk  (drawn: bytes that PQCgenKAT_sign.c draws from the DRBG: pt, iv (again if refused), rho)\n");
    for l in lines {
        s += &l?;
    }
    std::fs::write(kat::short_path(dir, p), s).map_err(|e| e.to_string())
}

#[cfg(feature = "c-ref")]
fn cmd_gen(a: &Args) -> bool {
    let dir = a.dir();
    let t = target("c");
    let c = t.as_ref();
    let mut ok = true;
    if a.want("T1") {
        let katdir = PathBuf::from(a.get("kat-dir").expect("--kat-dir: the KAT folder of the official zip"));
        for p in a.params() {
            let kd = dir.join("kat");
            if let Err(e) = gen_kat(p, &kd, &katdir) {
                println!("T1 {} FAIL: {e}", p.name());
                ok = false;
                continue;
            }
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
            let groups = if suite == SEARCHED { aimer_tests::search::groups(&g) } else { suites::groups(suite, &g, &dir) };
            let mut n = 0;
            for g in &groups {
                let outs = par_map(&g.cases, |(l, i)| call_guarded(c, p, g.func, i).unwrap_or_else(|e| panic!("C {} {l}: {e:?}", g.id)));
                n += outs.len();
                std::fs::write(sub.join(format!("{}.txt", g.id)), baseline::render(suite, p, g.func, &g.cases, &outs)).unwrap();
                // how often the checks of malformed and special input accept and reject
                if suite != "T2" && suite != "T3" {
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
            let lanes: Vec<usize> = (0..suites::ACC_LANES).collect();
            let mut s = String::from("# accumulated vector: lane, iterations, SHA-256 (suites.rs accumulate)\n");
            for (l, r) in par_map(&lanes, |&l| (l, suites::accumulate(c, p, l, &suites::ACC_CHECKPOINTS).unwrap())) {
                r.iter().for_each(|(n, h)| s += &format!("{l} {n} {}\n", hex(h)));
            }
            std::fs::write(dir.join("ACC").join(format!("{}.txt", p.name())), s).unwrap();
            println!("ACC {} done", p.name());
        }
    }
    ok
}

/// Runs every suite against `t`; returns (all ok, [pass, fail, unsupported, panic], failed ids)
fn run_all(a: &Args, t: &dyn Target, b: &dyn Target, params: &[Param], quiet: bool) -> (bool, [usize; 4], Vec<String>) {
    let dir = a.dir();
    let mut all_ok = true;
    let mut totals = [0usize; 4];
    let mut failed = Vec::new();
    if a.want("T1") {
        for &p in params {
            match kat::check(t, p, &dir.join("kat")) {
                Ok(r) => {
                    if !quiet || r.pass != r.entries {
                        println!("T1 {} KAT {}/{} (unsupported calls {})", p.name(), r.pass, r.entries, r.unsupported);
                        r.failures.iter().take(5).for_each(|f| println!("    {f}"));
                    }
                    if r.pass != r.entries {
                        all_ok = false;
                        failed.push(format!("T1/{}", p.name()));
                    }
                }
                Err(e) => {
                    println!("T1 {} FAIL: {e}", p.name());
                    all_ok = false;
                    failed.push(format!("T1/{}", p.name()));
                }
            }
        }
    }
    for &p in params {
        let g = Gen::new(p, b);
        for suite in SUITES.into_iter().chain([SEARCHED]).filter(|s| a.want(s)) {
            let t0 = Instant::now();
            for (id, r) in baseline::check_suite(t, &g, suite, &dir, a.get("func")) {
                let st = if !r.ok() { "FAIL" } else if r.unsupported > 0 { "SKIP" } else { "ok" };
                for (x, y) in totals.iter_mut().zip([r.pass, r.fail, r.unsupported, r.panics]) {
                    *x += y;
                }
                if !quiet && (st != "ok" || a.get("verbose").is_some()) {
                    println!("{suite} {} {id:<32} {st} pass {} fail {} unsupported {} panic {}", p.name(), r.pass, r.fail, r.unsupported, r.panics);
                    r.first_failures.iter().for_each(|f| println!("    {f}"));
                }
                if !r.ok() {
                    failed.push(format!("{suite}/{}/{id}", p.name()));
                }
                all_ok &= r.ok();
            }
            if !quiet {
                println!("{suite} {} done ({:.1}s)", p.name(), t0.elapsed().as_secs_f32());
            }
        }
    }
    if a.want("ACC") {
        let max: usize = a.get("acc-max").map_or(100, |s| s.parse().unwrap());
        for &p in params {
            let r = baseline::check_accumulated(t, p, &dir, max);
            if !quiet {
                println!("ACC {} up to {max}: {}", p.name(), r.as_ref().map_or_else(|e| format!("FAIL {e}"), |n| format!("ok ({n} values)")));
            }
            if r.is_err() {
                failed.push(format!("ACC/{}", p.name()));
            }
            all_ok &= r.is_ok();
        }
    }
    (all_ok, totals, failed)
}

fn check(a: &Args) -> bool {
    let tname = a.get("target").unwrap_or("c");
    let (t, b) = (target(tname), builder(tname));
    let (ok, [pass, fail, unsup, panics], _) = run_all(a, t.as_ref(), b.as_ref(), &a.params(), false);
    println!("total: pass {pass} fail {fail} unsupported {unsup} panic {panics} -> {}", if ok { "PASS" } else { "FAIL" });
    ok
}

/// Every group, KAT and accumulated vector must fail when the output of its function is
/// corrupted (one bit, chosen by the input). The inputs of each suite are built once.
fn faults(a: &Args) -> bool {
    let c = builder("c");
    let dir = a.dir();
    let kat_funcs = ["keypair_internal", "api_generate", "sign_internal", "mu", "sign_mu", "api_sign_rng", "verify_internal", "api_verify", "sk_from_bytes", "vk_from_bytes"];
    let acc_funcs = ["keypair_internal", "sign_internal", "verify_internal"];
    let (mut caught, mut missed) = (0, Vec::new());
    let mut funcs_seen: std::collections::BTreeSet<String> = Default::default();
    for p in a.params() {
        let g = Gen::new(p, c.as_ref());
        for suite in SUITES.into_iter().chain([SEARCHED]) {
            let sub = dir.join(suite).join(p.name());
            // the searched groups are checked with their stored inputs, as `check` does
            let groups: Vec<(String, Option<Vec<aimer_tests::inputs::Case>>)> = if suite == SEARCHED {
                let mut ids: Vec<String> = std::fs::read_dir(&sub).expect("T5S folder").map(|e| e.unwrap().path().file_stem().unwrap().to_string_lossy().into_owned()).collect();
                ids.sort();
                ids.into_iter().map(|id| (id, None)).collect()
            } else {
                suites::groups(suite, &g, &dir).into_iter().map(|x| (x.id, Some(x.cases))).collect()
            };
            for (id, cases) in groups {
                let file = baseline::read(&sub.join(format!("{id}.txt"))).expect("baseline file");
                let func = file.func.clone();
                let ft = Faulty { inner: c.as_ref(), func: func.clone() };
                let r = baseline::check(&ft, p, &file, cases.as_deref());
                funcs_seen.insert(func);
                if r.fail > 0 { caught += 1 } else { missed.push(format!("{suite}/{}/{id}", p.name())) }
            }
        }
        // the first 3 counts of the KAT and 10 iterations of ACC are enough to see a wrong output
        for f in kat_funcs {
            let ft = Faulty { inner: c.as_ref(), func: f.into() };
            let r = kat::check_first(&ft, p, &dir.join("kat"), 3).unwrap();
            if r.pass < r.entries { caught += 1 } else { missed.push(format!("T1/{}:{f}", p.name())) }
        }
        for f in acc_funcs {
            let ft = Faulty { inner: c.as_ref(), func: f.into() };
            if baseline::check_accumulated(&ft, p, &dir, 10).is_err() { caught += 1 } else { missed.push(format!("ACC/{}:{f}", p.name())) }
        }
        println!("faults {}: caught {caught}, not caught {}", p.name(), missed.len());
    }
    let untested: Vec<&str> = FUNCS.iter().map(|f| f.name).filter(|f| !funcs_seen.contains(*f)).collect();
    missed.iter().for_each(|m| println!("NOT CAUGHT {m}"));
    if !untested.is_empty() {
        println!("functions without a group: {untested:?}");
    }
    let ok = missed.is_empty() && untested.is_empty();
    println!("faults: {caught} caught, {} not caught -> {}", missed.len(), if ok { "PASS" } else { "FAIL" });
    ok
}

/// T7 differential test: T2 inputs from fresh seeds to both implementations, for a while
fn diff(a: &Args) -> bool {
    let bn = a.get("b").unwrap_or("c-alt");
    let (ta, tb, bld) = (target(a.get("a").unwrap_or("c")), target(bn), builder(bn));
    let secs: u64 = a.get("seconds").map_or(10, |s| s.parse().unwrap());
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let seed: u64 = a.get("seed").map_or_else(now, |s| s.parse().unwrap());
    println!("diff {} vs {} seed {seed} {secs}s", ta.name(), tb.name());
    let gens: Vec<Gen> = a.params().into_iter().map(|p| Gen::new(p, bld.as_ref())).collect();
    let end = Instant::now() + Duration::from_secs(secs);
    let ids: Vec<u64> = (0..aimer_tests::threads() as u64).collect();
    let res = par_map(&ids, |id| {
        let mut rng = Rng::from_label(&format!("T7/{seed}/{id}"));
        let (mut n, mut bad, mut unsup) = (0u64, Vec::new(), 0u64);
        while Instant::now() < end && bad.len() < 5 {
            let g = &gens[rng.below(gens.len() as u64) as usize];
            let mut f = FUNCS[rng.below(FUNCS.len() as u64) as usize];
            if !f.applies(g.param) || a.get("func").is_some_and(|x| x != f.name) {
                continue;
            }
            f.t2 = (f.t2.0.min(4), f.t2.1.min(2));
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
/// earlier call leaves its pattern; the largest of `--reps` runs
fn stack(a: &Args) -> bool {
    let exe = std::env::current_exe().unwrap();
    let targets: Vec<&str> = a.get("targets").unwrap_or("rust").split(',').collect();
    let ops: Vec<&str> = a.get("ops").unwrap_or(aimer_tests::measure::STACK_OPS).split(',').collect();
    let reps: usize = a.get("reps").map_or(3, |s| s.parse().unwrap());
    println!("| set | operation | {} (bytes) |", targets.join(" (bytes) | "));
    let jobs: Vec<(Param, &str, &str)> = a
        .params()
        .into_iter()
        .flat_map(|p| ops.iter().map(move |o| (p, *o)))
        .flat_map(|(p, o)| targets.iter().map(move |t| (p, o, *t)))
        .collect();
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
    // the inputs are made with C, whose shim needs more than the main thread's stack
    let f = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn_scoped(s, || {
                let b = builder(t);
                let g = Gen::new(a.params()[0], b.as_ref());
                aimer_tests::measure::stack_op(t, &g, a.get("op").unwrap())
            })
            .unwrap()
            .join()
            .unwrap()
    });
    println!("{}", aimer_tests::measure::stack_depth(f));
    true
}

/// Mean time of the same inputs, the smallest of `--rounds` rounds, targets in turn
fn bench(a: &Args) -> bool {
    let names: Vec<&str> = a.get("targets").unwrap_or("c,rust").split(',').collect();
    let ts: Vec<Box<dyn Target>> = names.iter().map(|t| target(t)).collect();
    let n: usize = a.get("n").map_or(50, |s| s.parse().unwrap());
    let rounds: usize = a.get("rounds").map_or(5, |s| s.parse().unwrap());
    let ops: Vec<&str> = a.get("ops").unwrap_or("keygen,load,sign,verify").split(',').collect();
    println!("| set | operation | {} (us) | last / first |", names.join(" (us) | "));
    for p in a.params() {
        let g = Gen::new(p, ts[0].as_ref());
        for op in &ops {
            let (f, inputs) = aimer_tests::measure::bench_inputs(&g, op, n);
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
fn ct(a: &Args) -> bool {
    let name = a.get("target").unwrap_or("rust");
    let (t, b) = (target(name), builder(name));
    for p in a.params() {
        aimer_tests::measure::ct(t.as_ref(), &Gen::new(p, b.as_ref()), a.get("func"));
    }
    true
}
