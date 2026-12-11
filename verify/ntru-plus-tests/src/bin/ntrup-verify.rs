//! NTRU+ verification runner.
//!
//! ```text
//! ntrup-verify gen     --baseline DIR [--param p] [--suite S]   build expected results with C (needs c-ref)
//! ntrup-verify check   --baseline DIR --target c|rust [--suite T1|T2|..|ACC] [--param p] [--func f] [--acc-max N]
//! ntrup-verify diff    --a c --b rust [--seconds S] [--seed X] [--param p] [--func f]   differential test (T7)
//! ntrup-verify bench   [--a c] [--b rust] [--iters N] [--rounds R] [--param p]   run time (methodology 1.8)
//! ntrup-verify stack   [--targets c,rust] [--path direct|adapter] [--param p] [--ops none,keygen,..] [--reps N]
//!                      T6 stack (KiB). ops: keygen, keygen-seed, keygen-rng, encaps, decaps; `-np` suffix
//!                      calls the Rust entry point through a function pointer (src/stack_direct.rs)
//! ntrup-verify catalog                                          function list (table for the design doc)
//! ```

use ntru_plus_tests::baseline::{self, Report};
use ntru_plus_tests::catalog::FUNCS;
use ntru_plus_tests::inputs::Gen;
use ntru_plus_tests::rng::Rng;
use ntru_plus_tests::suites::{self, SUITES};
use ntru_plus_tests::target::{call_guarded, Target};
use ntru_plus_tests::{hex, kat, Param};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn target(name: &str) -> Box<dyn Target> {
    match name {
        #[cfg(feature = "c-ref")]
        "c" => Box::new(ntru_plus_tests::target_c::CRef),
        #[cfg(feature = "rust-impl")]
        "rust" => Box::new(ntru_plus_tests::target_rust::RustImpl),
        _ => {
            eprintln!("target '{name}' is not available (features c-ref / rust-impl)");
            std::process::exit(2)
        }
    }
}

/// Implementation that builds valid keys and ciphertexts: C if linked, else the target
fn builder(t: &str) -> Box<dyn Target> {
    if cfg!(feature = "c-ref") { target("c") } else { target(t) }
}

struct Args(HashMap<String, String>);
impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(|s| s.as_str())
    }
    fn params(&self) -> Vec<Param> {
        match self.get("param") {
            Some(m) => vec![Param::from_name(m).expect("param: 768|864|1152")],
            None => Param::ALL.to_vec(),
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first().cloned() else {
        eprintln!("usage: ntrup-verify gen|check|diff|catalog ...");
        return ExitCode::from(2);
    };
    let mut kv = HashMap::new();
    let mut it = argv[1..].iter();
    while let Some(k) = it.next() {
        let k = k.trim_start_matches("--").to_string();
        kv.insert(k, it.next().cloned().unwrap_or_default());
    }
    let a = Args(kv);
    let ok = match cmd.as_str() {
        "gen" => cmd_gen(&a),
        "check" => check(&a),
        "diff" => diff(&a),
        "bench" => bench(&a),
        "stack" => stack(&a),
        "stack-probe" => stack_probe(&a),
        "catalog" => {
            catalog();
            true
        }
        _ => {
            eprintln!("unknown command {cmd}");
            false
        }
    };
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn catalog() {
    println!("| Function | C file | Grade | Hazmat | Params | Input | Output | T2 |");
    println!("|---|---|---|---|---|---|---|---|");
    for f in FUNCS {
        let ps = if f.only768 { "768" } else { "all" };
        let args: Vec<String> = f.args.iter().map(|a| format!("{a:?}")).collect();
        println!(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            f.name,
            f.c_file,
            f.grade,
            if f.required { "required" } else { "optional" },
            ps,
            args.join(", "),
            f.out,
            f.t2
        );
    }
}

fn dir_of(a: &Args) -> PathBuf {
    PathBuf::from(a.get("baseline").unwrap_or("baseline/ntru-plus"))
}

#[cfg(not(feature = "c-ref"))]
fn cmd_gen(_: &Args) -> bool {
    eprintln!("gen needs the C reference code (feature c-ref)");
    false
}

/// Search for coins whose f (g) is not invertible (C genf_derand/geng_derand)
#[cfg(feature = "c-ref")]
fn search_noninv(p: Param, want: usize, budget: u64) -> suites::NonInv {
    let c = ntru_plus_ref::param(p.params().n);
    let mut rng = Rng::from_label(&format!("NONINV/{}", p.name()));
    let mut ni = suites::NonInv { tries: budget, ..Default::default() };
    for t in 0..budget {
        let x: [u8; 32] = rng.bytes(32).try_into().unwrap();
        if ni.f.len() < want && c.genf_derand(&x).0 != 0 {
            ni.f.push(x);
            if ni.ff.len() < 2 && c.genf_derand(&suites::rederive(&x)).0 != 0 {
                ni.ff.push(x);
            }
        }
        if ni.g.len() < want && c.geng_derand(&x).0 != 0 {
            ni.g.push(x);
        }
        if ni.f.len() >= want && ni.g.len() >= want && (ni.ff.len() >= 2 || p != Param::P1152) {
            ni.tries = t + 1;
            break;
        }
    }
    ni
}

#[cfg(feature = "c-ref")]
fn cmd_gen(a: &Args) -> bool {
    use ntru_plus_tests::target_c::CRef;
    let dir = dir_of(a);
    let c = CRef;
    let mut ok = true;
    let want = |s: &str| a.get("suite").is_none_or(|x| x == s);
    // T1 inputs: re-derive every randombytes output of the KAT generator with its DRBG
    if want("T1") {
        for p in a.params() {
            let pp = p.params();
            let r = ntru_plus_ref::param(pp.n);
            let text = std::fs::read_to_string(kat::rsp_path(&dir.join("kat"), p)).expect("official rsp (gen.sh copies it)");
            let mut s = String::from(
                "# count f-draws g-draws m  (KAT DRBG kat/rng.c from the .rsp seed; 32-byte draws until f, then g, is invertible; then m)\n",
            );
            for e in kat::parse_rsp(&text) {
                let seed48: [u8; 48] = e.seed.as_slice().try_into().unwrap();
                let (mut phase, mut fd, mut gd) = (0, Vec::new(), Vec::new());
                let draws = ntru_plus_ref::kat_stream(&seed48, |last| {
                    if !last.is_empty() {
                        let x: [u8; 32] = match phase {
                            0 | 1 => last.try_into().unwrap(),
                            _ => [0; 32],
                        };
                        match phase {
                            0 => {
                                fd.push(last.to_vec());
                                if r.genf_derand(&x).0 == 0 {
                                    phase = 1;
                                }
                            }
                            1 => {
                                gd.push(last.to_vec());
                                if r.geng_derand(&x).0 == 0 {
                                    phase = 2;
                                }
                            }
                            _ => return None,
                        }
                    }
                    Some(if phase == 2 { pp.msg_bytes } else { 32 })
                });
                let ki = kat::KatInputs { count: e.count, f_draws: fd, g_draws: gd, m: draws.last().unwrap().clone() };
                s += &ki.render();
            }
            std::fs::write(dir.join(format!("kat/kat-inputs-{}.txt", p.name())), s).unwrap();
            let r = kat::check(&c, p, &dir.join("kat")).unwrap();
            println!("T1 {} KAT {}/{} (counts with a key generation retry: {})", p.name(), r.pass, r.entries, r.retries);
            for f in &r.failures {
                println!("    {f}");
            }
            ok &= r.pass == r.entries;
        }
    }
    // non-invertible coins for T5 (search with C; budget per parameter set)
    if want("T5") {
        for p in a.params() {
            let t0 = Instant::now();
            let ni = search_noninv(p, 4, 3_000_000);
            let sub = dir.join("T5").join(p.name());
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(suites::NONINV_FILE), ni.render()).unwrap();
            println!(
                "T5 {} non-invertible coins: f {} g {} f-twice {} in {} tries ({:.1}s)",
                p.name(),
                ni.f.len(),
                ni.g.len(),
                ni.ff.len(),
                ni.tries,
                t0.elapsed().as_secs_f32()
            );
        }
    }
    // T2-T5
    for suite in SUITES {
        if !want(suite) {
            continue;
        }
        for p in a.params() {
            let t0 = Instant::now();
            let groups = suites::groups(suite, p, &c, &dir);
            let sub = dir.join(suite).join(p.name());
            std::fs::create_dir_all(&sub).unwrap();
            let mut n = 0;
            let mut outs_by_id: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
            for g in &groups {
                let outs: Vec<Vec<u8>> = g
                    .cases
                    .iter()
                    .map(|(l, i)| call_guarded(&c, p, g.func, i).unwrap_or_else(|e| panic!("C {} {l}: {e:?}", g.func)))
                    .collect();
                n += g.cases.len();
                std::fs::write(sub.join(format!("{}.txt", g.id)), baseline::render(suite, p, g.func, &g.cases, &outs)).unwrap();
                outs_by_id.insert(g.id.clone(), outs);
            }
            println!("{suite} {} groups {} cases {n} ({:.1}s)", p.name(), groups.len(), t0.elapsed().as_secs_f32());
            if suite == "T4" {
                // where the from_expanded_bytes rule rejects, does plain C decapsulation also fail?
                let raw = &outs_by_id["kem_dec-bad-sk"];
                let api = &outs_by_id["kem_dec_api-bad-sk"];
                let g = groups.iter().find(|g| g.id == "kem_dec-bad-sk").unwrap();
                let diff: Vec<&str> =
                    g.cases.iter().zip(raw.iter().zip(api)).filter(|(_, (x, y))| x != y).map(|(c, _)| c.0.as_str()).collect();
                let rejected = api.iter().filter(|o| o[0] == 1).count();
                println!("  {} kem_dec_api: rejected {rejected}/{}; differs from plain C kem_dec: {:?}", p.name(), api.len(), diff);
            }
            if suite == "T5" {
                let m = &outs_by_id["kem_dec-sotp-malleable"];
                println!("  {} ePrint 2023/1188 vectors: {} (all rejected by C)", p.name(), m.len());
                ok &= !m.is_empty();
                let bf = &outs_by_id["kem_dec-bitflip"];
                println!("  {} bitflip: rejected {}/{}", p.name(), bf.iter().filter(|o| o[0] == 1).count(), bf.len());
            }
        }
    }
    // accumulated vector
    if want("ACC") {
        for p in a.params() {
            let t0 = Instant::now();
            let r = suites::accumulate(&c, p, &suites::ACC_CHECKPOINTS).unwrap();
            let mut s = String::from("# accumulated vector: iterations, SHA-256 (suites.rs accumulate)\n");
            for (n, h) in r {
                s += &format!("{n} {}\n", hex(&h));
            }
            let sub = dir.join("ACC");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("{}.txt", p.name())), s).unwrap();
            println!("ACC {} ({:.1}s)", p.name(), t0.elapsed().as_secs_f32());
        }
    }
    ok
}

fn check(a: &Args) -> bool {
    let dir = dir_of(a);
    let tname = a.get("target").unwrap_or("c");
    let t = target(tname);
    let b = builder(tname);
    let want = |s: &str| a.get("suite").is_none_or(|x| x == s);
    let mut all_ok = true;
    let mut totals = (0usize, 0usize, 0usize, 0usize);
    if want("T1") {
        for p in a.params() {
            match kat::check(t.as_ref(), p, &dir.join("kat")) {
                Ok(r) => {
                    println!("T1 {} KAT {}/{} (unsupported calls {})", p.name(), r.pass, r.entries, r.unsupported);
                    for f in &r.failures {
                        println!("    {f}");
                    }
                    all_ok &= r.pass == r.entries;
                }
                Err(e) => {
                    println!("T1 {} error: {e}", p.name());
                    all_ok = false;
                }
            }
        }
    }
    for suite in SUITES {
        if !want(suite) {
            continue;
        }
        for p in a.params() {
            for g in suites::groups(suite, p, b.as_ref(), &dir) {
                if a.get("func").is_some_and(|f| f != g.func) {
                    continue;
                }
                if std::env::var_os("NTRUP_PROGRESS").is_some() {
                    eprintln!("progress: {suite} {} {}", p.name(), g.id);
                }
                let path = dir.join(suite).join(p.name()).join(format!("{}.txt", g.id));
                let file = match baseline::read(&path) {
                    Ok(f) => f,
                    Err(e) => {
                        println!("{suite} {} {}: {e}", p.name(), g.id);
                        all_ok = false;
                        continue;
                    }
                };
                let r: Report = baseline::check(t.as_ref(), p, &file, &g.cases);
                totals.0 += r.pass;
                totals.1 += r.fail;
                totals.2 += r.unsupported;
                totals.3 += r.panics;
                let st = if !r.ok() {
                    "FAIL"
                } else if r.unsupported > 0 {
                    "SKIP"
                } else {
                    "ok"
                };
                if st != "ok" || a.get("verbose").is_some() {
                    println!(
                        "{suite} {} {:<30} {st} pass {} fail {} unsupported {} panic {}",
                        p.name(),
                        g.id,
                        r.pass,
                        r.fail,
                        r.unsupported,
                        r.panics
                    );
                    for f in &r.first_failures {
                        println!("    {f}");
                    }
                }
                all_ok &= r.ok();
            }
            println!("{suite} {} done", p.name());
        }
    }
    if want("ACC") {
        let max: usize = a.get("acc-max").map(|s| s.parse().unwrap()).unwrap_or(1000);
        for p in a.params() {
            let text = std::fs::read_to_string(dir.join("ACC").join(format!("{}.txt", p.name()))).unwrap_or_default();
            let wanted: Vec<(usize, String)> = text
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .map(|l| {
                    let (n, h) = l.split_once(' ').unwrap();
                    (n.parse().unwrap(), h.to_string())
                })
                .filter(|(n, _)| *n <= max)
                .collect();
            let cps: Vec<usize> = wanted.iter().map(|x| x.0).collect();
            match suites::accumulate(t.as_ref(), p, &cps) {
                Ok(got) => {
                    let same = got.iter().zip(&wanted).all(|((n, h), (wn, wh))| n == wn && hex(h) == *wh);
                    println!("ACC {} iterations {:?}: {}", p.name(), cps, if same { "ok" } else { "FAIL" });
                    all_ok &= same && !cps.is_empty();
                }
                Err(e) => {
                    println!("ACC {} error: {e}", p.name());
                    all_ok = false;
                }
            }
        }
    }
    println!(
        "total: pass {} fail {} unsupported {} panic {} -> {}",
        totals.0,
        totals.1,
        totals.2,
        totals.3,
        if all_ok { "PASS" } else { "FAIL" }
    );
    all_ok
}

/// T7 differential test: T2-style inputs from fresh seeds, both implementations, for a while.
fn diff(a: &Args) -> bool {
    let ta = target(a.get("a").unwrap_or("c"));
    let tb = target(a.get("b").unwrap_or("rust"));
    let bld = builder(a.get("b").unwrap_or("rust"));
    let secs: u64 = a.get("seconds").map(|s| s.parse().unwrap()).unwrap_or(10);
    let seed: u64 = a.get("seed").map(|s| s.parse().unwrap()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
    });
    println!("diff {} vs {} seed {seed} {secs}s", ta.name(), tb.name());
    let mut rng = Rng::from_seed(seed);
    let params = a.params();
    let funcs: Vec<_> = FUNCS.iter().filter(|f| a.get("func").is_none_or(|x| x == f.name)).collect();
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut n, mut bad, mut unsup) = (0u64, 0u64, 0u64);
    let out_dir = std::env::temp_dir().join("ntrup-diff");
    while Instant::now() < end {
        let p = params[rng.below(params.len() as u64) as usize];
        let f = funcs[rng.below(funcs.len() as u64) as usize];
        if !f.applies(p) {
            continue;
        }
        let g = Gen::new(p, bld.as_ref());
        let mut spec = *f;
        spec.t2 = 4;
        let label = format!("T7/{}/{}/{}", p.name(), f.name, rng.next_u64());
        for (_, input) in g.t2_label(&spec, &label) {
            n += 1;
            let ra = call_guarded(ta.as_ref(), p, f.name, &input);
            let rb = call_guarded(tb.as_ref(), p, f.name, &input);
            match (&ra, &rb) {
                (Ok(x), Ok(y)) if x == y => {}
                (Err(ntru_plus_tests::target::CallError::Unsupported), _)
                | (_, Err(ntru_plus_tests::target::CallError::Unsupported)) => unsup += 1,
                _ => {
                    bad += 1;
                    let _ = std::fs::create_dir_all(&out_dir);
                    let path = out_dir.join(format!("{}-{}-{n}.txt", p.name(), f.name));
                    let _ = std::fs::write(&path, format!("{} {}\n{:?}\n{:?}\n", f.name, hex(&input), ra, rb));
                    if bad <= 5 {
                        println!("difference: {} {} -> {}", p.name(), f.name, path.display());
                    }
                }
            }
        }
    }
    println!("cases {n}, differences {bad}, unsupported {unsup}");
    bad == 0
}

/// Inputs of the three KEM operations: (keygen coins_f || coins_g, encaps pk || m, decaps sk || ct).
/// Keys and ciphertexts come from `b` (C when linked).
fn kem_inputs(b: &dyn Target, p: Param, label: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pp = p.params();
    let mut rng = Rng::from_label(label);
    loop {
        let kp_in = rng.bytes(64);
        let kp = b.call(p, "kem_keypair_derand", &kp_in).unwrap();
        if kp[0] != 0 {
            continue; // not invertible (rare): draw again
        }
        let (pk, sk) = kp[1..].split_at(pp.pk_bytes);
        let enc_in = [pk, &rng.bytes(pp.msg_bytes)].concat();
        let ct = b.call(p, "kem_enc_derand", &enc_in).unwrap();
        let dec_in = [sk, &ct[1..1 + pp.ct_bytes]].concat();
        return (kp_in, enc_in, dec_in);
    }
}

/// Performance comparison (methodology 1.8 "run time +10%"): times key generation
/// (`kem_keypair_derand`), encapsulation (`kem_enc_derand`) and decapsulation (`kem_dec`) of the
/// two targets alternately on the same inputs; the minimum over rounds of the mean of one call.
/// Both targets go through the same `Target` path (input parsing and output copy included).
fn bench(a: &Args) -> bool {
    let ta = target(a.get("a").unwrap_or("c"));
    let tb = target(a.get("b").unwrap_or("rust"));
    let iters: u32 = a.get("iters").map(|s| s.parse().unwrap()).unwrap_or(500);
    let rounds: u32 = a.get("rounds").map(|s| s.parse().unwrap()).unwrap_or(7);
    println!("bench {} vs {} (mean µs per call, minimum of {rounds} rounds x {iters})", ta.name(), tb.name());
    println!("| param | op | {} | {} | ratio |", ta.name(), tb.name());
    println!("|---|---|---|---|---|");
    for p in a.params() {
        let (kp_in, enc_in, dec_in) = kem_inputs(builder("rust").as_ref(), p, "BENCH");
        for (op, func, input) in
            [("keygen", "kem_keypair_derand", &kp_in), ("encaps", "kem_enc_derand", &enc_in), ("decaps", "kem_dec", &dec_in)]
        {
            let (mut best_a, mut best_b) = (f64::MAX, f64::MAX);
            for _ in 0..rounds {
                for (t, best) in [(&ta, &mut best_a), (&tb, &mut best_b)] {
                    let start = Instant::now();
                    for _ in 0..iters {
                        std::hint::black_box(t.call(p, func, std::hint::black_box(input)).unwrap());
                    }
                    let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(iters);
                    *best = best.min(us);
                }
            }
            println!("| {} | {op} | {best_a:.1} | {best_b:.1} | {:.2} |", p.name(), best_b / best_a);
        }
    }
    true
}

/// T6 stack: runs one operation on a thread with a given stack size and finds the smallest size
/// that does not overflow by bisection in child processes (an overflow aborts the process).
/// Host (release) values; thumbv7em differs.
/// The overflow point moves by about a page between runs (thread stack placement), so after the
/// bisection (4 KiB) the size is refined in 1 KiB steps: the result is the smallest size at which
/// `--reps` runs (default 5) all pass. KiB.
fn stack(a: &Args) -> bool {
    let exe = std::env::current_exe().unwrap();
    let targets: Vec<&str> = a.get("targets").unwrap_or("c,rust").split(',').collect();
    let path = a.get("path").unwrap_or("direct").to_string();
    let ops: Vec<&str> = a.get("ops").unwrap_or("none,keygen,encaps,decaps").split(',').collect();
    let reps: usize = a.get("reps").map(|s| s.parse().unwrap()).unwrap_or(5);
    println!("path: {path}");
    println!("| param | op | {} |", targets.join(" | "));
    println!("|---|---|{}", "---|".repeat(targets.len()));
    for p in a.params() {
        for op in ops.iter().copied() {
            let mut row = Vec::new();
            for t in &targets {
                let ok = |kib: usize| {
                    std::process::Command::new(&exe)
                        .args(["stack-probe", "--target", t, "--param", p.name(), "--op", op, "--kib", &kib.to_string(), "--path", &path])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success())
                };
                let (mut lo, mut hi) = (4usize, 1024usize);
                if !ok(hi) {
                    row.push(format!(">{hi}"));
                    continue;
                }
                while hi - lo > 4 {
                    let mid = (lo + hi) / 2;
                    if ok(mid) { hi = mid } else { lo = mid }
                }
                let mut k = lo.saturating_sub(4).max(4) + 1;
                while !(0..reps).all(|_| ok(k)) {
                    k += 1;
                }
                // below the minimum thread stack (glibc, 16 KiB) sizes are not distinguished
                row.push(if k <= 16 { "≤16".to_string() } else { format!("{k}") });
            }
            println!("| {} | {op} | {} |", p.name(), row.join(" | "));
        }
    }
    true
}

fn stack_probe(a: &Args) -> bool {
    let t = a.get("target").unwrap_or("rust").to_string();
    let p = Param::from_name(a.get("param").unwrap_or("768")).unwrap();
    let op = a.get("op").unwrap_or("keygen").to_string();
    let kib: usize = a.get("kib").unwrap().parse().unwrap();
    let (kp_in, enc_in, dec_in) = kem_inputs(builder(&t).as_ref(), p, "STACK");
    // `-np` (direct path): the same input as the operation without it
    let (func, input) = match op.strip_suffix("-np").unwrap_or(&op) {
        "none" | "keygen" | "keygen-rng" => ("kem_keypair_derand", kp_in),
        "keygen-seed" => ("kem_keypair_seed", kp_in),
        "encaps" => ("kem_enc_derand", enc_in),
        "decaps" => ("kem_dec", dec_in),
        _ => panic!("no operation {op}"),
    };
    if a.get("path").unwrap_or("direct") == "direct" {
        let f = ntru_plus_tests::stack_direct::prepare(&t, p, &op, &input);
        let h = std::thread::Builder::new().stack_size(kib * 1024).spawn(f).unwrap();
        return h.join().unwrap_or(false);
    }
    let h = std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(move || op == "none" || target(&t).call(p, func, &input).is_ok())
        .unwrap();
    h.join().unwrap_or(false)
}
