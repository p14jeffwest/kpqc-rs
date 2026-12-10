//! NTRU+ verification runner.
//!
//! ```text
//! ntrup-verify gen     --baseline DIR [--param p] [--suite S]   build expected results with C (needs c-ref)
//! ntrup-verify check   --baseline DIR --target c|rust [--suite T1|T2|..|ACC] [--param p] [--func f] [--acc-max N]
//! ntrup-verify diff    --a c --b rust [--seconds S] [--seed X] [--param p] [--func f]   differential test (T7)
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
