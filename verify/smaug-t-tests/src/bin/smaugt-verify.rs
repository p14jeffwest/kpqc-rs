//! SMAUG-T verification runner.
//!
//! ```text
//! smaugt-verify gen     --baseline DIR [--kat-src DIR]          build expected results with C (needs c-ref)
//! smaugt-verify check   --baseline DIR --target c|rust [--suite T1|T2|..|ACC] [--mode m] [--acc-max N]
//! smaugt-verify diff    --a c --b rust [--seconds S] [--seed X] [--mode m] [--func f]   differential test (T7)
//! smaugt-verify catalog                                          function list (table for the design docs)
//! ```

use smaug_t_tests::baseline::{self, Report};
use smaug_t_tests::catalog::FUNCS;
use smaug_t_tests::inputs::Gen;
use smaug_t_tests::rng::Rng;
use smaug_t_tests::suites::{self, SUITES};
use smaug_t_tests::exceptions::{self, Expect};
use smaug_t_tests::target::{call_guarded, CallError, Target};
use smaug_t_tests::{hex, kat, Mode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn target(name: &str) -> Box<dyn Target> {
    match name {
        #[cfg(feature = "c-ref")]
        "c" => Box::new(smaug_t_tests::target_c::CRef),
        #[cfg(feature = "rust-impl")]
        "rust" => Box::new(smaug_t_tests::target_rust::RustImpl),
        _ => {
            eprintln!("대상 '{name}'을 쓸 수 없다 (기능 c-ref / rust-impl 확인)");
            std::process::exit(2)
        }
    }
}

/// 올바른 키·암호문을 만들 구현: C가 있으면 C, 없으면 시험 대상
fn builder(t: &str) -> Box<dyn Target> {
    if cfg!(feature = "c-ref") { target("c") } else { target(t) }
}

struct Args(HashMap<String, String>);
impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(|s| s.as_str())
    }
    fn modes(&self) -> Vec<Mode> {
        match self.get("mode") {
            Some(m) => vec![Mode::from_name(m).expect("모드: mode1|mode3|mode5|modet")],
            None => Mode::ALL.to_vec(),
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first().cloned() else {
        eprintln!("사용법: smaugt-verify gen|check|diff|bench|stack|catalog ...");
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
            eprintln!("모르는 명령 {cmd}");
            false
        }
    };
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn catalog() {
    println!("| 함수 | C 파일 | 등급 | 모드 | 입력 | 출력 | T2 수 |");
    println!("|---|---|---|---|---|---|---|");
    for f in FUNCS {
        let modes: Vec<&str> = Mode::ALL.iter().filter(|m| f.applies(**m)).map(|m| m.name()).collect();
        let modes = if modes.len() == 4 { "전부".to_string() } else { modes.join(", ") };
        let args: Vec<String> = f.args.iter().map(|a| format!("{a:?}")).collect();
        println!("| `{}` | {} | {} | {} | {} | {} | {} |", f.name, f.c_file, f.grade, modes, args.join(", "), f.out, f.t2);
    }
}

fn dir_of(a: &Args) -> PathBuf {
    PathBuf::from(a.get("baseline").unwrap_or("baseline/smaug-t"))
}

#[cfg(not(feature = "c-ref"))]
fn cmd_gen(_: &Args) -> bool {
    eprintln!("gen은 C 참조 코드가 필요하다 (기능 c-ref)");
    false
}

#[cfg(feature = "c-ref")]
fn cmd_gen(a: &Args) -> bool {
    use smaug_t_tests::target_c::CRef;
    let dir = dir_of(a);
    let c = CRef;
    let mut ok = true;
    // T1 입력: KAT DRBG로 d, seed, mu
    for mode in a.modes() {
        let rsp_path = dir.join(format!("kat/PQCkemKAT_smaugt_{}.rsp", mode.name()));
        let Ok(text) = std::fs::read_to_string(&rsp_path) else {
            eprintln!("{} 없음 (gen.sh가 먼저 복사한다)", rsp_path.display());
            return false;
        };
        let msg = mode.params().msg_bytes;
        let mut s = String::from("# count d seed mu  (KAT seed로 KpqClean rng.c DRBG를 초기화해 d(32), seed(32), mu 순서로 뽑음)\n");
        for e in kat::parse_rsp(&text) {
            let seed48: [u8; 48] = e.seed.as_slice().try_into().unwrap();
            let v = smaug_t_ref::kat_drbg(&seed48, &[32, 32, msg]);
            s += &format!("{} {} {} {}\n", e.count, hex(&v[..32]), hex(&v[32..64]), hex(&v[64..]));
        }
        std::fs::write(dir.join(format!("kat/kat-inputs-{}.txt", mode.name())), s).unwrap();
        let r = kat::check(&c, mode, &dir.join("kat")).unwrap();
        println!("T1 {} KAT {}/{}", mode.name(), r.pass, r.entries);
        ok &= r.pass == r.entries;
    }
    // T2~T5
    for suite in SUITES {
        if a.get("suite").is_some_and(|s| s != suite) {
            continue;
        }
        for mode in a.modes() {
            let t0 = Instant::now();
            let groups = suites::groups(suite, mode, &c);
            let sub = dir.join(suite).join(mode.name());
            std::fs::create_dir_all(&sub).unwrap();
            let mut n = 0;
            for g in &groups {
                let outs: Vec<Vec<u8>> = g
                    .cases
                    .iter()
                    .map(|(l, i)| {
                        call_guarded(&c, mode, g.func, i).unwrap_or_else(|e| panic!("C {} {l}: {e:?}", g.func))
                    })
                    .collect();
                if g.id == "kem_dec-bitflip" {
                    let (same, all) = suites::check_rejection(&c, mode, &g.cases, &outs);
                    println!("  {} 암묵적 거부 값과 같음: {same}/{all}", mode.name());
                    ok &= same == all;
                }
                n += g.cases.len();
                let text = baseline::render(suite, mode, g.func, &g.cases, &outs);
                std::fs::write(sub.join(format!("{}.txt", g.id)), text).unwrap();
            }
            println!("{suite} {} 묶음 {} 사례 {n} ({:.1}s)", mode.name(), groups.len(), t0.elapsed().as_secs_f32());
        }
    }
    // 누적 벡터
    if a.get("suite").is_none_or(|s| s == "ACC") {
        for mode in a.modes() {
            let t0 = Instant::now();
            let r = suites::accumulate(&c, mode, &suites::ACC_CHECKPOINTS).unwrap();
            let mut s = String::from("# 누적 벡터: 반복 수, SHA-256 (suites.rs accumulate)\n");
            for (n, h) in r {
                s += &format!("{n} {}\n", hex(&h));
            }
            let sub = dir.join("ACC");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("{}.txt", mode.name())), s).unwrap();
            println!("ACC {} ({:.1}s)", mode.name(), t0.elapsed().as_secs_f32());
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
        for mode in a.modes() {
            match kat::check(t.as_ref(), mode, &dir.join("kat")) {
                Ok(r) => {
                    println!("T1 {} KAT {}/{}", mode.name(), r.pass, r.entries);
                    for f in &r.failures {
                        println!("    {f}");
                    }
                    all_ok &= r.pass == r.entries;
                }
                Err(e) => {
                    println!("T1 {} 오류: {e}", mode.name());
                    all_ok = false;
                }
            }
        }
    }
    for suite in SUITES {
        if !want(suite) {
            continue;
        }
        for mode in a.modes() {
            let groups = suites::groups(suite, mode, b.as_ref());
            for g in groups {
                if a.get("func").is_some_and(|f| f != g.func) {
                    continue;
                }
                if std::env::var_os("SMAUGT_PROGRESS").is_some() {
                    eprintln!("진행: {suite} {} {}", mode.name(), g.id);
                }
                let path = dir.join(suite).join(mode.name()).join(format!("{}.txt", g.id));
                let file = match baseline::read(&path) {
                    Ok(f) => f,
                    Err(e) => {
                        println!("{suite} {} {}: {e}", mode.name(), g.id);
                        all_ok = false;
                        continue;
                    }
                };
                let r: Report = baseline::check(t.as_ref(), mode, &file, &g.cases);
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
                        "{suite} {} {:<28} {st} 통과 {} 실패 {} 미지원 {} panic {}",
                        mode.name(),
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
            println!("{suite} {} 끝", mode.name());
        }
    }
    if want("ACC") {
        let max: usize = a.get("acc-max").map(|s| s.parse().unwrap()).unwrap_or(1000);
        for mode in a.modes() {
            let path = dir.join("ACC").join(format!("{}.txt", mode.name()));
            let text = std::fs::read_to_string(&path).unwrap_or_default();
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
            match suites::accumulate(t.as_ref(), mode, &cps) {
                Ok(got) => {
                    let same = got.iter().zip(&wanted).all(|((n, h), (wn, wh))| n == wn && hex(h) == *wh);
                    println!("ACC {} 반복 {:?}: {}", mode.name(), cps, if same { "ok" } else { "FAIL" });
                    all_ok &= same && !cps.is_empty();
                }
                Err(e) => {
                    println!("ACC {} 오류: {e}", mode.name());
                    all_ok = false;
                }
            }
        }
    }
    println!(
        "합계: 통과 {} 실패 {} 미지원 {} panic {} → {}",
        totals.0,
        totals.1,
        totals.2,
        totals.3,
        if all_ok { "통과" } else { "실패" }
    );
    all_ok
}

/// T7 차등 시험: 시간 동안 새 시드로 T2식 입력을 만들어 두 구현을 비교한다.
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
    let modes = a.modes();
    let funcs: Vec<_> = FUNCS.iter().filter(|f| a.get("func").is_none_or(|x| x == f.name)).collect();
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut n, mut bad, mut unsup) = (0u64, 0u64, 0u64);
    while Instant::now() < end {
        let mode = modes[rng.below(modes.len() as u64) as usize];
        let f = funcs[rng.below(funcs.len() as u64) as usize];
        if !f.applies(mode) {
            continue;
        }
        let g = Gen::new(mode, bld.as_ref());
        // 한 번에 몇 사례씩: 생성기는 라벨 시드를 쓰므로 사례 번호를 무작위로 골라 다양하게 한다
        let mut spec = *f;
        spec.t2 = 4;
        let label_seed = rng.next_u64();
        let cases = gen_with_seed(&g, &spec, label_seed);
        for (_, input) in cases {
            n += 1;
            let ra = call_guarded(ta.as_ref(), mode, f.name, &input);
            let rb = call_guarded(tb.as_ref(), mode, f.name, &input);
            // Exception table (ADR-0008 D-1 etc.): the side that follows the decision must reject; outputs are not compared
            if let Some(Expect::Reject) = exceptions::by_input(mode, f.name, &input) {
                let ok = |t: &dyn Target, r: &Result<Vec<u8>, CallError>| {
                    if t.follows_decisions() { matches!(r, Err(CallError::Rejected)) } else { r.is_ok() }
                };
                if !(ok(ta.as_ref(), &ra) && ok(tb.as_ref(), &rb)) {
                    bad += 1;
                    if bad <= 5 {
                        println!("차이(예외 표): {} {} 입력 {}", mode.name(), f.name, hex(&input));
                        save_crash(mode, f.name, &input);
                    }
                }
                continue;
            }
            match (&ra, &rb) {
                (Ok(x), Ok(y)) if x == y => {}
                (Err(CallError::Unsupported), _)
                | (_, Err(CallError::Unsupported)) => unsup += 1,
                _ => {
                    bad += 1;
                    if bad <= 5 {
                        println!("차이: {} {} 입력 {}", mode.name(), f.name, hex(&input));
                        save_crash(mode, f.name, &input);
                    }
                }
            }
        }
    }
    println!("사례 {n}, 차이 {bad}, 미지원 {unsup}");
    bad == 0
}

fn gen_with_seed(g: &Gen, spec: &smaug_t_tests::catalog::FuncSpec, seed: u64) -> Vec<(String, Vec<u8>)> {
    g.t2_label(spec, &format!("T7/{}/{}/{seed}", g.mode.name(), spec.name))
}

fn save_crash(mode: Mode, func: &str, input: &[u8]) {
    let d = Path::new("target/smaugt-diff");
    let _ = std::fs::create_dir_all(d);
    let _ = std::fs::write(d.join(format!("{}-{func}-{}.hex", mode.name(), &hex(&smaug_t_tests::sha256(input))[..12])), hex(input));
}

/// Performance comparison (3-test-requirements.md section 13, methodology 1.8 "run time +10%"): times C and
/// Rust key generation, encapsulation and decapsulation alternately on the same inputs, and uses the minimum
/// per round (mean of one call). Both targets go through the same `Target` path (input parsing and output copy included).
fn bench(a: &Args) -> bool {
    let ta = target(a.get("a").unwrap_or("c"));
    let tb = target(a.get("b").unwrap_or("rust"));
    let iters: u32 = a.get("iters").map(|s| s.parse().unwrap()).unwrap_or(500);
    let rounds: u32 = a.get("rounds").map(|s| s.parse().unwrap()).unwrap_or(7);
    println!("bench {} vs {} (1회 평균 µs, 라운드 {rounds} x {iters}회 중 최소)", ta.name(), tb.name());
    println!("| 모드 | 연산 | {} | {} | 비율 |", ta.name(), tb.name());
    println!("|---|---|---|---|---|");
    let mut rng = Rng::from_label("BENCH");
    for mode in a.modes() {
        let p = mode.params();
        let kp_in = rng.bytes(64);
        let kp = ta.call(mode, "kem_keypair_internal", &kp_in).unwrap();
        let (pk, sk) = kp.split_at(p.pk_bytes);
        let enc_in = [pk, &rng.bytes(p.msg_bytes)].concat();
        let ct = ta.call(mode, "kem_enc_internal", &enc_in).unwrap();
        let dec_in = [sk, &ct[..p.ct_bytes]].concat();
        for (op, input) in [("keygen", &kp_in), ("encaps", &enc_in), ("decaps", &dec_in)] {
            let func = match op {
                "keygen" => "kem_keypair_internal",
                "encaps" => "kem_enc_internal",
                _ => "kem_dec",
            };
            let (mut best_a, mut best_b) = (f64::MAX, f64::MAX);
            for _ in 0..rounds {
                for (t, best) in [(&ta, &mut best_a), (&tb, &mut best_b)] {
                    let start = Instant::now();
                    for _ in 0..iters {
                        std::hint::black_box(t.call(mode, func, std::hint::black_box(input)).unwrap());
                    }
                    let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(iters);
                    *best = best.min(us);
                }
            }
            println!("| {} | {op} | {best_a:.1} | {best_b:.1} | {:.2} |", mode.name(), best_b / best_a);
        }
    }
    true
}

/// T6 스택 (기록만): 연산 하나를 정한 크기의 스레드 스택에서 돌려, 넘치지 않는 최소 크기를
/// 하위 프로세스로 이분 탐색한다 (넘치면 프로세스가 중단되므로). 단위 KiB, 4 KiB 정밀도.
/// 실행기의 입력 해석·출력 버퍼(힙)는 두 대상에 같다. 호스트(release) 기준이며 thumbv7em과 다르다.
fn stack(a: &Args) -> bool {
    let exe = std::env::current_exe().unwrap();
    let targets: Vec<&str> = a.get("targets").unwrap_or("c,rust").split(',').collect();
    let path = a.get("path").unwrap_or("direct").to_string();
    let ops: Vec<&str> = a.get("ops").unwrap_or("none,keygen,encaps,decaps").split(',').collect();
    println!("경로: {path}");
    println!("| 모드 | 연산 | {} |", targets.join(" | "));
    println!("|---|---|{}", "---|".repeat(targets.len()));
    for mode in a.modes() {
        for op in ops.iter().copied() {
            let mut row = Vec::new();
            for t in &targets {
                let ok = |kib: usize| {
                    std::process::Command::new(&exe)
                        .args(["stack-probe", "--target", t, "--mode", mode.name(), "--op", op, "--kib", &kib.to_string(), "--path", &path])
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
                row.push(format!("{hi}"));
            }
            println!("| {} | {op} | {} |", mode.name(), row.join(" | "));
        }
    }
    true
}

fn stack_probe(a: &Args) -> bool {
    let t = a.get("target").unwrap_or("rust").to_string();
    let mode = Mode::from_name(a.get("mode").unwrap_or("mode1")).unwrap();
    let op = a.get("op").unwrap_or("keygen").to_string();
    let kib: usize = a.get("kib").unwrap().parse().unwrap();
    // 입력은 스레드 밖에서 만든다 (C 빌더 사용)
    let p = mode.params();
    let b = builder(&t);
    let mut rng = Rng::from_label("STACK");
    let kp_in = rng.bytes(64);
    let kp = b.call(mode, "kem_keypair_internal", &kp_in).unwrap();
    let (pk, sk) = kp.split_at(p.pk_bytes);
    let enc_in = [pk, &rng.bytes(p.msg_bytes)].concat();
    let ct = b.call(mode, "kem_enc_internal", &enc_in).unwrap();
    let dec_in = [sk, &ct[..p.ct_bytes]].concat();
    let (func, input) = match op.as_str() {
        "keygen" => ("kem_keypair_internal", kp_in),
        "encaps" => ("kem_enc_internal", enc_in),
        _ => ("kem_dec", dec_in),
    };
    if a.get("path").unwrap_or("direct") == "direct" {
        // ADR-0010 R-5: closure that only calls the operation (inputs are prepared outside the thread)
        let f = smaug_t_tests::stack_direct::prepare(&t, mode, &op, &input);
        let h = std::thread::Builder::new().stack_size(kib * 1024).spawn(f).unwrap();
        return h.join().unwrap_or(false);
    }
    let h = std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(move || target(&t).call(mode, func, &input).is_ok())
        .unwrap();
    h.join().unwrap_or(false)
}
