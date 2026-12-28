//! Stack, speed and constant-time measurements (stage 5). Results:
//! `docs/haetae/5-conversion-certificate.md`.

use crate::codec::W;
use crate::inputs::Gen;
use crate::rng::Rng;
use crate::target::Target;
use crate::Param;

/// Operation whose stack is measured. Its inputs are ready on the heap.
pub type Op = Box<dyn FnOnce() -> bool + Send>;

/// `keygen`, `load` (import of an expanded key), `sign`, `verify`, or `none` (an empty thread).
/// C runs through the shim (its input checks and output buffers are included, a few KiB). Rust
/// calls the public function directly; `<op>-np` calls it through a hidden function pointer, so
/// that it cannot be inlined into the closure. Return values count.
pub fn stack_op(target: &str, g: &Gen, op: &str) -> Op {
    let base = op.strip_suffix("-np").unwrap_or(op);
    let (k, p) = (&g.keys[0], g.param);
    if base == "none" {
        return Box::new(|| true);
    }
    // a signature with several attempts and a message of moderate size
    let msg = vec![5u8; 100];
    let sig = g.build("api_sign_det", &W::new().var(&k.sk).var(&[]).var(&msg).done())[1..].to_vec();
    if target == "c" {
        #[cfg(feature = "c-ref")]
        {
            let (f, input) = match base {
                "keygen" => ("keypair_internal", vec![9; 32]),
                "load" => ("sk_from_expanded", W::new().var(&k.sk).done()),
                "sign" => ("sign_internal", W::new().bytes(&k.sk).bytes(&[0; 32]).var(&[]).var(&msg).done()),
                "verify" => ("verify_internal", W::new().bytes(&k.vk).var(&[]).var(&msg).var(&sig).done()),
                _ => panic!("no operation {op}"),
            };
            return Box::new(move || haetae_ref::call(p.mode(), haetae_ref::Form::Native, f, &input).is_ok());
        }
    }
    #[cfg(feature = "rust-impl")]
    {
        use haetae_sig::{Haetae2, Haetae3, Haetae5};
        let a = (k.sk.clone(), k.vk.clone(), msg, sig, op.ends_with("-np"));
        return match p {
            Param::M2 => rust_op::<Haetae2>(base, a),
            Param::M3 => rust_op::<Haetae3>(base, a),
            Param::M5 => rust_op::<Haetae5>(base, a),
        };
    }
    #[allow(unreachable_code)]
    {
        let _ = (msg, sig, p);
        panic!("no target {target}")
    }
}

#[cfg(feature = "rust-impl")]
fn rust_op<P: haetae_sig::ParameterSet>(op: &str, (sk, vk, msg, sig, np): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, bool)) -> Op {
    use haetae_sig::{ExpandedSigningKey, InvalidKey, Signature, SigningKey, VerifyingKey};
    use hybrid_array::Array;
    use std::hint::black_box;
    let load = |b: &[u8]| Box::new(ExpandedSigningKey::<P>::from_expanded_bytes(&Array::try_from(b).unwrap()).unwrap());
    match op {
        "keygen" => {
            let f: fn(&[u8; 32]) -> SigningKey<P> = SigningKey::from_seed;
            Box::new(move || {
                let k = if np { black_box(f)(&[9; 32]) } else { SigningKey::<P>::from_seed(&[9; 32]) };
                black_box(&k);
                true
            })
        }
        "load" => {
            let b = Box::new(Array::try_from(&sk[..]).unwrap());
            let f: fn(&Array<u8, P::SkSize>) -> Result<ExpandedSigningKey<P>, InvalidKey> = ExpandedSigningKey::from_expanded_bytes;
            Box::new(move || {
                let r = if np { black_box(f)(&b) } else { ExpandedSigningKey::<P>::from_expanded_bytes(&b) };
                black_box(&r).is_ok()
            })
        }
        "sign" => {
            let k = load(&sk);
            type F<P> = fn(&ExpandedSigningKey<P>, &[u8], &[u8]) -> Result<Signature<P>, haetae_sig::signature::Error>;
            let f: F<P> = ExpandedSigningKey::sign_with_context;
            Box::new(move || {
                let r = if np { black_box(f)(&k, &[], &msg) } else { k.sign_with_context(&[], &msg) };
                black_box(&r).is_ok()
            })
        }
        "verify" => {
            let (k, s) = (Box::new(VerifyingKey::<P>::try_from(&vk[..]).unwrap()), Box::new(Signature::<P>::try_from(&sig[..]).unwrap()));
            type F<P> = fn(&VerifyingKey<P>, &[u8], &[u8], &Signature<P>) -> Result<(), haetae_sig::signature::Error>;
            let f: F<P> = VerifyingKey::verify_with_context;
            Box::new(move || if np { black_box(f)(&k, &[], &msg, &s) } else { k.verify_with_context(&[], &msg, &s) }.is_ok())
        }
        _ => panic!("no operation {op}"),
    }
}

/// Bytes of stack that `op` touches: a thread with a large stack fills the part below the current
/// frame with a pattern, runs `op` and looks for the lowest changed byte. (Thread-local storage
/// of the C shim, 575 KiB, lies in the thread's stack, so the smallest usable thread size, as
/// measured for NTRU+, does not work here.)
pub fn stack_depth(op: Op) -> usize {
    const AREA: usize = 4 << 20;
    const KEEP: usize = 512; // frames of the functions here
    const PATTERN: u8 = 0xa5;
    #[inline(never)]
    fn here() -> usize {
        let x = 0u8;
        std::hint::black_box(&raw const x) as usize
    }
    std::thread::Builder::new()
        .stack_size(AREA + (2 << 20))
        .spawn(move || {
            let top = here() - KEEP;
            // SAFETY: inside the stack of this thread, below all live frames
            for i in 0..AREA {
                unsafe { ((top - i) as *mut u8).write_volatile(PATTERN) };
            }
            assert!(op());
            let low = (top - AREA + 1..=top).find(|&a| unsafe { (a as *const u8).read_volatile() } != PATTERN);
            low.map_or(0, |a| top - a) + KEEP
        })
        .unwrap()
        .join()
        .unwrap()
}

/// Inputs of a speed measurement: the same `n` inputs for every implementation, so that signing
/// makes the same number of attempts
pub fn bench_inputs(g: &Gen, op: &str, n: usize) -> (&'static str, Vec<Vec<u8>>) {
    let mut r = Rng::from_label(&format!("BENCH/{}/{op}", g.param.name()));
    let msg = [7u8; 64];
    let mut one = |f| match f {
        "keypair_internal" => r.bytes(32),
        "sk_from_expanded" => W::new().var(&g.keys[r.below(4) as usize].sk).done(),
        "sign_internal" => W::new().bytes(&g.keys[r.below(4) as usize].sk).bytes(&r.bytes(32)).var(&[]).var(&msg).done(),
        _ => {
            let s = &g.sigs[r.below(12) as usize];
            g.signed("verify_internal", &g.keys[s.key].vk, &s.ctx, &s.msg, &s.sig)
        }
    };
    let f = match op {
        "keygen" => "keypair_internal",
        "load" => "sk_from_expanded",
        "sign" => "sign_internal",
        "verify" => "verify_internal",
        _ => panic!("no operation {op}"),
    };
    (f, (0..n).map(|_| one(f)).collect())
}

/// Constant-time check: runs the functions on input whose secret bytes are marked as undefined
/// and prints how many reports each one causes. Run it under Valgrind memcheck
/// (`verify/scripts/haetae-ct.sh`); the places are in Valgrind's log.
pub fn ct(t: &dyn Target, g: &Gen, only: Option<&str>) {
    use crate::vg as ct;
    let (p, pp, k) = (g.param, &g.p, &g.keys[0]);
    // (function, secret range of the input; the rest is public)
    let mut jobs: Vec<(&str, Vec<u8>, std::ops::Range<usize>)> = Vec::new();
    const ALL_SECRET: [&str; 40] = [
        "montgomery_reduce", "poly_caddq", "poly_freeze", "poly_freeze2q", "poly_reduce2q", "poly_ntt", "poly_invntt_tomont",
        "poly_pointwise_montgomery", "poly_highbits", "poly_lowbits", "poly_highbits_hint", "poly_lsb", "poly_fromcrt0", "poly_fromcrt",
        "poly_decompose_vk", "poly_compose", "poly_cadd_dq2alpha", "poly_csub_dq2alpha", "poly_cneg", "poly_challenge",
        "pack_challenge_input", "fixpoint_mul", "fixpoint_square", "fixpoint_square_rnd", "fixpoint_newton_invsqrt_scaled",
        "fixpoint_mul_high", "fixpoint_mul_rnd13", "smulh48", "smulh48_split32", "mul64", "mul64_split32", "sq64", "sq64_split32",
        "sample_gauss83", "sample_gauss83_limb32", "approx_exp", "sample_gauss_sigma76", "polyfix_round", "polyfix_add", "polyfix_sqnorm2",
    ];
    let t2 = |f: &str, n: usize| {
        let mut spec = *crate::catalog::find(f);
        spec.t2 = n;
        if spec.applies(p) { g.t2(&spec, "CT") } else { vec![] }
    };
    for f in ALL_SECRET.into_iter().chain(["fft", "sk_singular_value", "sign_accept", "hyperball_accept", "unpack_sk"]) {
        jobs.extend(t2(f, 4).into_iter().map(|(_, i)| (f, i.clone(), 0..i.len())));
    }
    let seed = [11u8; 64];
    jobs.push(("pack_sk", t2("pack_sk", 1).remove(0).1, pp.vk_bytes..pp.sk_bytes));
    let n = jobs.len() - 1;
    jobs[n].2.end = jobs[n].1.len();
    if p == Param::M2 {
        jobs.push(("seed_ybb", vec![3; 128], 0..32));
        jobs.push(("poly_uniform_eta", W::new().bytes(&seed).u16(1).done(), 0..64));
        jobs.push(("sample_gauss_n", W::new().bytes(&seed).u16(1).u16(257).done(), 0..64));
    }
    jobs.push(("sample_hyperball", W::new().bytes(&seed).u16(1).done(), 0..64));
    jobs.push(("keypair_internal", vec![9; 32], 0..32));
    jobs.push(("sk_from_expanded", W::new().var(&k.sk).done(), 4 + pp.vk_bytes..4 + pp.sk_bytes));
    for i in 0..3 {
        // different attempts and reasons to start again
        let input = W::new().bytes(&k.sk).bytes(&[i; 32]).var(&[]).var(b"constant time").done();
        jobs.push(("sign_internal", input, pp.vk_bytes..pp.sk_bytes));
    }
    println!("{} mode {} valgrind {} self-test (branch, address) {:?}", t.name(), p.name(), ct::running(), ct::self_test());
    let mut sums: Vec<(&str, usize, usize, usize)> = Vec::new();
    for (f, input, secret) in jobs {
        if only.is_some_and(|x| x != f) {
            continue;
        }
        ct::secret(&input[secret]);
        let before = ct::errors();
        let r = t.call(p, f, &input);
        let n = ct::errors() - before;
        // the output must still carry the secret: otherwise the run says nothing about f
        let mut flow = 0;
        if let Ok(o) = &r {
            flow = usize::from(ct::depends_on_secret(o));
            ct::public(o);
        }
        ct::public(&input);
        match sums.iter_mut().find(|x| x.0 == f) {
            Some(x) => (x.1, x.2, x.3) = (x.1 + 1, x.2 + n, x.3 + flow),
            None => sums.push((f, 1, n, flow)),
        }
    }
    for (f, calls, n, flow) in sums {
        println!("ct {} {} {f:<32} calls {calls} secret-outputs {flow} reports {n}", t.name(), p.name());
    }
}
