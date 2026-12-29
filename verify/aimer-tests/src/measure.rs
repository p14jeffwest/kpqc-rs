//! Stack, speed and constant-time measurements (stage 5). Results:
//! `docs/aimer/5-verification-certificate.md`.

use crate::codec::W;
use crate::inputs::Gen;
use crate::rng::Rng;
use crate::target::Target;
#[cfg(feature = "rust-impl")]
use crate::Param;

/// Operation whose stack is measured. Its inputs are ready on the heap.
pub type Op = Box<dyn FnOnce() -> bool + Send>;

/// Operations of [`stack_op`]
pub const STACK_OPS: &str = "none,keygen,load,sign,sign-ctx,sign-rng,try-sign-rng,sign-parts,verify,verify-ctx,verify-parts";

/// One public operation, or `none` (an empty thread). C runs through the shim (its input checks
/// and output buffers are included; C keeps its large buffers on the heap). Rust calls the public
/// function directly; `<op>-np` calls it through a hidden function pointer, so that it cannot be
/// inlined into the closure. Return values count; a signature is returned by value
/// (2-conversion-design.md 2.6).
pub fn stack_op(target: &str, g: &Gen, op: &str) -> Op {
    let base = op.strip_suffix("-np").unwrap_or(op);
    let (k, p, b) = (&g.keys[0], g.param, g.p.b);
    if base == "none" {
        return Box::new(|| true);
    }
    let msg = vec![5u8; 100];
    let sig = g.sign(&k.sk, &vec![0; b], &[], &msg);
    if target == "c" {
        #[cfg(feature = "c-ref")]
        {
            let (f, input) = match base {
                "keygen" => ("keypair_internal", W::new().bytes(&k.sk[..b]).bytes(&k.sk[b..2 * b]).done()),
                "load" => ("sk_from_bytes", W::new().var(&k.sk).done()),
                "sign" => ("sign_internal", W::new().bytes(&k.sk).bytes(&vec![0; b]).var(&[]).var(&msg).done()),
                "verify" => ("verify_internal", W::new().bytes(&k.pk).var(&[]).var(&msg).var(&sig).done()),
                _ => panic!("no operation {op} for C"),
            };
            return Box::new(move || aimer_ref::call(p as usize, aimer_ref::Form::Main, f, &input).is_ok());
        }
    }
    #[cfg(feature = "rust-impl")]
    {
        use aimer_sig::{Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s};
        let a = (k.sk.clone(), k.pk.clone(), msg, sig, op.ends_with("-np"));
        return match p {
            Param::P128f => rust_op::<Aimer128f>(base, a),
            Param::P128s => rust_op::<Aimer128s>(base, a),
            Param::P192f => rust_op::<Aimer192f>(base, a),
            Param::P192s => rust_op::<Aimer192s>(base, a),
            Param::P256f => rust_op::<Aimer256f>(base, a),
            Param::P256s => rust_op::<Aimer256s>(base, a),
        };
    }
    #[allow(unreachable_code)]
    {
        let _ = (msg, sig, p);
        panic!("no target {target}")
    }
}

#[cfg(feature = "rust-impl")]
fn rust_op<P: aimer_sig::ParameterSet>(op: &str, (sk, vk, msg, sig, np): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, bool)) -> Op
where
    aimer_sig::Signature<P>: aimer_sig::signature::SignatureEncoding,
{
    use crate::target_rust::{Empty, Enough, Replay};
    use aimer_sig::signature::{Error, MultipartSigner, MultipartVerifier, RandomizedSigner, Signer, Verifier};
    use aimer_sig::{InvalidKey, Signature, SigningKey, VerifyingKey};
    use std::hint::black_box;
    let key = |b: &[u8]| Box::new(SigningKey::<P>::try_from(b).unwrap());
    let rnd: &'static [u8] = &[3u8; 64];
    match op {
        "keygen" => {
            // pt || iv of a valid key: one attempt
            let seed: &'static [u8] = Box::leak(sk[..2 * (sk.len() / 3)].to_vec().into_boxed_slice());
            let f: fn(&mut Replay<'static>) -> Result<SigningKey<P>, Empty> = |r| SigningKey::<P>::try_generate(r);
            Box::new(move || {
                let mut r = Replay { data: seed, pos: 0 };
                let k = if np { black_box(f)(&mut r) } else { SigningKey::<P>::try_generate(&mut r) };
                black_box(&k).is_ok()
            })
        }
        "load" => {
            let b = Box::new(sk);
            let f: fn(&[u8]) -> Result<SigningKey<P>, InvalidKey> = |b| SigningKey::<P>::try_from(b);
            Box::new(move || {
                let r = if np { black_box(f)(&b) } else { SigningKey::<P>::try_from(&b[..]) };
                black_box(&r).is_ok()
            })
        }
        "sign" => {
            let k = key(&sk);
            let f: fn(&SigningKey<P>, &[u8]) -> Signature<P> = |k, m| k.sign(m);
            Box::new(move || {
                let s = if np { black_box(f)(&k, &msg) } else { k.sign(&msg) };
                black_box(&s);
                true
            })
        }
        "sign-ctx" => {
            let k = key(&sk);
            let f: fn(&SigningKey<P>, &[u8], &[u8]) -> Result<Signature<P>, Error> = |k, c, m| k.sign_with_context(c, m);
            Box::new(move || {
                let s = if np { black_box(f)(&k, &[], &msg) } else { k.sign_with_context(&[], &msg) };
                black_box(&s).is_ok()
            })
        }
        "sign-rng" => {
            let k = key(&sk);
            let f: fn(&SigningKey<P>, &mut Enough<'static>, &[u8]) -> Signature<P> = |k, r, m| k.sign_with_rng(r, m);
            Box::new(move || {
                let mut r = Enough(Replay { data: rnd, pos: 0 });
                let s = if np { black_box(f)(&k, &mut r, &msg) } else { k.sign_with_rng(&mut r, &msg) };
                black_box(&s);
                true
            })
        }
        "try-sign-rng" => {
            let k = key(&sk);
            let f: fn(&SigningKey<P>, &mut Replay<'static>, &[u8], &[u8]) -> Result<Signature<P>, Error> =
                |k, r, c, m| k.try_sign_with_context_rng(r, c, m);
            Box::new(move || {
                let mut r = Replay { data: rnd, pos: 0 };
                let s = if np { black_box(f)(&k, &mut r, &[], &msg) } else { k.try_sign_with_context_rng(&mut r, &[], &msg) };
                black_box(&s).is_ok()
            })
        }
        "sign-parts" => {
            let k = key(&sk);
            let f: fn(&SigningKey<P>, &[&[u8]]) -> Signature<P> = |k, m| k.multipart_sign(m);
            Box::new(move || {
                let parts: [&[u8]; 2] = [&msg[..50], &msg[50..]];
                let s = if np { black_box(f)(&k, &parts) } else { k.multipart_sign(&parts) };
                black_box(&s);
                true
            })
        }
        "verify" | "verify-ctx" | "verify-parts" => {
            let (k, s) = (Box::new(VerifyingKey::<P>::try_from(&vk[..]).unwrap()), Box::new(Signature::<P>::try_from(&sig[..]).ok().unwrap()));
            let kind = ["verify", "verify-ctx", "verify-parts"].iter().position(|x| *x == op).unwrap();
            type F<P> = fn(&VerifyingKey<P>, &[u8], &Signature<P>) -> Result<(), Error>;
            let f: F<P> = match kind {
                0 => |k, m, s| k.verify(m, s),
                1 => |k, m, s| k.verify_with_context(&[], m, s),
                _ => |k, m, s| k.multipart_verify(&[&m[..50], &m[50..]], s),
            };
            Box::new(move || {
                let r = if np {
                    black_box(f)(&k, &msg, &s)
                } else {
                    match kind {
                        0 => k.verify(&msg, &s),
                        1 => k.verify_with_context(&[], &msg, &s),
                        _ => k.multipart_verify(&[&msg[..50], &msg[50..]], &s),
                    }
                };
                r.is_ok()
            })
        }
        _ => panic!("no operation {op}"),
    }
}

/// Bytes of stack that `op` touches: a thread with a large stack fills the part below the current
/// frame with a pattern, runs `op` and looks for the lowest changed byte.
pub fn stack_depth(op: Op) -> usize {
    const AREA: usize = 16 << 20;
    const KEEP: usize = 512; // frames of the functions here
    const PATTERN: u8 = 0xa5;
    #[inline(never)]
    fn here() -> usize {
        let x = 0u8;
        std::hint::black_box(&raw const x) as usize
    }
    std::thread::Builder::new()
        .stack_size(AREA + (4 << 20))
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

/// Inputs of a speed measurement: the same `n` inputs for every implementation
pub fn bench_inputs(g: &Gen, op: &str, n: usize) -> (&'static str, Vec<Vec<u8>>) {
    let mut r = Rng::from_label(&format!("BENCH/{}/{op}", g.param.name()));
    let (b, msg) = (g.p.b, [7u8; 64]);
    let f = match op {
        "keygen" => "keypair_internal",
        "load" => "sk_from_bytes",
        "sign" => "sign_internal",
        "verify" => "verify_internal",
        _ => panic!("no operation {op}"),
    };
    let mut one = || match f {
        "keypair_internal" => W::new().bytes(&r.bytes(b)).bytes(&r.bytes(b)).done(),
        "sk_from_bytes" => W::new().var(&g.keys[r.below(4) as usize].sk).done(),
        "sign_internal" => W::new().bytes(&g.keys[r.below(4) as usize].sk).bytes(&r.bytes(b)).var(&[]).var(&msg).done(),
        _ => {
            let s = &g.sigs[r.below(4) as usize];
            g.verify_input(false, &g.keys[s.key].pk, &s.ctx, &s.msg, &s.sig)
        }
    };
    (f, (0..n).map(|_| one()).collect())
}

/// Constant-time check: runs the functions on input whose secret bytes are marked as undefined
/// and prints how many reports each one causes. Run it under Valgrind memcheck
/// (`verify/scripts/aimer-ct-matrix.sh`); the places are in Valgrind's log.
///
/// Secret (2-conversion-design.md 5.1): `pt`, rho, root seeds, seeds of the tree, shares (tape).
/// Public: `iv`, `ct`, matrices, salt, mu, h1, h2 and the hidden index, repetition and party
/// numbers. The whole signature (`sign_internal`) is run too: its reports come from the hidden
/// index, which is computed from h2 inside and cannot be marked public from outside; the places
/// are listed and judged in the certificate. `phase1`, `phase2` and `open_path` are the same
/// signature in parts, with the public values public.
pub fn ct(t: &dyn Target, g: &Gen, only: Option<&str>) {
    use crate::vg as ct;
    let (p, pp, k) = (g.param, &g.p, &g.keys[0]);
    let (b, h) = (pp.b, pp.h());
    // (function, secret ranges of the input; the rest is public)
    type Job<'a> = (&'a str, Vec<u8>, Vec<std::ops::Range<usize>>);
    let mut jobs: Vec<Job> = Vec::new();
    let t2 = |f: &str, n: usize| -> Vec<Vec<u8>> {
        let mut spec = *crate::catalog::find(f);
        spec.t2 = (n, n);
        if spec.applies(p) { g.t2(&spec, "CT").into_iter().map(|c| c.1).collect() } else { vec![] }
    };
    // every input byte secret
    for f in ["gf_mul", "gf_sqr", "gf_inv", "gf_from_bytes", "gf_to_bytes", "mul64", "parity64"] {
        jobs.extend(t2(f, 2).into_iter().map(|i| (f, i.clone(), vec![0..i.len()])));
    }
    // the vector (matrices are public), the S-box input (its number is public)
    jobs.extend(t2("mat_vec_mul", 2).into_iter().map(|i| ("mat_vec_mul", i, vec![0..b])));
    jobs.extend(t2("sbox", 6).into_iter().map(|i| ("sbox", i.clone(), vec![1..i.len()])));
    // pt of the key; iv and ct are public
    jobs.extend(t2("sbox_values", 2).into_iter().map(|i| ("sbox_values", i, vec![0..b])));
    // the tape (iv, ct and the party are public)
    jobs.extend(t2("mpc", 4).into_iter().map(|i| ("mpc", i, vec![2 * b..2 * b + pp.tape_bytes()])));
    // seeds: salt, repetition, party and index are public
    jobs.extend(t2("commit_and_expand_tape", 4).into_iter().map(|i| ("commit_and_expand_tape", i, vec![b + 2..2 * b + 2])));
    jobs.extend(t2("expand_leaves", 2).into_iter().map(|i| ("expand_leaves", i, vec![b + 1..2 * b + 1])));
    jobs.extend(t2("open_path", 4).into_iter().map(|i| ("open_path", i, vec![b + 1..2 * b + 1])));
    // h3: pt and rho; mu is public
    jobs.extend(t2("h3", 2).into_iter().map(|i| ("h3", i, vec![0..b, b + h..2 * b + h])));
    // whole operations
    let salt = [11u8; 32];
    jobs.push(("keypair_internal", W::new().bytes(&k.sk[..b]).bytes(&k.sk[b..2 * b]).done(), vec![0..b]));
    jobs.push(("sk_from_bytes", W::new().var(&k.sk).done(), vec![4..4 + b]));
    let roots = Rng::from_label("CT/roots").bytes(pp.t * b);
    let mu = vec![12u8; h];
    let ph1 = W::new().bytes(&k.sk).bytes(&salt[..b]).bytes(&roots).bytes(&mu).done();
    let o = g.build("phase1", &ph1);
    jobs.push(("phase1", ph1, vec![0..b, 4 * b..4 * b + pp.t * b]));
    let ph2 = W::new().bytes(&k.sk).bytes(&salt[..b]).bytes(&roots).bytes(&o[h..]).bytes(&o[..h]).done();
    jobs.push(("phase2", ph2, vec![0..b, 4 * b..4 * b + pp.t * b]));
    for i in 0..2u8 {
        // different randomness gives different hidden parties
        let input = W::new().bytes(&k.sk).bytes(&vec![i; b]).var(&[]).var(b"constant time").done();
        jobs.push(("sign_internal", input, vec![0..b, 3 * b..4 * b]));
    }
    println!("{} {} valgrind {} self-test (branch, address) {:?}", t.name(), p.name(), ct::running(), ct::self_test());
    let mut sums: Vec<(&str, usize, usize, usize)> = Vec::new();
    for (f, input, secret) in jobs {
        if only.is_some_and(|x| x != f) {
            continue;
        }
        for s in &secret {
            ct::secret(&input[s.clone()]);
        }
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
        println!("ct {} {} {f:<24} calls {calls} secret-outputs {flow} reports {n}", t.name(), p.name());
    }
}
