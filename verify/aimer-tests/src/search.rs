//! T5 groups found by searching with the C code: the inputs are stored in full (`T5S`), so the
//! test does not search again.
//!
//! - Opened party at the borders: for each of 0, N/2-1, N/2, N-1 a signature in which some
//!   repetition hides that party (2-conversion-design.md section 7). N-1 is the party whose
//!   shares get the offsets (adjust_last_share). The opened parties come from h2, so the search
//!   tries values of rho.

use crate::codec::W;
use crate::inputs::Gen;
use crate::rng::Rng;
use crate::suites::{group, Group};
use crate::{par_map, threads};

pub fn groups(g: &Gen) -> Vec<Group> {
    let p = &g.p;
    let (b, h) = (p.b, p.h());
    let targets = [0, p.n / 2 - 1, p.n / 2, p.n - 1];
    let k = &g.keys[3];
    let (ctx, msg) = (b"index".to_vec(), b"opened party search".to_vec());
    let mut r = Rng::from_label(&format!("T5S/{}/index", g.param.name()));
    // (target, rep, rnd, sig)
    let mut found: Vec<Option<(usize, Vec<u8>, Vec<u8>)>> = vec![None; targets.len()];
    let mut tries = 0;
    while found.iter().any(|x| x.is_none()) {
        assert!(tries < 4000, "opened party search did not finish");
        let rnds: Vec<Vec<u8>> = (0..threads()).map(|_| r.bytes(b)).collect();
        tries += rnds.len();
        let res = par_map(&rnds, |rnd| {
            let sig = g.sign(&k.sk, rnd, &ctx, &msg);
            let idx = g.build("expand_h2", &sig[3 * b..3 * b + h]);
            (rnd.clone(), sig, idx)
        });
        for (rnd, sig, idx) in res {
            for (ti, &t) in targets.iter().enumerate() {
                if found[ti].is_none() {
                    if let Some(rep) = idx.iter().position(|&x| x as usize == t) {
                        found[ti] = Some((rep, rnd.clone(), sig.clone()));
                    }
                }
            }
        }
    }
    println!("  {} opened party search: {tries} signatures", g.param.name());
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    for (ti, f) in found.iter().enumerate() {
        let (rep, rnd, sig) = f.as_ref().unwrap();
        let l = format!("index{}@rep{rep}", targets[ti]);
        sign.push((l.clone(), W::new().bytes(&k.sk).bytes(rnd).var(&ctx).var(&msg).done()));
        verify.push((l.clone(), g.verify_input(false, &k.pk, &ctx, &msg, sig)));
        // the opened data of that repetition, changed: rejected
        for (fi, name) in [(0, "reveal_path"), (1, "missing_commitment"), (5, "missing_alpha")] {
            let (start, len) = p.proof_field(fi);
            let mut s = sig.clone();
            s[p.proof_at(*rep) + start + len - 1] ^= 1;
            verify.push((format!("{l}:{name}"), g.verify_input(false, &k.pk, &ctx, &msg, &s)));
        }
    }
    vec![group("sign_internal-index", "sign_internal", sign), group("verify_internal-index", "verify_internal", verify)]
}
