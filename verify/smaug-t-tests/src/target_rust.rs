//! Wraps the Rust implementation (crates/smaug-t, `hazmat` feature) as a [`Target`].
//!
//! ADR-0009 R-3: the verify window writes this adapter itself. For the name mapping it consulted only
//! section 5 of `docs/smaug-t/4-intervention-log.md`. The input/output format is the same as `target_c.rs`
//! (format: `codec.rs`, per-function arguments: `catalog.rs`).
//! It follows the semantics set by the C wrapper (`smaug-t-ref/csrc/shim_mode.c`):
//! - Accumulating functions (`vec_vec_mult*`, `matrix_vec_mult_*`, `poly_mul_acc`) add to the first input value.
//! - `toom_cook_4way`, `compute_c1` and `compute_c2` start from zero.
//! - Functions with a return value write an i8 (0 or -1) first, and write the output only on success.
//! - A rejection by input checks (`Err` from `from_expanded_bytes`) is [`CallError::Rejected`] (ADR-0008 D-1).

use crate::codec::{Poly, R, W};
use crate::target::{CallError, Target};
use crate::Mode;
use hybrid_array::Array;
use smaug_t::hazmat::{self, Matrix, PolyVec};
use smaug_t::ParameterSet;

pub struct RustImpl;

impl Target for RustImpl {
    fn name(&self) -> &str {
        "rust smaug-t (hazmat)"
    }

    fn call(&self, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        match mode {
            Mode::Mode1 => call_p::<smaug_t::SmaugT1>(func, input),
            Mode::Mode3 => call_p::<smaug_t::SmaugT3>(func, input),
            Mode::Mode5 => call_p::<smaug_t::SmaugT5>(func, input),
            Mode::ModeT => call_p::<smaug_t::SmaugTiMER>(func, input),
        }
    }
}

fn vec_of<P: ParameterSet>(v: &[Poly]) -> PolyVec<P> {
    let mut out = hazmat::zero_vec::<P>();
    for (o, p) in out.iter_mut().zip(v) {
        *o = *p;
    }
    out
}

fn mat_of<P: ParameterSet>(v: &[Poly]) -> Matrix<P> {
    let mut out = hazmat::zero_mat::<P>();
    for (r, row) in out.iter_mut().enumerate() {
        for (c, p) in row.iter_mut().enumerate() {
            *p = v[r * P::K + c];
        }
    }
    out
}

fn mat_flat<P: ParameterSet>(m: &Matrix<P>) -> Vec<Poly> {
    m.iter().flat_map(|row| row.iter().copied()).collect()
}

fn arr<T: Copy, const L: usize>(v: &[T]) -> Option<[T; L]> {
    v.try_into().ok()
}

/// 시험이 정한 바이트를 차례로 내주고, 정한 호출(0부터)에서 실패하는 RNG.
/// C 주입(`shim_common.c`)과 같은 규칙: 남은 바이트가 모자라도 실패한다.
struct ScriptedRng<'a> {
    buf: &'a [u8],
    pos: usize,
    calls: i32,
    fail_call: i32,
}

#[derive(Debug)]
struct RngFail;

impl core::fmt::Display for RngFail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("scripted rng failure")
    }
}
impl core::error::Error for RngFail {}

impl rand_core::TryRng for ScriptedRng<'_> {
    type Error = RngFail;
    fn try_next_u32(&mut self) -> Result<u32, RngFail> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, RngFail> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngFail> {
        let call = self.calls;
        self.calls += 1;
        if call == self.fail_call || self.buf.len() - self.pos < dst.len() {
            return Err(RngFail);
        }
        dst.copy_from_slice(&self.buf[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ScriptedRng<'_> {}

fn ring_bytes<P: ParameterSet>(base: &str) -> Option<(usize, u32)> {
    // (다항식 수, 계수 비트)
    Some(match base {
        "ring" => (1, P::LOG_Q),
        "ring_p" => (1, P::LOG_P),
        "ring_p_prime" => (1, P::LOG_P_PRIME),
        "ring_vec" => (P::K, P::LOG_Q),
        "ring_p_vec" => (P::K, P::LOG_P),
        "ring_mat" => (P::K * P::K, P::LOG_Q),
        _ => (1, base.strip_prefix("r2_")?.parse().ok()?),
    })
}

fn pack_named<P: ParameterSet>(base: &str, out: &mut [u8], v: &[Poly]) -> Option<()> {
    match base {
        "ring" => hazmat::pack_ring::<P>(out, &v[0]),
        "ring_p" => hazmat::pack_ring_p::<P>(out, &v[0]),
        "ring_p_prime" => hazmat::pack_ring_p_prime::<P>(out, &v[0]),
        "ring_vec" => hazmat::pack_ring_vec::<P>(out, &vec_of::<P>(v)),
        "ring_p_vec" => hazmat::pack_ring_p_vec::<P>(out, &vec_of::<P>(v)),
        "ring_mat" => hazmat::pack_ring_mat::<P>(out, &mat_of::<P>(v)),
        "r2_3" => hazmat::pack_r2::<3>(out, &v[0]),
        "r2_4" => hazmat::pack_r2::<4>(out, &v[0]),
        "r2_5" => hazmat::pack_r2::<5>(out, &v[0]),
        "r2_7" => hazmat::pack_r2::<7>(out, &v[0]),
        "r2_8" => hazmat::pack_r2::<8>(out, &v[0]),
        "r2_9" => hazmat::pack_r2::<9>(out, &v[0]),
        "r2_10" => hazmat::pack_r2::<10>(out, &v[0]),
        "r2_11" => hazmat::pack_r2::<11>(out, &v[0]),
        _ => return None,
    }
    Some(())
}

fn unpack_named<P: ParameterSet>(base: &str, input: &[u8]) -> Option<Vec<Poly>> {
    Some(match base {
        "ring" => vec![hazmat::unpack_ring::<P>(input)],
        "ring_p" => vec![hazmat::unpack_ring_p::<P>(input)],
        "ring_p_prime" => vec![hazmat::unpack_ring_p_prime::<P>(input)],
        "ring_vec" => hazmat::unpack_ring_vec::<P>(input).to_vec(),
        "ring_p_vec" => hazmat::unpack_ring_p_vec::<P>(input).to_vec(),
        "ring_mat" => mat_flat::<P>(&hazmat::unpack_ring_mat::<P>(input)),
        "r2_3" => vec![hazmat::unpack_r2::<3>(input)],
        "r2_4" => vec![hazmat::unpack_r2::<4>(input)],
        "r2_5" => vec![hazmat::unpack_r2::<5>(input)],
        "r2_7" => vec![hazmat::unpack_r2::<7>(input)],
        "r2_8" => vec![hazmat::unpack_r2::<8>(input)],
        "r2_9" => vec![hazmat::unpack_r2::<9>(input)],
        "r2_10" => vec![hazmat::unpack_r2::<10>(input)],
        "r2_11" => vec![hazmat::unpack_r2::<11>(input)],
        _ => return None,
    })
}

fn call_p<P: ParameterSet>(func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    let k = P::K;
    let mut i = R::new(input);
    let mut o = W::new();
    let bad = || CallError::BadInput;
    macro_rules! g {
        ($e:expr) => {
            $e.ok_or_else(bad)?
        };
    }
    match func {
        // ---- 해시 ----
        "sha3_256" => {
            let l = g!(i.u16()) as usize;
            o.bytes(&hazmat::sha3_256(g!(i.bytes(l))));
        }
        "sha3_512" => {
            let l = g!(i.u16()) as usize;
            o.bytes(&hazmat::sha3_512(g!(i.bytes(l))));
        }
        "shake128" | "shake256" => {
            let outlen = g!(i.u16()) as usize;
            let l = g!(i.u16()) as usize;
            let msg = g!(i.bytes(l));
            let mut out = vec![0u8; outlen];
            if func == "shake128" {
                hazmat::shake128(&mut out, msg);
            } else {
                hazmat::shake256(&mut out, msg);
            }
            o.bytes(&out);
        }
        "hash_g" => {
            let outlen = g!(i.u16()) as usize;
            let l1 = g!(i.u16()) as usize;
            let a = g!(i.bytes(l1));
            let l2 = g!(i.u16()) as usize;
            let b = g!(i.bytes(l2));
            let mut out = vec![0u8; outlen];
            hazmat::hash_g(&mut out, a, b);
            o.bytes(&out);
        }

        // ---- 직렬화 (환 원소) ----
        f if f.starts_with("pack_") && !f.starts_with("pack_s_") && !matches!(f, "pack_deck" | "pack_enck" | "pack_ct") => {
            let base = &f["pack_".len()..];
            let (n, bits) = ring_bytes::<P>(base).ok_or(CallError::Unsupported)?;
            let v = g!(i.polys(n));
            let mut out = vec![0u8; n * bits as usize * 32];
            pack_named::<P>(base, &mut out, &v).ok_or(CallError::Unsupported)?;
            o.bytes(&out);
        }
        f if f.starts_with("unpack_ring") || f.starts_with("unpack_r2_") => {
            let base = &f["unpack_".len()..];
            let (n, bits) = ring_bytes::<P>(base).ok_or(CallError::Unsupported)?;
            let input = g!(i.bytes(n * bits as usize * 32));
            o.polys(&unpack_named::<P>(base, input).ok_or(CallError::Unsupported)?);
        }
        "pack_s_poly" => {
            let mut out = [0u8; 64];
            hazmat::pack_s_poly(&mut out, &g!(i.poly()));
            o.bytes(&out);
        }
        "unpack_s_poly" => {
            o.poly(&hazmat::unpack_s_poly(&g!(i.arr::<64>())));
        }
        "pack_deck" => {
            let mut out = vec![0u8; P::PKE_SK_BYTES];
            hazmat::pack_deck::<P>(&mut out, &vec_of::<P>(&g!(i.polys(k))));
            o.bytes(&out);
        }
        "unpack_deck" => {
            o.polys(&hazmat::unpack_deck::<P>(g!(i.bytes(P::PKE_SK_BYTES))));
        }
        "pack_enck" => {
            let seed = g!(i.arr::<32>());
            let b = vec_of::<P>(&g!(i.polys(k)));
            let mut out = vec![0u8; P::PK_BYTES];
            hazmat::pack_enck::<P>(&mut out, &seed, &b);
            o.bytes(&out);
        }
        "unpack_enck" => {
            let (seed, a, b) = hazmat::unpack_enck::<P>(g!(i.bytes(P::PK_BYTES)));
            o.bytes(&seed).polys(&mat_flat::<P>(&a)).polys(&b);
        }
        "pack_ct" => {
            let c1 = vec_of::<P>(&g!(i.polys(k)));
            let c2 = g!(i.poly());
            let mut out = vec![0u8; P::CT_BYTES];
            hazmat::pack_ct::<P>(&mut out, &c1, &c2);
            o.bytes(&out);
        }
        "unpack_ct" => {
            let (c1, c2) = hazmat::unpack_ct::<P>(g!(i.bytes(P::CT_BYTES)));
            o.polys(&c1).poly(&c2);
        }

        // ---- 곱셈과 다항식 연산 ----
        "karatsuba_simple" => {
            let a: [u16; 64] = g!(arr(&g!(i.u16s(64))));
            let b: [u16; 64] = g!(arr(&g!(i.u16s(64))));
            o.u16s(&hazmat::karatsuba_simple(&a, &b));
        }
        "toom_cook_4way" => {
            let a: [u16; 256] = g!(arr(&g!(i.u16s(256))));
            let b: [u16; 256] = g!(arr(&g!(i.u16s(256))));
            let mut res = [0u16; 512];
            hazmat::toom_cook_4way(&a, &b, &mut res);
            o.u16s(&res);
        }
        "poly_mul_acc" => {
            let a = g!(i.poly());
            let b = g!(i.poly());
            let mut res = g!(i.poly());
            hazmat::poly_mul_acc(&a, &b, &mut res);
            o.poly(&res);
        }
        "poly_add" | "poly_sub" => {
            let a = g!(i.poly());
            let b = g!(i.poly());
            o.poly(&if func == "poly_add" { hazmat::poly_add(&a, &b) } else { hazmat::poly_sub(&a, &b) });
        }
        "shl16" => {
            let s = g!(i.u8()) as u32;
            let a = g!(i.poly());
            o.poly(&a.map(|x| hazmat::shl16(x, s)));
        }
        "vec_vec_mult" => {
            let mut acc = g!(i.poly());
            let a = vec_of::<P>(&g!(i.polys(k)));
            let b = vec_of::<P>(&g!(i.polys(k)));
            hazmat::vec_vec_mult::<P>(&mut acc, &a, &b);
            o.poly(&acc);
        }
        "vec_vec_mult_add" => {
            let mut acc = g!(i.poly());
            let a = vec_of::<P>(&g!(i.polys(k)));
            let b = vec_of::<P>(&g!(i.polys(k)));
            let m = g!(i.u8()) as u32;
            hazmat::vec_vec_mult_add::<P>(&mut acc, &a, &b, m);
            o.poly(&acc);
        }
        "matrix_vec_mult_add" | "matrix_vec_mult_sub" => {
            let mut acc = vec_of::<P>(&g!(i.polys(k)));
            let a = mat_of::<P>(&g!(i.polys(k * k)));
            let b = vec_of::<P>(&g!(i.polys(k)));
            if func.ends_with("add") {
                hazmat::matrix_vec_mult_add::<P>(&mut acc, &a, &b);
            } else {
                hazmat::matrix_vec_mult_sub::<P>(&mut acc, &a, &b);
            }
            o.polys(&acc);
        }

        // ---- 샘플러 ----
        "load16_le" => {
            o.u16s(&hazmat::load16_le(&g!(i.arr::<616>())));
        }
        "rej_sample_mod" => {
            let r: [u16; 308] = g!(arr(&g!(i.u16s(308))));
            opt_poly(&mut o, hazmat::rej_sample_mod(&r));
        }
        "hwt" => {
            opt_poly(&mut o, hazmat::hwt::<P>(&g!(i.arr::<34>())));
        }
        "hwt_stream" => {
            opt_poly(&mut o, hazmat::hwt_from_stream::<P>(&g!(i.arr::<680>())));
        }
        "load64_le" => {
            o.u64s(&hazmat::load64_le(&g!(i.arr::<320>())));
        }
        "d_gaussian_poly" => {
            o.poly(&hazmat::d_gaussian_poly::<P>(&g!(i.arr::<33>())));
        }
        "d_gaussian" => {
            o.polys(&hazmat::d_gaussian::<P>(&g!(i.arr::<32>())));
        }
        "sp_cbd" => {
            o.poly(&hazmat::sp_cbd::<P>(g!(i.bytes(P::CBDSEED_BYTES))));
        }

        // ---- D2 (TiMER), 반올림 ----
        "flipabs" => {
            for x in g!(i.u16s(256)) {
                o.u16(hazmat::flipabs(x));
            }
        }
        "d2_ecd" if P::TIMER => {
            o.poly(&hazmat::d2_ecd(&g!(i.arr::<16>())));
        }
        "d2_dcd" if P::TIMER => {
            o.bytes(&hazmat::d2_dcd(&g!(i.poly())));
        }
        "round1" => {
            let mut v = vec_of::<P>(&g!(i.polys(k)));
            hazmat::round1::<P>(&mut v);
            o.polys(&v);
        }
        "round2" => {
            let mut p = g!(i.poly());
            hazmat::round2::<P>(&mut p);
            o.poly(&p);
        }

        // ---- 키 확장, PKE ----
        "expand_a" => {
            o.polys(&mat_flat::<P>(&hazmat::expand_a::<P>(&g!(i.arr::<32>()))));
        }
        "expand_s" => {
            o.polys(&hazmat::expand_s::<P>(&g!(i.arr::<32>())));
        }
        "expand_s_forced" => {
            // C 갈고리(shim_inject_s.c)와 같은 규칙: 다항식 i = ext[32] / K 마다 fails[i]번 실패
            let seed = g!(i.arr::<32>());
            let mut fails = g!(i.bytes(k)).to_vec();
            let mut calls = 0u32;
            let s = hazmat::expand_s_with::<P>(&seed, |ext| {
                calls += 1;
                let idx = ext[32] as usize / k;
                if idx < k && fails[idx] > 0 {
                    fails[idx] -= 1;
                    return None;
                }
                hazmat::hwt::<P>(ext)
            });
            o.polys(&s).u32(calls);
        }
        "expand_b" => {
            let a = mat_of::<P>(&g!(i.polys(k * k)));
            let s = vec_of::<P>(&g!(i.polys(k)));
            o.polys(&hazmat::expand_b::<P>(&a, &s, &g!(i.arr::<32>())));
        }
        "gen_pub_key" => {
            let seed = g!(i.arr::<32>());
            let s = vec_of::<P>(&g!(i.polys(k)));
            let (a, b) = hazmat::gen_pub_key::<P>(&seed, &s, &g!(i.arr::<32>()));
            o.polys(&mat_flat::<P>(&a)).polys(&b);
        }
        "expand_r" => {
            o.polys(&hazmat::expand_r::<P>(&g!(i.arr::<32>())));
        }
        "compute_c1" => {
            let a = mat_of::<P>(&g!(i.polys(k * k)));
            o.polys(&hazmat::compute_c1::<P>(&a, &vec_of::<P>(&g!(i.polys(k)))));
        }
        "compute_c2" => {
            let mu = g!(i.bytes(P::MSG_BYTES));
            let b = vec_of::<P>(&g!(i.polys(k)));
            o.poly(&hazmat::compute_c2::<P>(mu, &b, &vec_of::<P>(&g!(i.polys(k)))));
        }
        "indcpa_keypair" => {
            let (pk, sk) = hazmat::indcpa_keypair::<P>(&g!(i.arr::<32>()));
            o.bytes(&pk).bytes(&sk);
        }
        "indcpa_enc" => {
            let pk = g!(Array::try_from(g!(i.bytes(P::PK_BYTES))).ok());
            let mu = g!(Array::try_from(g!(i.bytes(P::MSG_BYTES))).ok());
            o.bytes(&hazmat::indcpa_enc::<P>(&pk, &mu, &g!(i.arr::<32>())));
        }
        "indcpa_dec" => {
            let sk = g!(Array::try_from(g!(i.bytes(P::PKE_SK_BYTES))).ok());
            let ct = g!(Array::try_from(g!(i.bytes(P::CT_BYTES))).ok());
            o.bytes(&hazmat::indcpa_dec::<P>(&sk, &ct));
        }

        // ---- KEM ----
        "kem_keypair_internal" => {
            let d = g!(i.arr::<32>());
            let seed = g!(i.arr::<32>());
            let (dk, ek) = hazmat::keypair_internal::<P>(&d, &seed);
            o.bytes(&ek.to_bytes()).bytes(&dk.to_expanded_bytes());
        }
        "kem_enc_internal" => {
            let pk = g!(Array::try_from(g!(i.bytes(P::PK_BYTES))).ok());
            let mu = g!(Array::try_from(g!(i.bytes(P::MSG_BYTES))).ok());
            let ek = smaug_t::EncapsulationKey::<P>::from_bytes(&pk);
            let (ct, ss) = hazmat::encapsulate_internal(&ek, &mu);
            o.bytes(&ct).bytes(&ss);
        }
        "kem_dec" => {
            let sk = g!(Array::try_from(g!(i.bytes(P::SK_BYTES))).ok());
            let ct = g!(Array::try_from(g!(i.bytes(P::CT_BYTES))).ok());
            // ADR-0008 D-1: reject pattern 11 in s. The exception table (exceptions.rs) sets the expected result
            let dk = smaug_t::ExpandedDecapsulationKey::<P>::from_expanded_bytes(&sk).map_err(|_| CallError::Rejected)?;
            o.bytes(&hazmat::decapsulate(&dk, &ct));
        }
        "kem_keypair_rng" => {
            let fail_call = g!(i.i8()) as i32;
            let mut rng = ScriptedRng { buf: g!(i.bytes(64)), pos: 0, calls: 0, fail_call };
            match hazmat::try_keypair_with_rng::<P, _>(&mut rng) {
                Ok((dk, ek)) => {
                    o.i8(0).bytes(&ek.to_bytes()).bytes(&dk.to_expanded_bytes());
                }
                Err(RngFail) => {
                    o.i8(-1);
                }
            }
        }
        "kem_enc_rng" => {
            let pk = g!(Array::try_from(g!(i.bytes(P::PK_BYTES))).ok());
            let fail_call = g!(i.i8()) as i32;
            let mut rng = ScriptedRng { buf: g!(i.bytes(P::MSG_BYTES)), pos: 0, calls: 0, fail_call };
            let ek = smaug_t::EncapsulationKey::<P>::from_bytes(&pk);
            match hazmat::try_encapsulate_with_rng::<P, _>(&ek, &mut rng) {
                Ok((ct, ss)) => {
                    o.i8(0).bytes(&ct).bytes(&ss);
                }
                Err(RngFail) => {
                    o.i8(-1);
                }
            }
        }
        _ => return Err(CallError::Unsupported),
    }
    if !i.is_empty() {
        return Err(CallError::BadInput);
    }
    Ok(o.done())
}

fn opt_poly(o: &mut W, r: Option<Poly>) {
    match r {
        Some(p) => {
            o.i8(0).poly(&p);
        }
        None => {
            o.i8(-1);
        }
    }
}
