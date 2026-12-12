//! The Rust implementation (crates/ntru-plus, `hazmat` feature) as a [`Target`].
//!
//! Written by the verify window (3-test-design.md section 9, as SMAUG-T ADR-0009 R-3). For the
//! name mapping it consulted only section 5 of `docs/ntru-plus/4-intervention-log.md`; the
//! implementation window's own adapter was not read. Input and output formats are those of
//! `target_c.rs` (`codec.rs`, `catalog.rs`).
//!
//! API rejections become the C failure output of the same function (section 9 rule 3):
//! `Err(InvalidKey)` / `Err(NotInvertible)` -> return value 1, `Err(DecapsulationError)` ->
//! 1 || 0^32. Inputs outside the UB-free domain of C (ADR-0016 D-1) are refused with `BadInput`
//! exactly as in `target_c.rs`, so both targets see the same cases.

use crate::catalog::{Dom, MONT_MAX};
use crate::codec::{ret_then, R, W};
use crate::target::{CallError, Target};
use crate::Param;
use hybrid_array::{Array, ArraySize};
use ntru_plus::hazmat::{self, Poly};
use ntru_plus::{
    DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, Generate, Kem, KeyExport, KeyInit,
    ParameterSet, SharedKeySize, TryDecapsulate,
};

pub struct RustImpl;

impl Target for RustImpl {
    fn name(&self) -> &str {
        "rust ntru-plus (hazmat)"
    }

    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        match p {
            Param::P768 => call_p::<ntru_plus::NtruPlus768>(p, func, input),
            Param::P864 => call_p::<ntru_plus::NtruPlus864>(p, func, input),
            Param::P1152 => call_p::<ntru_plus::NtruPlus1152>(p, func, input),
        }
    }
}

fn dom(p: &[i16], d: Dom) -> Result<(), CallError> {
    if p.iter().all(|&v| d.contains(v as i32)) { Ok(()) } else { Err(CallError::BadInput) }
}

fn poly<P: ParameterSet>(v: &[i16]) -> Poly<P> {
    Poly::<P>::from_fn(|i| v[i])
}

fn arr<N: ArraySize>(b: &[u8]) -> Array<u8, N> {
    Array::<u8, N>::from_fn(|i| b[i])
}

/// Hands out the given bytes from the front and counts them; fails when they run out
/// (the C injection in `shim_common.c` stops the process instead: a generator bug).
pub struct ReplayRng<'a> {
    buf: &'a [u8],
    pub used: usize,
}

impl<'a> ReplayRng<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        ReplayRng { buf, used: 0 }
    }
}

#[derive(Debug)]
pub struct RngExhausted;

impl core::fmt::Display for RngExhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("replay stream exhausted")
    }
}
impl core::error::Error for RngExhausted {}

impl rand_core::TryRng for ReplayRng<'_> {
    type Error = RngExhausted;
    fn try_next_u32(&mut self) -> Result<u32, RngExhausted> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, RngExhausted> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngExhausted> {
        if self.buf.len() - self.used < dst.len() {
            return Err(RngExhausted);
        }
        dst.copy_from_slice(&self.buf[self.used..self.used + dst.len()]);
        self.used += dst.len();
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ReplayRng<'_> {}

fn call_p<P>(p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    let pp = p.params();
    let (n, d) = (pp.n, pp.d);
    debug_assert_eq!((P::N, P::D, P::POLY_BYTES, P::SK_BYTES), (n, d, pp.polybytes, pp.sk_bytes));
    let mut r = R::new(input);
    let bad = || CallError::BadInput;
    let out = match func {
        "shake256" => {
            let ol = r.u16().ok_or_else(bad)? as usize;
            let m = r.var().ok_or_else(bad)?;
            let mut o = vec![0u8; ol];
            hazmat::shake256(&mut o, m);
            o
        }
        "hash_f" => hazmat::hash_f::<P>(&arr(r.bytes(pp.polybytes).ok_or_else(bad)?)).to_vec(),
        "hash_g" => hazmat::hash_g::<P>(&arr(r.bytes(pp.polybytes).ok_or_else(bad)?)).to_vec(),
        "hash_h" => hazmat::hash_h::<P>(&arr(r.bytes(pp.hash_h_in).ok_or_else(bad)?)).to_vec(),
        "barrett_reduce" | "fqinv" => {
            let v = r.i16s(256).ok_or_else(bad)?;
            let o: Vec<i16> = v
                .iter()
                .map(|&x| if func == "fqinv" { hazmat::fqinv(x) } else { hazmat::barrett_reduce(x) })
                .collect();
            W::new().i16s(&o).done()
        }
        "montgomery_reduce" => {
            let mut o = W::new();
            for _ in 0..64 {
                let a = r.i32().ok_or_else(bad)?;
                if !(-MONT_MAX..=MONT_MAX).contains(&a) {
                    return Err(bad());
                }
                o.i16(hazmat::montgomery_reduce(a));
            }
            o.done()
        }
        "fqmul" => {
            let mut o = W::new();
            for _ in 0..64 {
                let (a, b) = (r.i16().ok_or_else(bad)?, r.i16().ok_or_else(bad)?);
                o.i16(hazmat::fqmul(a, b));
            }
            o.done()
        }
        "basemul" => {
            let a = r.i16s(d).ok_or_else(bad)?;
            let b = r.i16s(d).ok_or_else(bad)?;
            let z = r.i16().ok_or_else(bad)?;
            dom(&a, Dom::B14)?;
            dom(&b, Dom::B14)?;
            let mut o = vec![0i16; d];
            hazmat::basemul::<P>(&mut o, &a, &b, z);
            W::new().i16s(&o).done()
        }
        "baseinv" => {
            let a = r.i16s(d).ok_or_else(bad)?;
            let z = r.i16().ok_or_else(bad)?;
            dom(&a, Dom::B14)?;
            let mut o = vec![0i16; d];
            let ret = hazmat::baseinv::<P>(&mut o, &a, z);
            ret_then(ret as i32, |w| {
                w.i16s(&o);
            })
        }
        "poly_tobytes" => {
            let a = r.i16s(n).ok_or_else(bad)?;
            dom(&a, Dom::GeNegQ)?;
            hazmat::poly_tobytes::<P>(&poly::<P>(&a)).to_vec()
        }
        "poly_frombytes" => {
            let mut o = Poly::<P>::default();
            let ret = hazmat::poly_frombytes::<P>(&mut o, &arr(r.bytes(pp.polybytes).ok_or_else(bad)?));
            ret_then(ret as i32, |w| {
                w.i16s(&o);
            })
        }
        "poly_cbd1" => {
            W::new().i16s(&hazmat::poly_cbd1::<P>(&arr(r.bytes(pp.buf_bytes).ok_or_else(bad)?))).done()
        }
        "poly_sotp_encode" => {
            let m = arr(r.bytes(pp.msg_bytes).ok_or_else(bad)?);
            let b = arr(r.bytes(pp.buf_bytes).ok_or_else(bad)?);
            W::new().i16s(&hazmat::poly_sotp_encode::<P>(&m, &b)).done()
        }
        "poly_sotp_decode" => {
            let a = r.i16s(n).ok_or_else(bad)?;
            let b = arr(r.bytes(pp.buf_bytes).ok_or_else(bad)?);
            let mut m = Array::<u8, P::MsgSize>::default();
            let ret = hazmat::poly_sotp_decode::<P>(&mut m, &poly::<P>(&a), &b);
            W::new().u8(ret as u8).bytes(&m).done()
        }
        "poly_ntt" | "poly_invntt" | "poly_triple" | "poly_crepmod3" => {
            let mut a = poly::<P>(&r.i16s(n).ok_or_else(bad)?);
            match func {
                "poly_ntt" => hazmat::poly_ntt::<P>(&mut a),
                "poly_invntt" => hazmat::poly_invntt::<P>(&mut a),
                "poly_triple" => hazmat::poly_triple::<P>(&mut a),
                _ => hazmat::poly_crepmod3::<P>(&mut a),
            }
            W::new().i16s(&a).done()
        }
        "poly_basemul" | "poly_add" | "poly_sub" => {
            let a = r.i16s(n).ok_or_else(bad)?;
            let b = r.i16s(n).ok_or_else(bad)?;
            let (pa, pb) = (poly::<P>(&a), poly::<P>(&b));
            let o = match func {
                "poly_basemul" => {
                    dom(&a, Dom::B14)?;
                    dom(&b, Dom::B14)?;
                    hazmat::poly_basemul::<P>(&pa, &pb)
                }
                "poly_add" => hazmat::poly_add::<P>(&pa, &pb),
                _ => hazmat::poly_sub::<P>(&pa, &pb),
            };
            W::new().i16s(&o).done()
        }
        "poly_baseinv" => {
            let a = r.i16s(n).ok_or_else(bad)?;
            dom(&a, Dom::B14)?;
            let mut o = Poly::<P>::default();
            let ret = hazmat::poly_baseinv::<P>(&mut o, &poly::<P>(&a));
            ret_then(ret as i32, |w| {
                w.i16s(&o);
            })
        }
        "genf_derand" | "geng_derand" => {
            let coins: [u8; 32] = r.arr().ok_or_else(bad)?;
            let res = if func == "genf_derand" {
                hazmat::genf_derand::<P>(&coins)
            } else {
                hazmat::geng_derand::<P>(&coins)
            };
            match res {
                Ok((a, ai)) => W::new().u8(0).i16s(&a).i16s(&ai).done(),
                Err(_) => vec![1],
            }
        }
        "kem_keypair_derand" => {
            let cf: [u8; 32] = r.arr().ok_or_else(bad)?;
            let cg: [u8; 32] = r.arr().ok_or_else(bad)?;
            match hazmat::keypair_derand::<P>(&cf, &cg) {
                Ok((dk, ek)) => W::new().u8(0).bytes(&ek.to_bytes()).bytes(&dk.to_expanded_bytes()[..]).done(),
                Err(_) => vec![1],
            }
        }
        "kem_keypair_seed" => {
            let s = arr(r.bytes(64).ok_or_else(bad)?);
            let dk = DecapsulationKey::<P>::new(&s);
            [dk.encapsulation_key().to_bytes().to_vec(), dk.to_expanded_bytes().to_vec()].concat()
        }
        "kem_keypair_rng" => {
            let mut rng = ReplayRng::new(r.rest());
            let dk = DecapsulationKey::<P>::try_generate_from_rng(&mut rng).map_err(|_| bad())?;
            W::new()
                .bytes(&dk.encapsulation_key().to_bytes())
                .bytes(&dk.to_expanded_bytes()[..])
                .bytes(&KeyExport::to_bytes(&dk))
                .u32(rng.used as u32)
                .done()
        }
        "kem_enc_derand" | "kem_enc_rng" => {
            let pk = arr(r.bytes(pp.pk_bytes).ok_or_else(bad)?);
            let m = r.bytes(pp.msg_bytes).ok_or_else(bad)?;
            match EncapsulationKey::<P>::from_bytes(&pk) {
                Err(_) => vec![1],
                Ok(ek) if func == "kem_enc_derand" => {
                    let (ct, ss) = hazmat::encapsulate_derand::<P>(&ek, &arr(m));
                    W::new().u8(0).bytes(&ct).bytes(&ss).done()
                }
                Ok(ek) => {
                    let mut rng = ReplayRng::new(m);
                    let (ct, ss) = ek.try_encapsulate_with_rng(&mut rng).map_err(|_| bad())?;
                    W::new().u8(0).bytes(&ct).bytes(&ss).u32(rng.used as u32).done()
                }
            }
        }
        "kem_dec" => {
            let sk = arr(r.bytes(pp.sk_bytes).ok_or_else(bad)?);
            let ct = arr(r.bytes(pp.ct_bytes).ok_or_else(bad)?);
            let (ss, ret) = hazmat::decapsulate_c::<P>(&sk, &ct);
            W::new().u8(ret).bytes(&ss).done()
        }
        "kem_dec_api" => {
            let sk = arr(r.bytes(pp.sk_bytes).ok_or_else(bad)?);
            let ct = arr(r.bytes(pp.ct_bytes).ok_or_else(bad)?);
            match ExpandedDecapsulationKey::<P>::from_expanded_bytes(&sk).map(|dk| dk.try_decapsulate(&ct)) {
                Ok(Ok(ss)) => W::new().u8(0).bytes(&ss).done(),
                _ => W::new().u8(1).bytes(&[0u8; 32]).done(),
            }
        }
        "ek_from_bytes" => match EncapsulationKey::<P>::from_bytes(&arr(r.bytes(pp.pk_bytes).ok_or_else(bad)?)) {
            Ok(ek) => W::new().u8(0).bytes(&ek.to_bytes()).done(),
            Err(_) => vec![1],
        },
        "dk_from_expanded" => {
            match ExpandedDecapsulationKey::<P>::from_expanded_bytes(&arr(r.bytes(pp.sk_bytes).ok_or_else(bad)?)) {
                Ok(dk) => W::new().u8(0).bytes(&dk.encapsulation_key().to_bytes()).done(),
                Err(_) => vec![1],
            }
        }
        _ => return Err(CallError::Unsupported),
    };
    if !r.is_empty() {
        return Err(bad());
    }
    Ok(out)
}
