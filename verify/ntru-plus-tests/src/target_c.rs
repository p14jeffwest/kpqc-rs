//! The C reference code (main 0c64867) as a [`Target`]. Expected results come from here.
//!
//! Inputs outside the UB-free domain of a function (ADR-0016 D-1, [`Dom`]) are refused with
//! `BadInput` before they reach C: such an input is a generator bug.

use crate::catalog::{Dom, MONT_MAX};
use crate::codec::{ret_then, R, W};
use crate::target::{CallError, Target};
use crate::Param;
use ntru_plus_ref::Ref;

pub struct CRef;

fn dom(p: &[i16], d: Dom) -> Result<(), CallError> {
    if p.iter().all(|&v| d.contains(v as i32)) { Ok(()) } else { Err(CallError::BadInput) }
}

impl Target for CRef {
    fn name(&self) -> &str {
        "c-ref"
    }

    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        let c: Ref = ntru_plus_ref::param(p.params().n);
        let pp = p.params();
        let (n, d) = (pp.n, pp.d);
        let mut r = R::new(input);
        let bad = || CallError::BadInput;
        let out = match func {
            "shake256" => {
                let ol = r.u16().ok_or_else(bad)? as usize;
                let m = r.var().ok_or_else(bad)?;
                ntru_plus_ref::shake256(ol, m)
            }
            "hash_f" => c.hash_f(r.bytes(pp.polybytes).ok_or_else(bad)?),
            "hash_g" => c.hash_g(r.bytes(pp.polybytes).ok_or_else(bad)?),
            "hash_h" => c.hash_h(r.bytes(pp.hash_h_in).ok_or_else(bad)?),
            "barrett_reduce" | "fqinv" => {
                let v = r.i16s(256).ok_or_else(bad)?;
                let o: Vec<i16> =
                    v.iter().map(|&x| if func == "fqinv" { c.fqinv(x) } else { c.barrett_reduce(x) }).collect();
                W::new().i16s(&o).done()
            }
            "montgomery_reduce" => {
                let mut o = W::new();
                for _ in 0..64 {
                    let a = r.i32().ok_or_else(bad)?;
                    if !(-MONT_MAX..=MONT_MAX).contains(&a) {
                        return Err(bad());
                    }
                    o.i16(c.montgomery_reduce(a));
                }
                o.done()
            }
            "fqmul" => {
                let mut o = W::new();
                for _ in 0..64 {
                    let (a, b) = (r.i16().ok_or_else(bad)?, r.i16().ok_or_else(bad)?);
                    o.i16(c.fqmul(a, b));
                }
                o.done()
            }
            "basemul" => {
                let a = r.i16s(d).ok_or_else(bad)?;
                let b = r.i16s(d).ok_or_else(bad)?;
                let z = r.i16().ok_or_else(bad)?;
                dom(&a, Dom::B14)?;
                dom(&b, Dom::B14)?;
                W::new().i16s(&c.basemul(&a, &b, z)).done()
            }
            "baseinv" => {
                let a = r.i16s(d).ok_or_else(bad)?;
                let z = r.i16().ok_or_else(bad)?;
                dom(&a, Dom::B14)?;
                let (ret, o) = c.baseinv(&a, z);
                ret_then(ret, |w| {
                    w.i16s(&o);
                })
            }
            "poly_tobytes" => {
                let a = r.i16s(n).ok_or_else(bad)?;
                dom(&a, Dom::GeNegQ)?;
                c.poly_tobytes(&a)
            }
            "poly_frombytes" => {
                let (ret, o) = c.poly_frombytes(r.bytes(pp.polybytes).ok_or_else(bad)?);
                ret_then(ret, |w| {
                    w.i16s(&o);
                })
            }
            "poly_cbd1" => W::new().i16s(&c.poly_cbd1(r.bytes(pp.buf_bytes).ok_or_else(bad)?)).done(),
            "poly_sotp_encode" => {
                let m = r.bytes(pp.msg_bytes).ok_or_else(bad)?;
                let b = r.bytes(pp.buf_bytes).ok_or_else(bad)?;
                W::new().i16s(&c.poly_sotp_encode(m, b)).done()
            }
            "poly_sotp_decode" => {
                let a = r.i16s(n).ok_or_else(bad)?;
                let b = r.bytes(pp.buf_bytes).ok_or_else(bad)?;
                let (ret, m) = c.poly_sotp_decode(&a, b);
                W::new().u8(ret as u8).bytes(&m).done()
            }
            "poly_ntt" | "poly_invntt" | "poly_triple" | "poly_crepmod3" => {
                let a = r.i16s(n).ok_or_else(bad)?;
                let o = match func {
                    "poly_ntt" => c.poly_ntt(&a),
                    "poly_invntt" => c.poly_invntt(&a),
                    "poly_triple" => c.poly_triple(&a),
                    _ => c.poly_crepmod3(&a),
                };
                W::new().i16s(&o).done()
            }
            "poly_basemul" | "poly_add" | "poly_sub" => {
                let a = r.i16s(n).ok_or_else(bad)?;
                let b = r.i16s(n).ok_or_else(bad)?;
                let o = match func {
                    "poly_basemul" => {
                        dom(&a, Dom::B14)?;
                        dom(&b, Dom::B14)?;
                        c.poly_basemul(&a, &b)
                    }
                    "poly_add" => c.poly_add(&a, &b),
                    _ => c.poly_sub(&a, &b),
                };
                W::new().i16s(&o).done()
            }
            "poly_baseinv" => {
                let a = r.i16s(n).ok_or_else(bad)?;
                dom(&a, Dom::B14)?;
                let (ret, o) = c.poly_baseinv(&a);
                ret_then(ret, |w| {
                    w.i16s(&o);
                })
            }
            "genf_derand" | "geng_derand" => {
                let coins: [u8; 32] = r.arr().ok_or_else(bad)?;
                let (ret, a, ai) = if func == "genf_derand" { c.genf_derand(&coins) } else { c.geng_derand(&coins) };
                ret_then(ret, |w| {
                    w.i16s(&a).i16s(&ai);
                })
            }
            "kem_keypair_derand" => {
                let cf: [u8; 32] = r.arr().ok_or_else(bad)?;
                let cg: [u8; 32] = r.arr().ok_or_else(bad)?;
                let (ret, pk, sk) = c.keypair_derand(&cf, &cg);
                ret_then(ret, |w| {
                    w.bytes(&pk).bytes(&sk);
                })
            }
            "kem_keypair_seed" => {
                let s: [u8; 64] = r.arr().ok_or_else(bad)?;
                let (pk, sk, _, _) = c.keypair_seed(&s);
                [pk, sk].concat()
            }
            "kem_keypair_rng" => {
                let stream = r.rest();
                let (ret, pk, sk, used) = c.kem_keypair_stream(stream);
                assert_eq!(ret, 0, "crypto_kem_keypair always succeeds");
                // the successful draws: replay the 32-byte draws through genf/geng (C)
                let seed = seed_of_stream(&c, &stream[..used]);
                W::new().bytes(&pk).bytes(&sk).bytes(&seed).u32(used as u32).done()
            }
            "kem_enc_derand" | "kem_enc_rng" => {
                let pk = r.bytes(pp.pk_bytes).ok_or_else(bad)?;
                let m = r.bytes(pp.msg_bytes).ok_or_else(bad)?;
                if func == "kem_enc_derand" {
                    let (ret, ct, ss) = c.enc_derand(pk, m);
                    ret_then(ret, |w| {
                        w.bytes(&ct).bytes(&ss);
                    })
                } else {
                    let (ret, ct, ss, used) = c.kem_enc_stream(pk, m);
                    ret_then(ret, |w| {
                        w.bytes(&ct).bytes(&ss).u32(used as u32);
                    })
                }
            }
            "kem_dec" | "kem_dec_api" => {
                let sk = r.bytes(pp.sk_bytes).ok_or_else(bad)?;
                let ct = r.bytes(pp.ct_bytes).ok_or_else(bad)?;
                if func == "kem_dec_api" && c.dk_from_expanded(sk).0 != 0 {
                    W::new().u8(1).bytes(&[0u8; 32]).done()
                } else {
                    let (ret, ss) = c.kem_dec(sk, ct);
                    W::new().u8(ret as u8).bytes(&ss).done()
                }
            }
            "ek_from_bytes" => {
                let pk = r.bytes(pp.pk_bytes).ok_or_else(bad)?;
                let (ret, h) = c.poly_frombytes(pk);
                ret_then(ret, |w| {
                    w.bytes(&c.poly_tobytes(&h));
                })
            }
            "dk_from_expanded" => {
                let (ret, pk) = c.dk_from_expanded(r.bytes(pp.sk_bytes).ok_or_else(bad)?);
                ret_then(ret, |w| {
                    w.bytes(&pk);
                })
            }
            _ => return Err(CallError::Unsupported),
        };
        if !r.is_empty() {
            return Err(bad());
        }
        Ok(out)
    }
}

/// coins_f || coins_g that crypto_kem_keypair accepted, from the bytes it drew (32 at a time:
/// f until invertible, then g until invertible; kem.c).
pub fn seed_of_stream(c: &Ref, used: &[u8]) -> Vec<u8> {
    let mut it = used.chunks_exact(32).map(|x| <[u8; 32]>::try_from(x).unwrap());
    let cf = it.by_ref().find(|x| c.genf_derand(x).0 == 0).expect("f draw");
    let cg = it.find(|x| c.geng_derand(x).0 == 0).expect("g draw");
    [cf, cg].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn params_match_c() {
        for p in Param::ALL {
            let c = ntru_plus_ref::param(p.params().n);
            let pp = p.params();
            assert_eq!(
                (c.n(), c.d(), c.polybytes(), c.pk_bytes(), c.sk_bytes(), c.ct_bytes()),
                (pp.n, pp.d, pp.polybytes, pp.pk_bytes, pp.sk_bytes, pp.ct_bytes)
            );
        }
    }
}
