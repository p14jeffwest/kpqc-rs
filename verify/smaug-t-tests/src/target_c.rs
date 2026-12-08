//! C 참조 코드(smaug-t-ref)를 [`Target`]으로 감싼다. 기대 결과는 모두 여기서 나온다.

use crate::codec::{R, W};
use crate::target::{CallError, Target};
use crate::Mode;
use smaug_t_ref as cref;

pub struct CRef;

fn m(mode: Mode) -> cref::Ref {
    cref::Ref::new(match mode {
        Mode::Mode1 => cref::Mode::Mode1,
        Mode::Mode3 => cref::Mode::Mode3,
        Mode::Mode5 => cref::Mode::Mode5,
        Mode::ModeT => cref::Mode::ModeT,
    })
}

fn ring_of(r: &cref::Ref, name: &str) -> Option<cref::Ring> {
    let base = name.trim_start_matches("un").trim_start_matches("pack_");
    Some(match base {
        "ring" => cref::Ring::Q,
        "ring_p" => cref::Ring::P,
        "ring_p_prime" => cref::Ring::PPrime,
        "ring_vec" => cref::Ring::QVec,
        "ring_p_vec" => cref::Ring::PVec,
        "ring_mat" => cref::Ring::QMat,
        _ => {
            let bits: u32 = base.strip_prefix("r2_")?.parse().ok()?;
            cref::Ring::R2(r.p.r2_bits.iter().position(|&b| b == bits)?)
        }
    })
}

impl Target for CRef {
    fn name(&self) -> &str {
        "c-ref v1.2.1"
    }
    fn follows_decisions(&self) -> bool {
        false
    }

    fn call(&self, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        let r = m(mode);
        let p = r.p;
        let k = p.k;
        let mut i = R::new(input);
        let mut o = W::new();
        let bad = || CallError::BadInput;
        macro_rules! g {
            ($e:expr) => {
                $e.ok_or_else(bad)?
            };
        }
        match func {
            "sha3_256" => {
                let l = g!(i.u16()) as usize;
                o.bytes(&cref::sha3_256(g!(i.bytes(l))));
            }
            "sha3_512" => {
                let l = g!(i.u16()) as usize;
                o.bytes(&cref::sha3_512(g!(i.bytes(l))));
            }
            "shake128" | "shake256" => {
                let outlen = g!(i.u16()) as usize;
                let l = g!(i.u16()) as usize;
                let msg = g!(i.bytes(l));
                o.bytes(&if func == "shake128" { cref::shake128(msg, outlen) } else { cref::shake256(msg, outlen) });
            }
            "hash_g" => {
                let outlen = g!(i.u16()) as usize;
                let l1 = g!(i.u16()) as usize;
                let a = g!(i.bytes(l1));
                let l2 = g!(i.u16()) as usize;
                let b = g!(i.bytes(l2));
                o.bytes(&r.hash_g(a, b, outlen));
            }
            f if f.starts_with("pack_") && !f.starts_with("pack_s_") && f != "pack_deck" && f != "pack_enck" && f != "pack_ct" => {
                let w = ring_of(&r, f).ok_or(CallError::Unsupported)?;
                let (n, _) = r.ring_shape(w);
                let v = g!(i.polys(n));
                o.bytes(&r.pack_ring(w, &v));
            }
            f if f.starts_with("unpack_") && (f.starts_with("unpack_ring") || f.starts_with("unpack_r2_")) => {
                let w = ring_of(&r, f).ok_or(CallError::Unsupported)?;
                let (_, len) = r.ring_shape(w);
                o.polys(&r.unpack_ring(w, g!(i.bytes(len))));
            }
            "pack_s_poly" => {
                o.bytes(&r.pack_s_poly(&g!(i.poly())));
            }
            "unpack_s_poly" => {
                o.poly(&r.unpack_s_poly(&g!(i.arr::<64>())));
            }
            "pack_deck" => {
                o.bytes(&r.pack_deck(&g!(i.polys(k))));
            }
            "unpack_deck" => {
                o.polys(&r.unpack_deck(g!(i.bytes(p.pke_sk_bytes))));
            }
            "pack_enck" => {
                let seed = g!(i.arr::<32>());
                o.bytes(&r.pack_enck(&seed, &g!(i.polys(k))));
            }
            "unpack_enck" => {
                let (seed, a, b) = r.unpack_enck(g!(i.bytes(p.pk_bytes)));
                o.bytes(&seed).polys(&a).polys(&b);
            }
            "pack_ct" => {
                let c1 = g!(i.polys(k));
                o.bytes(&r.pack_ct(&c1, &g!(i.poly())));
            }
            "unpack_ct" => {
                let (c1, c2) = r.unpack_ct(g!(i.bytes(p.ct_bytes)));
                o.polys(&c1).poly(&c2);
            }
            "karatsuba_simple" => {
                let a: [u16; 64] = g!(i.u16s(64)).try_into().unwrap();
                let b: [u16; 64] = g!(i.u16s(64)).try_into().unwrap();
                o.u16s(&r.karatsuba_simple(&a, &b));
            }
            "toom_cook_4way" => {
                let a: [u16; 256] = g!(i.u16s(256)).try_into().unwrap();
                let b: [u16; 256] = g!(i.u16s(256)).try_into().unwrap();
                o.u16s(&r.toom_cook_4way(&a, &b));
            }
            "poly_mul_acc" => {
                let a = g!(i.poly());
                let b = g!(i.poly());
                o.poly(&r.poly_mul_acc(&a, &b, &g!(i.poly())));
            }
            "poly_add" | "poly_sub" => {
                let a = g!(i.poly());
                let b = g!(i.poly());
                o.poly(&if func == "poly_add" { r.poly_add(&a, &b) } else { r.poly_sub(&a, &b) });
            }
            "shl16" => {
                let s = g!(i.u8()) as u32;
                let a = g!(i.poly());
                let mut out = [0i16; 256];
                for (j, x) in a.iter().enumerate() {
                    out[j] = r.shl16(*x, s);
                }
                o.poly(&out);
            }
            "vec_vec_mult" => {
                let acc = g!(i.poly());
                let a = g!(i.polys(k));
                o.poly(&r.vec_vec_mult(&acc, &a, &g!(i.polys(k))));
            }
            "vec_vec_mult_add" => {
                let acc = g!(i.poly());
                let a = g!(i.polys(k));
                let b = g!(i.polys(k));
                o.poly(&r.vec_vec_mult_add(&acc, &a, &b, g!(i.u8())));
            }
            "matrix_vec_mult_add" | "matrix_vec_mult_sub" => {
                let acc = g!(i.polys(k));
                let a = g!(i.polys(k * k));
                let b = g!(i.polys(k));
                o.polys(&if func.ends_with("add") {
                    r.matrix_vec_mult_add(&acc, &a, &b)
                } else {
                    r.matrix_vec_mult_sub(&acc, &a, &b)
                });
            }
            "load16_le" => {
                o.u16s(&r.load16_le(g!(i.bytes(616))));
            }
            "rej_sample_mod" => {
                let (ret, si) = r.rej_sample_mod(&g!(i.u16s(308)));
                o.i8(ret as i8);
                if ret == 0 {
                    o.poly(&si);
                }
            }
            "hwt" => {
                let (ret, res) = r.hwt(&g!(i.arr::<34>()));
                o.i8(ret as i8);
                if ret == 0 {
                    o.poly(&res);
                }
            }
            "hwt_stream" => {
                let (ret, res) = r.hwt_stream(&[0; 34], g!(i.bytes(680)));
                o.i8(ret as i8);
                if ret == 0 {
                    o.poly(&res);
                }
            }
            "load64_le" => {
                o.u64s(&r.load64_le(g!(i.bytes(320))));
            }
            "d_gaussian_poly" => {
                o.poly(&r.d_gaussian_poly(&g!(i.arr::<33>())));
            }
            "d_gaussian" => {
                o.polys(&r.d_gaussian(&g!(i.arr::<32>())));
            }
            "sp_cbd" => {
                o.poly(&r.sp_cbd(g!(i.bytes(p.cbdseed_bytes))));
            }
            "flipabs" => {
                let xs = g!(i.u16s(256));
                for x in xs {
                    o.u16(r.flipabs(x));
                }
            }
            "d2_ecd" if r.has_d2() => {
                o.poly(&r.d2_ecd(g!(i.bytes(p.msg_bytes))));
            }
            "d2_dcd" if r.has_d2() => {
                o.bytes(&r.d2_dcd(&g!(i.poly())));
            }
            "round1" => {
                o.polys(&r.round1(&g!(i.polys(k))));
            }
            "round2" => {
                o.poly(&r.round2(&g!(i.poly())));
            }
            "expand_a" => {
                o.polys(&r.expand_a(&g!(i.arr::<32>())));
            }
            "expand_s" => {
                o.polys(&r.expand_s(&g!(i.arr::<32>())));
            }
            "expand_s_forced" => {
                let seed = g!(i.arr::<32>());
                let (s, calls) = r.expand_s_forced(&seed, g!(i.bytes(k)));
                o.polys(&s).u32(calls);
            }
            "expand_b" => {
                let a = g!(i.polys(k * k));
                let s = g!(i.polys(k));
                o.polys(&r.expand_b(&a, &s, &g!(i.arr::<32>())));
            }
            "gen_pub_key" => {
                let seed = g!(i.arr::<32>());
                let s = g!(i.polys(k));
                let (a, b) = r.gen_pub_key(&seed, &s, &g!(i.arr::<32>()));
                o.polys(&a).polys(&b);
            }
            "expand_r" => {
                o.polys(&r.expand_r(&g!(i.arr::<32>())));
            }
            "compute_c1" => {
                let a = g!(i.polys(k * k));
                o.polys(&r.compute_c1(&a, &g!(i.polys(k))));
            }
            "compute_c2" => {
                let mu = g!(i.bytes(p.msg_bytes));
                let b = g!(i.polys(k));
                o.poly(&r.compute_c2(mu, &b, &g!(i.polys(k))));
            }
            "indcpa_keypair" => {
                let (pk, sk) = r.indcpa_keypair(&g!(i.arr::<32>()));
                o.bytes(&pk).bytes(&sk);
            }
            "indcpa_enc" => {
                let pk = g!(i.bytes(p.pk_bytes));
                let mu = g!(i.bytes(p.msg_bytes));
                o.bytes(&r.indcpa_enc(pk, mu, &g!(i.arr::<32>())));
            }
            "indcpa_dec" => {
                let sk = g!(i.bytes(p.pke_sk_bytes));
                o.bytes(&r.indcpa_dec(sk, g!(i.bytes(p.ct_bytes))));
            }
            "kem_keypair_internal" => {
                let d = g!(i.arr::<32>());
                let (pk, sk) = r.kem_keypair_internal(&d, &g!(i.arr::<32>()));
                o.bytes(&pk).bytes(&sk);
            }
            "kem_enc_internal" => {
                let pk = g!(i.bytes(p.pk_bytes));
                let (ct, ss) = r.kem_enc_internal(pk, g!(i.bytes(p.msg_bytes)));
                o.bytes(&ct).bytes(&ss);
            }
            "kem_dec" => {
                let sk = g!(i.bytes(p.kem_sk_bytes));
                o.bytes(&r.kem_dec(sk, g!(i.bytes(p.ct_bytes))));
            }
            "kem_keypair_rng" => {
                let fc = g!(i.i8()) as i32;
                let (ret, pk, sk) = r.kem_keypair_rng(g!(i.bytes(64)), fc);
                o.i8(ret as i8);
                if ret == 0 {
                    o.bytes(&pk).bytes(&sk);
                }
            }
            "kem_enc_rng" => {
                let pk = g!(i.bytes(p.pk_bytes));
                let fc = g!(i.i8()) as i32;
                let (ret, ct, ss) = r.kem_enc_rng(pk, g!(i.bytes(p.msg_bytes)), fc);
                o.i8(ret as i8);
                if ret == 0 {
                    o.bytes(&ct).bytes(&ss);
                }
            }
            _ => return Err(CallError::Unsupported),
        }
        if !i.is_empty() {
            return Err(CallError::BadInput);
        }
        Ok(o.done())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn params_agree_with_c() {
        for mode in Mode::ALL {
            let c = m(mode).p;
            let p = mode.params();
            assert_eq!(
                (c.k, c.log_q, c.log_p, c.log_p_prime, c.hs, c.msg_bytes, c.cbdseed_bytes),
                (p.k, p.log_q, p.log_p, p.log_p_prime, p.hs, p.msg_bytes, p.cbdseed_bytes)
            );
            assert_eq!(
                (c.pk_bytes, c.pke_sk_bytes, c.kem_sk_bytes, c.ct_bytes, c.hwtseed_bytes, c.dg_seed_len),
                (p.pk_bytes, p.pke_sk_bytes, p.kem_sk_bytes, p.ct_bytes, p.hwtseed_bytes, p.dg_seed_len)
            );
            assert_eq!(c.r2_bits, p.r2_bits);
        }
    }

    /// T4 판단 근거: 공개키·암호문·PKE 비밀키의 모든 바이트 패턴이 unpack → pack에서 그대로 돌아오는가.
    /// (돌아오면 "범위를 넘는 패턴"이 직렬화 형식에 없다는 뜻이다. ML-KEM의 모듈러 검사가 필요 없다.)
    #[test]
    fn t4_every_pattern_roundtrips() {
        let mut rng = crate::rng::Rng::from_label("T4/roundtrip");
        for mode in Mode::ALL {
            let r = m(mode);
            for _ in 0..200 {
                let pk = rng.bytes(r.p.pk_bytes);
                let (seed, _, b) = r.unpack_enck(&pk);
                assert_eq!(r.pack_enck(&seed, &b), pk, "{mode:?} pk");
                let ct = rng.bytes(r.p.ct_bytes);
                let (c1, c2) = r.unpack_ct(&ct);
                assert_eq!(r.pack_ct(&c1, &c2), ct, "{mode:?} ct");
                let sk = rng.bytes(r.p.pke_sk_bytes);
                assert_eq!(r.pack_deck(&r.unpack_deck(&sk)), sk, "{mode:?} sk");
            }
            // 2비트 패턴 11 → 계수 1-3 = -2 (명세의 {-1,0,1} 밖)
            let s = r.unpack_s_poly(&[0xff; 64]);
            assert!(s.iter().all(|&c| c == -2));
        }
    }
}
