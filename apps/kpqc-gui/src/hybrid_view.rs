//! Rows of the Hybrid tab: each row is one value, computed by the sender (left) and
//! the receiver (right), with whether both arrive at the same bytes. No drawing code.

use crate::session::{Session, StepValue};
use calc_core::hybrid::{HybridTrace, Kdf};
use std::time::Duration;

/// Outcome of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Sender and receiver have the same value (named).
    Same(&'static str),
    /// They differ (named).
    Differs(&'static str),
    /// Nothing to compare (`input`, `sent`).
    Info(&'static str),
    /// One side has not run yet.
    Pending,
}

/// One side of a row.
#[derive(Debug, Clone, Default)]
pub struct Cell {
    /// How the value is computed.
    pub formula: String,
    /// Values (empty when this side has not run).
    pub values: Vec<StepValue>,
    /// Time this side took for the step.
    pub took: Option<Duration>,
}

/// One row (one step).
#[derive(Debug, Clone)]
pub struct Row {
    /// `1 Keys`, ...
    pub step: &'static str,
    /// Sender side.
    pub sender: Cell,
    /// Receiver side.
    pub receiver: Cell,
    /// Outcome.
    pub verdict: Verdict,
}

fn v(label: &'static str, bytes: &[u8], secret: bool) -> StepValue {
    StepValue {
        label,
        bytes: bytes.to_vec(),
        secret,
    }
}

fn cell(formula: impl Into<String>, values: Vec<StepValue>, took: Option<Duration>) -> Cell {
    Cell {
        formula: formula.into(),
        values,
        took,
    }
}

fn compare(name: &'static str, a: Option<&[u8]>, b: Option<&[u8]>) -> Verdict {
    match (a, b) {
        (Some(a), Some(b)) if a == b => Verdict::Same(name),
        (Some(_), Some(_)) => Verdict::Differs(name),
        _ => Verdict::Pending,
    }
}

fn bytes(t: Option<&HybridTrace>, f: fn(&HybridTrace) -> &[u8]) -> Option<&[u8]> {
    t.map(f)
}

/// The other KDF (for "Compare KDFs").
#[must_use]
pub const fn other_kdf(k: Kdf) -> Kdf {
    match k {
        Kdf::HkdfSha256 => Kdf::OneStepSha256,
        Kdf::OneStepSha256 => Kdf::HkdfSha256,
    }
}

/// Display name of a KDF.
#[must_use]
pub const fn kdf_title(k: Kdf) -> &'static str {
    match k {
        Kdf::HkdfSha256 => "HKDF-SHA256",
        Kdf::OneStepSha256 => "One-step SHA-256",
    }
}

const fn kdf_formula(k: Kdf) -> &'static str {
    match k {
        Kdf::HkdfSha256 => "HKDF(salt 0^32, K_Z, info = FixedInfo, 32)",
        Kdf::OneStepSha256 => "SHA-256(00000001 ‖ K_Z ‖ FixedInfo)",
    }
}

fn kdf_values(t: &HybridTrace, compare_kdf: bool) -> Vec<StepValue> {
    let mut vals = vec![v("K_Hybrid", &t.k_hybrid, true)];
    if compare_kdf {
        let other = other_kdf(t.kdf).derive(&t.k_z, &t.fixed_info);
        vals.push(StepValue {
            label: "K_Hybrid, other KDF",
            bytes: other.to_vec(),
            secret: true,
        });
    }
    vals
}

/// The seven rows for the current state of `s`.
#[must_use]
pub fn rows(s: &Session) -> Vec<Row> {
    let (snd, rcv) = (s.hy.send.as_ref(), s.hy.recv.as_ref());
    let kdf = s.hybrid_parts().map_or(Kdf::HkdfSha256, |p| p.1);
    let pk = s.pk.get(s.enc).ok().filter(|b| b.len() > 65);
    let sk = s.sk.get(s.enc).ok().filter(|b| b.len() > 32);
    let sender_keys = match (snd, &pk) {
        (Some(t), _) => vec![v("pk_T", &t.pk_t, false), v("pk_PQ", &t.pk_pq, false)],
        (None, Some(pk)) => vec![v("pk_T", &pk[..65], false), v("pk_PQ", &pk[65..], false)],
        _ => vec![],
    };
    let receiver_keys = sk.as_ref().map_or_else(Vec::new, |sk| {
        vec![v("sk_T", &sk[..32], true), v("sk_PQ", &sk[32..], true)]
    });
    let pick =
        |t: Option<&HybridTrace>, f: fn(&HybridTrace) -> Vec<StepValue>| t.map_or_else(Vec::new, f);
    let took = |t: Option<&HybridTrace>, f: fn(&HybridTrace) -> Duration| t.map(f);
    vec![
        Row {
            step: "1 Keys",
            sender: cell("pk = pk_T ‖ pk_PQ", sender_keys, None),
            receiver: cell("sk = sk_T ‖ sk_PQ", receiver_keys, None),
            verdict: Verdict::Info("input"),
        },
        Row {
            step: "2 PQC",
            sender: cell(
                "(ct_PQ, K_PQ) = Encap(pk_PQ)",
                pick(snd, |t| {
                    vec![v("ct_PQ", &t.ct_pq, false), v("K_PQ", &t.k_pq, true)]
                }),
                took(snd, |t| t.times.pq),
            ),
            receiver: cell(
                "K_PQ = Decap(sk_PQ, ct_PQ)",
                pick(rcv, |t| vec![v("K_PQ", &t.k_pq, true)]),
                took(rcv, |t| t.times.pq),
            ),
            verdict: compare("K_PQ", bytes(snd, |t| &t.k_pq), bytes(rcv, |t| &t.k_pq)),
        },
        Row {
            step: "3 ECDH",
            sender: cell(
                "eph_pk = eph_sk·G;  K_T = x(eph_sk · pk_T)",
                pick(snd, |t| {
                    vec![v("eph_pk", &t.eph_pk, false), v("K_T", &t.k_t, true)]
                }),
                took(snd, |t| t.times.ecdh),
            ),
            receiver: cell(
                "K_T = x(sk_T · eph_pk)",
                pick(rcv, |t| vec![v("K_T", &t.k_t, true)]),
                took(rcv, |t| t.times.ecdh),
            ),
            verdict: compare("K_T", bytes(snd, |t| &t.k_t), bytes(rcv, |t| &t.k_t)),
        },
        Row {
            step: "4 Join",
            sender: cell(
                "K_Z = K_T ‖ K_PQ",
                pick(snd, |t| vec![v("K_Z", &t.k_z, true)]),
                None,
            ),
            receiver: cell(
                "K_Z = K_T ‖ K_PQ",
                pick(rcv, |t| vec![v("K_Z", &t.k_z, true)]),
                None,
            ),
            verdict: compare("K_Z", bytes(snd, |t| &t.k_z), bytes(rcv, |t| &t.k_z)),
        },
        Row {
            step: "5 FixedInfo",
            sender: cell(
                "L(name) ‖ L(eph_pk) ‖ L(ct_PQ) ‖ L(pk_PQ)",
                pick(snd, |t| vec![v("FixedInfo", &t.fixed_info, false)]),
                None,
            ),
            receiver: cell(
                "same fields, from ct and sk",
                pick(rcv, |t| vec![v("FixedInfo", &t.fixed_info, false)]),
                None,
            ),
            verdict: compare(
                "FixedInfo",
                bytes(snd, |t| &t.fixed_info),
                bytes(rcv, |t| &t.fixed_info),
            ),
        },
        Row {
            step: "6 KDF",
            sender: cell(
                kdf_formula(kdf),
                snd.map_or_else(Vec::new, |t| kdf_values(t, s.hy.compare_kdf)),
                took(snd, |t| t.times.kdf),
            ),
            receiver: cell(
                kdf_formula(kdf),
                rcv.map_or_else(Vec::new, |t| kdf_values(t, s.hy.compare_kdf)),
                took(rcv, |t| t.times.kdf),
            ),
            verdict: compare(
                "K_Hybrid",
                bytes(snd, |t| &t.k_hybrid),
                bytes(rcv, |t| &t.k_hybrid),
            ),
        },
        Row {
            step: "7 Ciphertext",
            sender: cell(
                "ct = eph_pk ‖ ct_PQ",
                pick(snd, |t| {
                    vec![v("ct", &[t.eph_pk.as_slice(), &t.ct_pq].concat(), false)]
                }),
                None,
            ),
            receiver: cell(
                "(eph_pk, ct_PQ) = split(ct)",
                pick(rcv, |t| {
                    vec![v("eph_pk", &t.eph_pk, false), v("ct_PQ", &t.ct_pq, false)]
                }),
                None,
            ),
            verdict: Verdict::Info("sent"),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(alg: &str) -> Session {
        let mut s = Session::default();
        s.set_alg(alg);
        s.keygen();
        s.encap();
        s.decap();
        s
    }

    #[test]
    fn rows_agree_after_a_round_trip() {
        let s = run("p256+ml-kem-768/hkdf-sha256");
        let rows = rows(&s);
        assert_eq!(rows.len(), 7);
        let same: Vec<_> = rows
            .iter()
            .filter(|r| matches!(r.verdict, Verdict::Same(_)))
            .collect();
        assert_eq!(same.len(), 5, "K_PQ, K_T, K_Z, FixedInfo, K_Hybrid");
        let k_t = &rows[2].sender.values[1];
        assert_eq!((k_t.label, k_t.bytes.len(), k_t.secret), ("K_T", 32, true));
        assert_eq!(rows[3].sender.values[0].bytes.len(), 64);
        assert!(rows[1].sender.took.is_some() && rows[2].receiver.took.is_some());
        let first = [
            rows[0].sender.values[0].bytes.clone(),
            rows[0].sender.values[1].bytes.clone(),
        ]
        .concat();
        assert_eq!(first, s.pk.get(s.enc).unwrap().to_vec());
    }

    #[test]
    fn before_decap_rows_are_pending() {
        let mut s = Session::default();
        s.set_alg("p256+smaug-t-1/hkdf-sha256");
        s.keygen();
        assert!(rows(&s).iter().skip(1).all(|r| r.sender.values.is_empty()));
        s.encap();
        let r = rows(&s);
        assert!(!r[1].sender.values.is_empty() && r[1].receiver.values.is_empty());
        assert_eq!(r[1].verdict, Verdict::Pending);
    }

    #[test]
    fn compare_kdfs_adds_the_other_result() {
        let mut s = run("p256+smaug-t-3/hkdf-sha256");
        s.hy.compare_kdf = true;
        let r = rows(&s);
        let vals = &r[5].sender.values;
        assert_eq!(vals.len(), 2);
        assert_ne!(vals[0].bytes, vals[1].bytes);
        // The other KDF's result is what the one-step hybrid gives for the same K_Z and FixedInfo,
        // except that FixedInfo starts with the algorithm name, so compare via derive directly.
        let t = s.hy.send.as_ref().unwrap();
        assert_eq!(
            vals[1].bytes,
            Kdf::OneStepSha256.derive(&t.k_z, &t.fixed_info).to_vec()
        );
    }

    #[test]
    fn tampering_ct_pq_changes_k_pq_only_on_receiver() {
        let mut s = run("p256+smaug-t-3/hkdf-sha256");
        s.flip_ct_byte();
        s.decap();
        let r = rows(&s);
        assert_eq!(r[1].verdict, Verdict::Differs("K_PQ"));
        assert_eq!(r[2].verdict, Verdict::Same("K_T"));
        assert_eq!(r[5].verdict, Verdict::Differs("K_Hybrid"));
        assert_eq!(r[4].verdict, Verdict::Differs("FixedInfo"));
    }

    #[test]
    fn tampering_ct_pq_of_ntru_plus_is_an_error() {
        let mut s = run("p256+ntru-plus-768/hkdf-sha256");
        assert_eq!(rows(&s)[5].verdict, Verdict::Same("K_Hybrid"));
        s.flip_ct_byte();
        s.decap();
        assert!(s.hy.recv.is_none() && s.hy.recv_err.as_ref().unwrap().contains("ntru-plus-768"));
        assert_eq!(rows(&s)[5].verdict, Verdict::Pending);
    }

    #[test]
    fn tampering_eph_pk_is_an_error() {
        let mut s = run("p256+ml-kem-512/sp800-56c-onestep-sha256");
        s.flip_eph_byte();
        s.decap();
        assert!(s.last_failed());
        assert!(s.hy.recv.is_none() && s.hy.recv_err.is_some());
        assert_eq!(rows(&s)[2].verdict, Verdict::Pending);
        let mut k = run("smaug-t-1");
        k.flip_eph_byte();
        assert!(k.last_failed(), "not a hybrid");
    }

    #[test]
    fn hybrid_selection_is_shared_with_the_kem_tab() {
        let mut s = Session::default();
        s.set_alg("ml-kem-768");
        s.ensure_hybrid();
        assert_eq!(s.alg, "p256+ml-kem-768/hkdf-sha256");
        s.keygen();
        let pk = s.pk.text.as_str().to_string();
        s.ensure_hybrid();
        assert_eq!(s.pk.text.as_str(), pk, "already hybrid: keys kept");
        s.set_hybrid("ml-kem-768", Kdf::OneStepSha256);
        assert_eq!(s.alg, "p256+ml-kem-768/sp800-56c-onestep-sha256");
        assert_eq!(
            s.hybrid_parts(),
            Some(("ml-kem-768".into(), Kdf::OneStepSha256))
        );
        assert_eq!(kdf_title(other_kdf(Kdf::OneStepSha256)), "HKDF-SHA256");
    }
}
