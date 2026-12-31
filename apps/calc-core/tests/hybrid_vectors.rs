//! Locked hybrid KEM test vectors (`tests/vectors/hybrid-kem.txt`), one per hybrid name.
//!
//! Each vector is made with the NIST CTR_DRBG from a fixed seed. The test checks that
//! (1) `HybridKem` reproduces pk, sk, ct, ss exactly, and (2) an independent
//! recomputation of the combiner (P-256 ECDH, PQ decapsulation, FixedInfo, KDF written
//! out here with `p256`, `hkdf`, `sha2`) gives `k_t`, `k_pq` and `ss`.
//!
//! Regenerate (only when the format is meant to change):
//! `CALC_REGEN_VECTORS=1 cargo test -p calc-core --test hybrid_vectors`

use calc_core::{CtrDrbg, kem_by_name, kem_names};
use hkdf::Hkdf;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::PathBuf;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/hybrid-kem.txt")
}

fn seed(i: usize) -> [u8; 48] {
    core::array::from_fn(|j| (j as u8) ^ (i as u8).wrapping_mul(0x9d))
}

/// Recomputes `(k_t, k_pq, ss)` from the secret key and ciphertext without `HybridKem`.
fn independent(name: &str, sk: &[u8], ct: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (classic, rest) = name.split_once('+').unwrap();
    assert_eq!(classic, "p256");
    let (pq_name, kdf) = rest.split_once('/').unwrap();
    let pq = kem_by_name(pq_name).unwrap();

    let (sk_t, sk_pq) = sk.split_at(32);
    let (eph_pk, ct_pq) = ct.split_at(65);
    let k_t = SecretKey::from_slice(sk_t)
        .unwrap()
        .diffie_hellman(&PublicKey::from_sec1_bytes(eph_pk).unwrap())
        .raw_secret_bytes()
        .to_vec();
    let k_pq = pq.decap(sk_pq, ct_pq).unwrap().to_vec();
    let pk_pq = pq.public_key(sk_pq).unwrap();

    let mut info = Vec::new();
    for f in [name.as_bytes(), eph_pk, ct_pq, &pk_pq] {
        info.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        info.extend_from_slice(f);
    }
    let k_z = [k_t.as_slice(), &k_pq].concat();
    let ss = match kdf {
        "hkdf-sha256" => {
            let mut okm = [0u8; 32];
            Hkdf::<Sha256>::new(Some(&[0u8; 32]), &k_z)
                .expand(&info, &mut okm)
                .unwrap();
            okm.to_vec()
        }
        "sp800-56c-onestep-sha256" => Sha256::new()
            .chain_update([0, 0, 0, 1])
            .chain_update(&k_z)
            .chain_update(&info)
            .finalize()
            .to_vec(),
        _ => unreachable!(),
    };
    (k_t, k_pq, ss)
}

fn generate() -> String {
    let mut s = String::from(
        "# Hybrid KEM test vectors of the KpqC calculator (calc-core). Testing only.\n\
         # seed: NIST AES-256 CTR_DRBG entropy input; keygen then encap draw from it.\n\
         # Layouts and FixedInfo: apps/calc-core/src/hybrid.rs, docs/calc/1-plan.md 4.1.\n",
    );
    let names: Vec<String> = kem_names()
        .into_iter()
        .filter(|n| n.contains('+'))
        .collect();
    for (i, name) in names.iter().enumerate() {
        let kem = kem_by_name(name).unwrap();
        let mut drbg = CtrDrbg::new(&seed(i));
        let (sk, pk) = kem.keygen(&mut drbg).unwrap();
        let (ct, ss) = kem.encap(&pk, &mut drbg).unwrap();
        let (k_t, k_pq, _) = independent(name, &sk, &ct);
        let _ = write!(
            s,
            "\nname = {name}\nseed = {}\npk = {}\nsk = {}\nct = {}\nk_t = {}\nk_pq = {}\nss = {}\n",
            hex::encode(seed(i)),
            hex::encode(&pk),
            hex::encode(&sk),
            hex::encode(&ct),
            hex::encode(&k_t),
            hex::encode(&k_pq),
            hex::encode(&ss),
        );
    }
    s
}

#[test]
fn hybrid_vectors_are_locked() {
    if std::env::var_os("CALC_REGEN_VECTORS").is_some() {
        std::fs::write(path(), generate()).unwrap();
    }
    let text = std::fs::read_to_string(path())
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(
        text,
        generate(),
        "HybridKem output changed; see the regeneration note"
    );

    // Independent recomputation of each locked vector.
    let mut n = 0;
    for block in text.split("\nname = ").skip(1) {
        let get = |k: &str| {
            let line = block
                .lines()
                .find(|l| l.starts_with(&format!("{k} = ")))
                .unwrap();
            hex::decode(&line[k.len() + 3..]).unwrap()
        };
        let name = block.lines().next().unwrap();
        let (k_t, k_pq, ss) = independent(name, &get("sk"), &get("ct"));
        assert_eq!(k_t, get("k_t"), "{name} k_t");
        assert_eq!(k_pq, get("k_pq"), "{name} k_pq");
        assert_eq!(ss, get("ss"), "{name} ss");
        let kem = kem_by_name(name).unwrap();
        assert_eq!(
            kem.decap(&get("sk"), &get("ct")).unwrap().to_vec(),
            get("ss"),
            "{name} decap"
        );
        n += 1;
    }
    assert_eq!(n, 20);
}

/// RFC 5869 test case 3 (empty salt, empty info): the HKDF-SHA256 crate behaves as
/// the combiner assumes (no salt = 32 zero bytes).
#[test]
fn hkdf_rfc5869_case3() {
    let okm = calc_core::hybrid::Kdf::HkdfSha256.derive(&[0x0b; 22], &[]);
    assert_eq!(
        hex::encode(okm.as_slice()),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
    );
}

/// The step-by-step trace of a locked vector: decapsulation and the independent
/// recomputation agree on every intermediate value.
#[test]
fn hybrid_trace_matches_vectors() {
    use calc_core::hybrid::HybridKem;
    let text = std::fs::read_to_string(path())
        .unwrap()
        .replace("\r\n", "\n");
    for block in text.split("\nname = ").skip(1) {
        let get = |k: &str| {
            let line = block
                .lines()
                .find(|l| l.starts_with(&format!("{k} = ")))
                .unwrap();
            hex::decode(&line[k.len() + 3..]).unwrap()
        };
        let name = block.lines().next().unwrap();
        let h = HybridKem::by_name(name).unwrap();
        let (sk, ct, pk) = (get("sk"), get("ct"), get("pk"));
        let t = h.decap_trace(&sk, &ct).unwrap();
        assert_eq!(t.k_t.as_slice(), get("k_t"), "{name} k_t");
        assert_eq!(t.k_pq.as_slice(), get("k_pq"), "{name} k_pq");
        assert_eq!(
            t.k_z.as_slice(),
            [get("k_t"), get("k_pq")].concat(),
            "{name} k_z"
        );
        assert_eq!(t.k_hybrid.as_slice(), get("ss"), "{name} ss");
        assert_eq!(
            [t.pk_t.clone(), t.pk_pq.clone()].concat(),
            pk,
            "{name} pk parts"
        );
        assert_eq!(
            [t.eph_pk.clone(), t.ct_pq.clone()].concat(),
            ct,
            "{name} ct parts"
        );
        assert_eq!(
            &t.fixed_info[..4],
            &u32::try_from(name.len()).unwrap().to_be_bytes()
        );

        // Encapsulation trace: the ciphertext it returns decapsulates to its key.
        let (ct2, t2) = h.encap_trace(&pk, &mut calc_core::OsRng).unwrap();
        assert_eq!(
            h.decap_trace(&sk, &ct2).unwrap().k_hybrid,
            t2.k_hybrid,
            "{name} encap trace"
        );
    }
}
