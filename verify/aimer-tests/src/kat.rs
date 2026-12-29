//! T1: official KAT (`KAT/aimer-*/PQCsignKAT_{48,72,96}.{req,rsp}` of the zip, ADR-0024).
//!
//! The six `.rsp` files are 22 MB, so the baseline keeps them in a short form:
//! - `kat/PQCsignKAT.req`: the official request file, unchanged (the same for all six sets).
//! - `kat/<set>.txt`: per count the bytes that the KAT generator draws from its DRBG
//!   (`PQCgenKAT_sign.c`: pt and iv, again if a key is refused, then rho), the SHA-256 of the
//!   signature, pk and sk. `gen` makes it from the official `.rsp` (SHA-256 locked in `gen.sh`)
//!   and checks that the C code gives every byte of the `.rsp`, signatures included.
//!
//! Checks per count: key generation (internal and with the drawn bytes), signing (internal, from
//! mu, with the drawn bytes), verification (internal and public), import of both keys. The
//! context is empty.

use crate::codec::W;
use crate::target::{call_guarded, CallError, Target};
use crate::{hex, sha256, unhex, Param};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct KatEntry {
    pub count: usize,
    pub msg: Vec<u8>,
    /// bytes drawn by key generation and signing
    pub drawn: Vec<u8>,
    pub sig_sha256: Vec<u8>,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
}

/// (count, seed, msg) of the request file
pub fn parse_req(text: &str) -> Vec<(usize, Vec<u8>, Vec<u8>)> {
    let mut v: Vec<(usize, Vec<u8>, Vec<u8>)> = Vec::new();
    for line in text.lines() {
        let Some((k, val)) = line.split_once(" =") else { continue };
        let val = val.trim();
        match k {
            "count" => v.push((val.parse().unwrap(), vec![], vec![])),
            "seed" => v.last_mut().unwrap().1 = unhex(val).unwrap(),
            "msg" => v.last_mut().unwrap().2 = unhex(val).unwrap(),
            _ => {}
        }
    }
    v
}

/// (count, pk, sk, sm) of a response file; sm = msg || signature
pub fn parse_rsp(text: &str) -> Vec<(usize, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut v: Vec<(usize, Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::new();
    for line in text.lines() {
        let Some((k, val)) = line.split_once(" = ") else { continue };
        let val = val.trim();
        match k {
            "count" => v.push((val.parse().unwrap(), vec![], vec![], vec![])),
            "pk" => v.last_mut().unwrap().1 = unhex(val).unwrap(),
            "sk" => v.last_mut().unwrap().2 = unhex(val).unwrap(),
            "sm" => v.last_mut().unwrap().3 = unhex(val).unwrap(),
            _ => {}
        }
    }
    v
}

pub fn req_path(dir: &Path) -> PathBuf {
    dir.join("PQCsignKAT.req")
}
pub fn short_path(dir: &Path, p: Param) -> PathBuf {
    dir.join(format!("{}.txt", p.full_name()))
}

pub fn render(e: &KatEntry) -> String {
    format!("{} {} {} {} {}\n", e.count, hex(&e.drawn), hex(&e.sig_sha256), hex(&e.pk), hex(&e.sk))
}

pub fn load(p: Param, dir: &Path) -> Result<Vec<KatEntry>, String> {
    let read = |f: PathBuf| std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()));
    let req = parse_req(&read(req_path(dir))?);
    let short = read(short_path(dir, p))?;
    let mut v = Vec::new();
    for (line, (count, _, msg)) in short.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).zip(&req) {
        let f: Vec<&str> = line.split(' ').collect();
        let e = KatEntry {
            count: f[0].parse().map_err(|_| "count")?,
            msg: msg.clone(),
            drawn: unhex(f[1]).ok_or("drawn")?,
            sig_sha256: unhex(f[2]).ok_or("sig")?,
            pk: unhex(f[3]).ok_or("pk")?,
            sk: unhex(f[4]).ok_or("sk")?,
        };
        if e.count != *count {
            return Err(format!("count {} of {} does not match the request file", e.count, p.name()));
        }
        v.push(e);
    }
    if v.len() != 100 || req.len() != 100 {
        return Err("the request file and the short form do not have the same 100 counts".into());
    }
    Ok(v)
}

#[derive(Default, Debug)]
pub struct KatReport {
    pub entries: usize,
    pub pass: usize,
    pub unsupported: usize,
    pub failures: Vec<String>,
}

pub fn check(t: &dyn Target, p: Param, dir: &Path) -> Result<KatReport, String> {
    check_first(t, p, dir, usize::MAX)
}

/// [`check`] for the first `n` counts only
pub fn check_first(t: &dyn Target, p: Param, dir: &Path, n: usize) -> Result<KatReport, String> {
    let mut entries = load(p, dir)?;
    entries.truncate(n);
    let pp = p.params();
    let b = pp.b;
    let mut r = KatReport { entries: entries.len(), ..Default::default() };
    let results = crate::par_map(&entries, |e| {
        let (mut fails, mut unsupported) = (Vec::new(), 0);
        let mut run = |f: &str, input: Vec<u8>| -> Option<Vec<u8>> {
            match call_guarded(t, p, f, &input) {
                Ok(o) => Some(o),
                Err(CallError::Unsupported) => {
                    unsupported += 1;
                    None
                }
                Err(x) => {
                    fails.push(format!("count {}: {f} {x:?}", e.count));
                    None
                }
            }
        };
        let mut checks: Vec<(&str, bool)> = Vec::new();
        let (rnd, kg) = (&e.drawn[e.drawn.len() - b..], &e.drawn[..e.drawn.len() - b]);
        let ct = &e.pk[b..];
        let both = [&e.pk[..], &e.sk].concat();
        if let Some(o) = run("keypair_internal", W::new().bytes(&e.sk[..b]).bytes(&e.sk[b..2 * b]).done()) {
            checks.push(("keypair_internal", o == [&[0u8][..], ct].concat()));
        }
        if let Some(o) = run("api_generate", W::new().var(kg).done()) {
            checks.push(("api_generate", o == W::new().u8(0).bytes(&both).u32(kg.len() as u32).done()));
        }
        let good_sig = |o: &[u8]| o.len() == 1 + pp.sig_bytes && o[0] == 0 && sha256(&o[1..]).to_vec() == e.sig_sha256;
        let mut sig = None;
        if let Some(o) = run("sign_internal", W::new().bytes(&e.sk).bytes(rnd).var(b"").var(&e.msg).done()) {
            checks.push(("sign_internal", good_sig(&o)));
            if good_sig(&o) {
                sig = Some(o[1..].to_vec());
            }
        }
        if let Some(mu) = run("mu", W::new().bytes(&e.pk).var(b"").var(&e.msg).done()) {
            if let Some(o) = run("sign_mu", W::new().bytes(&e.sk).bytes(rnd).bytes(mu.get(1..).unwrap_or(&[])).done()) {
                checks.push(("sign_mu", mu[0] == 0 && good_sig(&[&[0u8][..], &o].concat())));
            }
        }
        if let Some(o) = run("api_sign_rng", W::new().var(&e.sk).var(rnd).var(b"").var(&e.msg).done()) {
            let n = o.len();
            checks.push(("api_sign_rng", n == 5 + pp.sig_bytes && good_sig(&o[..n - 4]) && o[n - 4..] == (b as u32).to_le_bytes()));
        }
        match &sig {
            Some(s) => {
                if let Some(o) = run("verify_internal", W::new().bytes(&e.pk).var(b"").var(&e.msg).var(s).done()) {
                    checks.push(("verify_internal", o == [0]));
                }
                if let Some(o) = run("api_verify", W::new().var(&e.pk).var(b"").var(&e.msg).var(s).done()) {
                    checks.push(("api_verify", o == [0]));
                }
            }
            None => checks.push(("verify (no signature to verify)", false)),
        }
        if let Some(o) = run("sk_from_bytes", W::new().var(&e.sk).done()) {
            checks.push(("sk_from_bytes", o == [&[0u8][..], &e.pk].concat()));
        }
        if let Some(o) = run("vk_from_bytes", W::new().var(&e.pk).done()) {
            checks.push(("vk_from_bytes", o == [&[0u8][..], &e.pk].concat()));
        }
        fails.extend(checks.into_iter().filter(|c| !c.1).map(|c| format!("count {}: {} differs", e.count, c.0)));
        (fails, unsupported)
    });
    for (f, u) in results {
        // a function that every KAT needs but the target lacks is not a pass
        r.pass += (f.is_empty() && u == 0) as usize;
        r.unsupported += u;
        r.failures.extend(f);
    }
    Ok(r)
}

/// NIST CTR DRBG (AES-256, no derivation function) of `common/rng.c`
#[cfg(feature = "c-ref")]
pub struct Drbg {
    key: [u8; 32],
    v: u128,
}

#[cfg(feature = "c-ref")]
impl Drbg {
    pub fn new(seed: &[u8]) -> Drbg {
        let mut d = Drbg { key: [0; 32], v: 0 };
        d.update(seed.try_into().unwrap());
        d
    }
    fn block(&mut self) -> [u8; 16] {
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
        self.v = self.v.wrapping_add(1);
        let mut b = GenericArray::from(self.v.to_be_bytes());
        aes::Aes256::new(&GenericArray::from(self.key)).encrypt_block(&mut b);
        b.into()
    }
    fn update(&mut self, data: &[u8; 48]) {
        let t: Vec<u8> = (0..3).flat_map(|_| self.block()).zip(data).map(|(a, b)| a ^ b).collect();
        self.key.copy_from_slice(&t[..32]);
        self.v = u128::from_be_bytes(t[32..].try_into().unwrap());
    }
    pub fn draw(&mut self, n: usize) -> Vec<u8> {
        let out = (0..n.div_ceil(16)).flat_map(|_| self.block()).take(n).collect();
        self.update(&[0; 48]);
        out
    }
}
