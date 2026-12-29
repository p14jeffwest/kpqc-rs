//! Functions under test: the `hazmat` table of 2-conversion-design.md section 7, the public API
//! rules (sections 2.4, 2.5) and the C-only checks. Inputs are built in [`crate::inputs`].

use crate::Param;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// in the hazmat table: the implementation must expose it
    Hazmat,
    /// the public API (`SigningKey`, `VerifyingKey`, `Signature`, traits); no hazmat needed
    Public,
    /// not required (constants that the adapter can take from `ParameterSet`)
    Optional,
}

#[derive(Clone, Copy, Debug)]
pub struct FuncSpec {
    pub name: &'static str,
    /// where the expected result comes from in the C code
    pub c: &'static str,
    pub kind: Kind,
    /// does not depend on the parameter set: in 128f only
    pub common: bool,
    /// output, for the design document
    pub out: &'static str,
    /// T2 cases for the f sets and the s sets
    pub t2: (usize, usize),
}

impl FuncSpec {
    pub fn applies(&self, p: Param) -> bool {
        !self.common || p == Param::P128f
    }
    pub fn t2_cases(&self, p: Param) -> usize {
        if p.slow() { self.t2.1 } else { self.t2.0 }
    }
}

const fn f(name: &'static str, c: &'static str, kind: Kind, common: bool, out: &'static str, t2: (usize, usize)) -> FuncSpec {
    FuncSpec { name, c, kind, common, out, t2 }
}
use Kind::*;
const ALL: (usize, usize) = (1000, 1000);
/// one signing or verification per case
const SIGN: (usize, usize) = (100, 25);

pub const FUNCS: &[FuncSpec] = &[
    f("params", "params-aimer-*.h, aim3.h", Optional, false, "u32 x (9 + l + 1)", (1, 1)),
    // entry points
    f("keypair_internal", "crypto_sign_keypair_internal (aim3_nozeroinpsb)", Hazmat, false, "ret, ct", ALL),
    f("sign_internal", "crypto_sign_signature_internal", Hazmat, false, "ret, sig", SIGN),
    f("sign_mu", "crypto_sign_signature_internal, mu replaced", Hazmat, false, "sig", SIGN),
    f("verify_internal", "crypto_sign_verify_internal", Hazmat, false, "ret", SIGN),
    // hashes
    f("mu", "H0 in run_phase_1 (composite)", Hazmat, false, "ret, mu", ALL),
    f("h3", "H3 in run_phase_1 (composite)", Hazmat, false, "salt, root seeds (t)", ALL),
    f("expand_h1", "epsilons in run_phase_2_and_3 (composite)", Hazmat, false, "gf x (l+1)", ALL),
    f("expand_h2", "indices in phase 4 (composite)", Hazmat, false, "u8 x t", ALL),
    f("commit_and_expand_tape", "commit_and_expand_tape", Hazmat, false, "commit, tape", ALL),
    // field
    f("gf_mul", "gf_mul, gf_mul_add", Hazmat, false, "gf x 16", ALL),
    f("gf_sqr", "gf_sqr", Hazmat, false, "gf x 16", ALL),
    f("gf_inv", "gf_inv", Hazmat, false, "gf x 16", ALL),
    f("gf_from_bytes", "gf_from_bytes", Hazmat, false, "u64 words x 16", ALL),
    f("gf_to_bytes", "gf_to_bytes", Hazmat, false, "gf bytes x 16", ALL),
    f("mul64", "poly64_mul", Hazmat, true, "(hi, lo) u64 x 64", ALL),
    // matrices
    f("generate_linear", "aim3_generate_linear_public (= _secret transposed)", Hazmat, false, "2l matrices, l+1 vectors", ALL),
    f("mat_vec_mul", "gf_mat_vec_mul = gf_mat_vec_mul_rowpar (and _add)", Hazmat, false, "gf", ALL),
    f("transpose", "gf_mat_rowpar_layout", Hazmat, false, "matrix", ALL),
    f("parity64", "parity_64x64", Hazmat, true, "u64", ALL),
    // AIM3
    f("sbox", "inside aim3_sbox_outputs, aim3_nozeroinpsb (composite, checked)", Hazmat, false, "gf x 16", ALL),
    f("sbox_values", "aim3_sbox_outputs + inputs (composite)", Hazmat, false, "x (l+1), y (l+1)", ALL),
    f("mpc", "aim3_mpc (both matrix forms)", Hazmat, false, "x, z, b shares (l+1 each)", ALL),
    // seed tree
    f("expand_leaves", "expand_tree", Hazmat, false, "N seeds", ALL),
    f("open_path", "expand_tree + reveal_all_but", Hazmat, false, "log N seeds, hidden seed", ALL),
    f("reconstruct_leaves", "reconstruct_tree", Hazmat, false, "N seeds (hidden = 0)", ALL),
    // signing phases
    f("phase1", "run_phase_1, salt/seeds/mu replaced", Hazmat, false, "h1, deltas (t)", SIGN),
    f("phase2", "run_phase_2_and_3, salt/seeds/h1 replaced", Hazmat, false, "h2", SIGN),
    // public API rules (composite of C functions)
    f("api_generate", "crypto_sign_keypair + RNG failure", Public, false, "ret, vk, sk, u32 drawn", ALL),
    f("api_sign_rng", "key check + crypto_sign_signature", Public, false, "ret, sig, u32 drawn", SIGN),
    f("api_sign_det", "key check + signing with rho = 0", Public, false, "ret, sig", SIGN),
    f("api_sign_parts", "api_sign_det of the joined message", Public, false, "ret, sig", SIGN),
    f("api_verify", "length checks + crypto_sign_verify", Public, false, "ret", SIGN),
    f("api_verify_parts", "api_verify of the joined message", Public, false, "ret", SIGN),
    f("sk_from_bytes", "key check: ct again, zero S-box input", Public, false, "ret, vk", ALL),
    f("vk_from_bytes", "length check", Public, false, "ret, vk", ALL),
];

pub fn find(name: &str) -> &'static FuncSpec {
    FUNCS.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("unknown function {name}"))
}
