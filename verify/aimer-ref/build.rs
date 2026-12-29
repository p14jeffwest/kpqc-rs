//! Builds the AIMer C reference code (v3.0, commit 1453a7c, ADR-0024) for the six parameter sets,
//! in two forms: "c" (the main one, from which the baseline is made) and "alt" (another compiler
//! and optimisation level, for C-against-C differential tests).
//!
//! Environment variables
//! - `AIMER_REF_DIR`: the `Reference_Implementation` folder (default: the extracted zip
//!   `reference/build/aimer-v3/zip/Reference_Implementation` of the main checkout)
//! - `AIMER_REF_CC`, `AIMER_REF_CFLAGS`: compiler and extra flags of the "c" form
//! - `AIMER_REF_ALT_CC`, `AIMER_REF_ALT_CFLAGS`: the same for "alt" (default: clang -O1)
//!
//! Link options (sanitizers, gcov runtime) cannot be passed on from here; the calling script sets
//! them in `RUSTFLAGS` (`verify/scripts/aimer-c-check.sh`).

use std::env;
use std::path::PathBuf;

const REL: &str = "reference/build/aimer-v3/zip/Reference_Implementation";
pub const PARAMS: [&str; 6] = ["128f", "128s", "192f", "192s", "256f", "256s"];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let default_ref = || {
        // reference/ is gitignored and lives in the main checkout; a worktree finds it from there
        let mut p = manifest.join("../..");
        for _ in 0..7 {
            if p.join(REL).exists() {
                return p.join(REL);
            }
            p = p.join("..");
        }
        manifest.join("../..").join(REL)
    };
    let refdir = env::var_os("AIMER_REF_DIR").map(PathBuf::from).unwrap_or_else(default_ref);
    let csrc = manifest.join("csrc");
    for v in ["AIMER_REF_DIR", "AIMER_REF_CC", "AIMER_REF_CFLAGS", "AIMER_REF_ALT_CC", "AIMER_REF_ALT_CFLAGS"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    println!("cargo:rerun-if-changed={}", csrc.display());
    println!("cargo:rerun-if-changed={}", refdir.display());
    assert!(
        refdir.join("sign.c").exists(),
        "AIMer reference code not found: {} (set AIMER_REF_DIR; docs/aimer/3-test-design.md section 3)",
        refdir.display()
    );

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for alt in [false, true] {
        let (cc, flags) = if alt {
            (env::var("AIMER_REF_ALT_CC").unwrap_or_else(|_| "clang".into()), env::var("AIMER_REF_ALT_CFLAGS").unwrap_or_else(|_| "-O1".into()))
        } else {
            (env::var("AIMER_REF_CC").unwrap_or_default(), env::var("AIMER_REF_CFLAGS").unwrap_or_default())
        };
        for p in PARAMS {
            let mut b = cc::Build::new();
            b.warnings(false).cargo_warnings(false);
            if !cc.is_empty() {
                b.compiler(&cc);
            }
            b.flag("-std=c11");
            for x in flags.split_whitespace() {
                b.flag(x);
            }
            let tag = if alt { format!("alt_{p}") } else { p.to_string() };
            // One object folder per build so that gcov data (.gcda) do not collide.
            b.out_dir(out.join(&tag))
                .include(refdir.clone())
                .include(&csrc)
                .define("PARAMS", p)
                .define("SHIM_NS", format!("aimer_shim_{tag}_").as_str())
                .define("SHIM_ENTRY", format!("aimer_ref_call_{tag}").as_str())
                .file(csrc.join("shim_param.c"))
                .compile(&format!("aimer_ref_{tag}"));
        }
    }
}
