//! Builds the HAETAE C reference code (1.2.1, ADR-0019) for the three modes, in two forms:
//! the normal one, and "w32" with the code paths of 32-bit targets (limb CDT, no `__int128`).
//!
//! Environment variables
//! - `HAETAE_REF_DIR`: the `reference_implementation` folder
//!   (default: `reference/haetae/v1.2.1/HAETAE-1.2.1/reference_implementation` of the main checkout)
//! - `HAETAE_REF_CC`: C compiler (default: the cc crate's choice)
//! - `HAETAE_REF_CFLAGS`: extra flags (space separated), e.g. `-O1 -g -fsanitize=address,undefined`
//!
//! Link options (sanitizers, gcov runtime) cannot be passed on from here, so the calling script
//! sets them in `RUSTFLAGS` (`verify/scripts/haetae-c-check.sh`).

use std::env;
use std::path::PathBuf;

const REL: &str = "reference/haetae/v1.2.1/HAETAE-1.2.1/reference_implementation";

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
    let refdir = env::var_os("HAETAE_REF_DIR").map(PathBuf::from).unwrap_or_else(default_ref);
    let csrc = manifest.join("csrc");

    for v in ["HAETAE_REF_DIR", "HAETAE_REF_CC", "HAETAE_REF_CFLAGS"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    println!("cargo:rerun-if-changed={}", csrc.display());
    println!("cargo:rerun-if-changed={}", refdir.display());
    assert!(
        refdir.join("src/sign.c").exists(),
        "HAETAE reference code not found: {} (set HAETAE_REF_DIR; docs/project/references.md)",
        refdir.display()
    );

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for mode in ["2", "3", "5"] {
        for w32 in [false, true] {
            let mut b = cc::Build::new();
            b.warnings(false).cargo_warnings(false);
            if let Ok(c) = env::var("HAETAE_REF_CC") {
                b.compiler(c);
            }
            b.flag("-std=c11");
            if let Ok(f) = env::var("HAETAE_REF_CFLAGS") {
                for x in f.split_whitespace() {
                    b.flag(x);
                }
            }
            let tag = if w32 { format!("{mode}w32") } else { mode.to_string() };
            if w32 {
                b.flag("-U__SIZEOF_INT128__").define("HAETAE_CDT_WORD32", None);
                b.define("HAETAE_CONFIG_NAMESPACE_PREFIX", "haetae32_");
            }
            // One object folder per build so that gcov data (.gcda) do not collide.
            b.out_dir(out.join(&tag))
                .include(refdir.join("include"))
                .include(refdir.join("src"))
                .include(&csrc)
                .define("HAETAE_CONFIG_MODE", format!("HAETAE_MODE{mode}").as_str())
                .define("SHIM_ENTRY", format!("haetae_ref_call_{tag}").as_str())
                .file(csrc.join("shim_mode.c"))
                .compile(&format!("haetae_ref_{tag}"));
        }
    }
}
