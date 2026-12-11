//! Builds the NTRU+ C reference code (main 0c64867, ADR-0014) for the three parameter sets.
//!
//! Environment variables
//! - `NTRUP_REF_DIR`: the `Reference_Implementation` folder
//!   (default: `reference/ntru-plus/git-main/Reference_Implementation` of the main checkout)
//! - `NTRUP_REF_CC`: C compiler (default: the cc crate's choice)
//! - `NTRUP_REF_CFLAGS`: extra flags (space separated), e.g. `-O1 -g -fsanitize=address,undefined`
//!
//! Link options (sanitizers, gcov runtime) cannot be passed on from here, so the calling script
//! sets them in `RUSTFLAGS` (`verify/scripts/ntru-plus-c-check.sh`).

use std::env;
use std::path::PathBuf;

const PARAMS: [&str; 3] = ["768", "864", "1152"];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("../..");
    let default_ref = || {
        // reference/ is gitignored and lives in the main checkout; a worktree finds it from there
        let local = root.join("reference/ntru-plus/git-main/Reference_Implementation");
        if local.exists() {
            return local;
        }
        let mut p = root.clone();
        for _ in 0..6 {
            p = p.join("..");
            let c = p.join("reference/ntru-plus/git-main/Reference_Implementation");
            if c.exists() {
                return c;
            }
        }
        local
    };
    let refdir = env::var_os("NTRUP_REF_DIR").map(PathBuf::from).unwrap_or_else(default_ref);
    let csrc = manifest.join("csrc");

    for v in ["NTRUP_REF_DIR", "NTRUP_REF_CC", "NTRUP_REF_CFLAGS"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    println!("cargo:rerun-if-changed={}", csrc.display());
    println!("cargo:rerun-if-changed={}", refdir.display());

    assert!(
        refdir.join("NTRU+768/kem.c").exists(),
        "NTRU+ reference code not found: {} (run verify/scripts/ntru-plus-fetch-ref.sh or set NTRUP_REF_DIR; docs/project/references.md)",
        refdir.display()
    );

    let base = || {
        let mut b = cc::Build::new();
        b.warnings(false).cargo_warnings(false);
        if let Ok(c) = env::var("NTRUP_REF_CC") {
            b.compiler(c);
        }
        if !b.get_compiler().is_like_msvc() {
            b.flag("-std=c11");
        }
        if let Ok(f) = env::var("NTRUP_REF_CFLAGS") {
            for x in f.split_whitespace() {
                b.flag(x);
            }
        }
        b
    };

    // One object folder per parameter set so that gcov data (.gcda) do not collide.
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for p in PARAMS {
        let dir = refdir.join(format!("NTRU+{p}"));
        base()
            .out_dir(out.join(p))
            .include(&dir)
            .include(&csrc)
            .define("NTRUP_P", p)
            .file(csrc.join("shim_param.c"))
            .compile(&format!("ntrup_ref_{p}"));
    }

    // Parameter independent: fips202 (identical in the three folders), randombytes injection,
    // KAT DRBG (kat/rng.c, kat/aes.c of the distribution).
    let d768 = refdir.join("NTRU+768");
    base()
        .include(&d768)
        .include(d768.join("kat"))
        .include(&csrc)
        .file(d768.join("fips202/fips202.c"))
        .file(d768.join("kat/rng.c"))
        .file(d768.join("kat/aes.c"))
        .file(csrc.join("shim_common.c"))
        .compile("ntrup_ref_common");
}
