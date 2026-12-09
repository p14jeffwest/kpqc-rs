//! SMAUG-T v1.2.1 C 참조 코드를 4개 모드로 빌드한다.
//!
//! 환경 변수
//! - `SMAUGT_REF_DIR`: `reference_implementation` 폴더 (기본: 저장소의 `reference/smaug-t/v1.2.1/...`)
//! - `SMAUGT_KPQC_DIR`: `KpqClean_ver2/common` (KAT DRBG, 기본: 저장소의 `reference/KpqClean_ver2/common`)
//! - `SMAUGT_REF_CC`: C 컴파일러 (기본: cc 크레이트의 선택)
//! - `SMAUGT_REF_CFLAGS`: 덧붙일 플래그 (공백 구분). 예: `-O1 -g -fsanitize=address,undefined`
//!
//! 링크 옵션(새니타이저, gcov 런타임)은 이 크레이트의 build.rs가 다른 크레이트에 넘길 수 없으므로
//! 부르는 쪽 스크립트가 `RUSTFLAGS`로 준다 (`verify/scripts/`).

use std::env;
use std::path::PathBuf;

const MODES: [(&str, &str); 4] = [
    ("mode1", "SMAUGT_MODE1"),
    ("mode3", "SMAUGT_MODE3"),
    ("mode5", "SMAUGT_MODE5"),
    ("modet", "SMAUGT_MODET"),
];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("../..");
    let refdir = env::var_os("SMAUGT_REF_DIR").map(PathBuf::from).unwrap_or_else(|| {
        root.join("reference/smaug-t/v1.2.1/SMAUG-T-1.2.1/reference_implementation")
    });
    let kpqc = env::var_os("SMAUGT_KPQC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("reference/KpqClean_ver2/common"));
    let csrc = manifest.join("csrc");

    for v in ["SMAUGT_REF_DIR", "SMAUGT_KPQC_DIR", "SMAUGT_REF_CC", "SMAUGT_REF_CFLAGS"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    println!("cargo:rerun-if-changed={}", csrc.display());
    println!("cargo:rerun-if-changed={}", refdir.join("src").display());
    println!("cargo:rerun-if-changed={}", refdir.join("include").display());

    assert!(
        refdir.join("src/kem.c").exists(),
        "SMAUG-T 참조 코드가 없다: {} (docs/project/references.md 참고, SMAUGT_REF_DIR로 지정 가능)",
        refdir.display()
    );

    let base = || {
        let mut b = cc::Build::new();
        b.warnings(false).cargo_warnings(false);
        if let Ok(c) = env::var("SMAUGT_REF_CC") {
            b.compiler(c);
        }
        if !b.get_compiler().is_like_msvc() {
            b.flag("-std=c11");
        }
        if let Ok(f) = env::var("SMAUGT_REF_CFLAGS") {
            for x in f.split_whitespace() {
                b.flag(x);
            }
        }
        b
    };

    // 모드마다 목적 파일 폴더를 나눈다. 같은 이름(shim_mode.o)을 쓰면 gcov 자료(.gcda)가 겹친다.
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for (name, def) in MODES {
        base()
            .out_dir(out.join(name))
            .include(refdir.join("include"))
            .include(refdir.join("src"))
            .include(&csrc)
            .define("SMAUGT_CONFIG_MODE", def)
            .file(csrc.join("shim_mode.c"))
            .file(csrc.join("shim_inject_hwt.c"))
            .file(csrc.join("shim_inject_s.c"))
            .compile(&format!("smaugt_ref_{name}"));
    }

    // 모드와 무관: fips202 (원본 그대로), randombytes 주입
    base()
        .include(refdir.join("include"))
        .include(&csrc)
        .file(refdir.join("src/fips202.c"))
        .file(csrc.join("shim_common.c"))
        .compile("smaugt_ref_common");

    // KAT DRBG (baseline 생성용). KpqClean의 헤더가 원본 헤더와 섞이지 않게 따로 빌드한다.
    base()
        .include(&kpqc)
        .file(kpqc.join("rng.c"))
        .file(kpqc.join("aes.c"))
        .file(csrc.join("shim_kat.c"))
        .compile("smaugt_ref_katdrbg");
}
