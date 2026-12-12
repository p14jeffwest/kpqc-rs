# NTRU+ fuzzing (T6/T7)

cargo-fuzz targets that feed the same input to the C reference (main `0c64867`) and the Rust crate
`crates/ntru-plus` and compare the outputs (`ntru-plus-tests/src/fuzzing.rs`). A difference or a
panic on either side is a crash. Design: `docs/ntru-plus/3-test-design.md` T6/T7; results:
`docs/ntru-plus/5-conversion-certificate.md` section 4.

| Target | What it calls (catalog names, compared with C) |
|---|---|
| `kem_dec` | `kem_dec_api` (`from_expanded_bytes` + `TryDecapsulate`) and `kem_dec` (`hazmat::decapsulate_c`). Valid key from a seed or raw key bytes; ciphertext raw or a real one XORed with input bytes |
| `kem_enc` | `ek_from_bytes`, `kem_enc_derand`, `kem_enc_rng`. Valid public key from a seed or raw bytes |
| `keygen` | `kem_keypair_seed` (`KeyInit`), `kem_keypair_derand`, `kem_keypair_rng` (`Generate`) |
| `unpack` | `poly_frombytes` / `poly_tobytes` round trip, `ek_from_bytes`, `dk_from_expanded` (raw, or a valid key XORed with input bytes) |

The first input byte picks the parameter set (768, 864, 1152), the second a variant.

## Run on a plain checkout (Linux, nightly)

```bash
rustup toolchain install nightly && cargo install cargo-fuzz      # cargo-fuzz 0.13.2 was used
bash verify/scripts/ntru-plus-fetch-ref.sh    # C reference into reference/ (gitignored), hash-checked
cd verify/fuzz-ntru-plus
cargo +nightly fuzz build --fuzz-dir .
# one target; corpus/<target> is the minimized 1-hour corpus (ADR-0017 V-3). Copy it first if
# the run should not write into the checkout.
cargo +nightly fuzz run --fuzz-dir . kem_dec corpus/kem_dec -- \
    -max_total_time=86400 -print_funcs=0 -print_final_stats=1 -artifact_prefix=artifacts/kem_dec/
```

- `--fuzz-dir .` is needed: without it cargo-fuzz picks `verify/fuzz` (SMAUG-T), which needs the
  SMAUG-T C code.
- External files: only the C reference code (the script above fetches it from
  github.com/ntruplus/ntruplus and checks it against `baseline/ntru-plus/ref-sources.sha256`). It can
  also live elsewhere: `export NTRUP_REF_DIR=<dir>/Reference_Implementation`.
- The four targets are independent; one process each (about 450 MB RSS each).
- Report per target: `stat::number_of_executed_units`, `stat::average_exec_per_sec`,
  `stat::peak_rss_mb`, whether `artifacts/<target>/` is empty, the toolchain versions
  (`rustc +nightly --version`, `cargo fuzz --version`, `cc --version`), and the commit.
- A crash leaves its input in `artifacts/<target>/`; `cargo +nightly fuzz run --fuzz-dir . <target>
  <file>` reproduces it.
