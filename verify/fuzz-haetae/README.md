# HAETAE fuzzing (T6, T7)

cargo-fuzz targets that give the same input to the C reference code (1.2.1) and to
`crates/haetae-sig` and compare the outputs (`haetae-tests/src/fuzzing.rs`). A difference, a panic
of Rust or a sanitizer report is a crash. Overflow checks and debug assertions are on. Results:
`docs/haetae/5-conversion-certificate.md`.

| Target | What it calls (catalog names) |
|---|---|
| `keygen` | `api_generate` (`SigningKey::try_generate`), `keypair_internal`, import of the key, a signature with it |
| `sign` | `api_sign_rng`, `api_sign_det`, `api_verify`. Keys of a fixed pool, also with a changed `K`; contexts over 255 bytes; an RNG that fails |
| `verify` | `verify_internal`, `api_verify`. Signatures with changed bytes, signatures packed again from changed parts, raw bytes; changed keys, contexts, messages |
| `decode` | `decode_h`, `decode_hb_z1`, `unpack_sig` with round trips, `vk_from_bytes`, `sk_from_expanded`, `unpack_vk`, `unpack_sk` |
| `arith` | all other functions of the catalog, starting from T2 cases. C refuses inputs outside its domain (ADR-0023 D-1) |

## Run (Linux, nightly, cargo-fuzz 0.13.2)

```bash
export HAETAE_REF_DIR=<HAETAE-1.2.1>/reference_implementation   # if it is not in the main checkout
cd verify/fuzz-haetae
cargo +nightly fuzz build --fuzz-dir .
cargo +nightly fuzz run --fuzz-dir . verify -- -max_total_time=86400 -max_len=4096 \
    -print_funcs=0 -print_final_stats=1 -artifact_prefix=artifacts/verify/
```

- `--fuzz-dir .` is needed: without it cargo-fuzz picks `verify/fuzz` (SMAUG-T).
- The targets are independent: one process each, about 100 to 450 MB.
- A crash leaves its input in `artifacts/<target>/`; `cargo +nightly fuzz run --fuzz-dir . <target>
  <file>` reproduces it.
- `corpus/<target>` is the minimized corpus of the 24-hour run (`<target> -merge=1`, same `cov` and
  `ft`). Start from a copy if the run should not write into the checkout.
