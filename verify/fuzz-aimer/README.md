# AIMer fuzzing (T6, T7)

cargo-fuzz targets that give the same input to the C reference code (v3.0, 1453a7c) and to
`crates/aimer-sig` and compare the outputs (`aimer-tests/src/fuzzing.rs`). A difference, a panic
of Rust or a sanitizer report is a crash. Overflow checks and debug assertions are on. Results:
`docs/aimer/5-verification-certificate.md`.

| Target | What it calls (catalog names) |
|---|---|
| `keygen` | `api_generate` (`SigningKey::try_generate`) with replayed and with too few bytes, `keypair_internal`, import of the key, a signature with it |
| `sign` | `api_sign_rng`, `api_sign_det`, `api_sign_parts`, `api_verify`, `api_verify_parts`. Keys of a fixed pool, also with changed bytes; contexts over 255 bytes; an RNG that fails; the message cut at fuzzed places |
| `verify` | `verify_internal`, `api_verify`, `api_verify_parts`. Signatures with changed bytes anywhere or in one part (head, sibling seeds, hidden commitment, delta, hidden alpha), cut or longer, raw bytes; changed keys, contexts, messages |
| `decode` | `sk_from_bytes`, `vk_from_bytes` on changed and raw bytes; `open_path`, `expand_leaves`, `reconstruct_leaves` round trips |
| `arith` | the other functions of the catalog, starting from T2 cases. C refuses malformed inputs |

The f sets are chosen three times as often as the s sets, whose signatures are slow.

## Run (Linux, nightly, cargo-fuzz 0.13)

```bash
cd verify/fuzz-aimer
cargo +nightly fuzz build --fuzz-dir .
cargo +nightly fuzz run --fuzz-dir . verify -- -max_total_time=86400 -max_len=4096 \
    -print_funcs=0 -print_final_stats=1 -artifact_prefix=artifacts/verify/
```

- `--fuzz-dir .` is needed: without it cargo-fuzz picks `verify/fuzz` (SMAUG-T).
- The targets are independent: one process each.
- `corpus/<target>` is the minimized corpus of the 24-hour run (`<target> -merge=1`, same coverage).
  Give it as the corpus directory to start from it.
- A crash leaves its input in `artifacts/<target>/`; `cargo +nightly fuzz run --fuzz-dir . <target>
  <file>` reproduces it.
