# kpqc-rs

Pure-Rust implementations of the KpqC (Korean Post-Quantum Cryptography) algorithms: SMAUG-T, NTRU+, HAETAE and AIMer.

> **Status:** `smaug-t` 0.2, `ntru-plus` 0.1, `haetae-sig` 0.1 and `aimer-sig` 0.1 are released on crates.io. The [PQC calculator](apps) 0.1 is on GitHub.

## Goals

- `no_std`, no allocation, no `unsafe`
- Compatible with the RustCrypto `kem` and `signature` traits
- Byte-identical to the official Known-Answer Tests and to the C reference implementations
- Constant-time behaviour checked on the compiled binaries, not only in the source
- Secrets wiped from memory with `zeroize`

## Crates

| Algorithm | Kind | Crate | Status |
|---|---|---|---|
| SMAUG-T | KEM | [`smaug-t`](crates/smaug-t) | 0.1 |
| NTRU+ | KEM | [`ntru-plus`](crates/ntru-plus) | 0.1 |
| HAETAE | signature | [`haetae-sig`](crates/haetae-sig) | 0.1 |
| AIMer | signature | [`aimer-sig`](crates/aimer-sig) | 0.1 |

### SMAUG-T verification after release

After 0.1.0 was published, the four fuzz targets in [`verify/fuzz`](verify/fuzz) ran for 24 hours each against the C reference (246,298,869 runs in total). There were no crashes, timeouts, out-of-memory errors or leaks. Details: [conversion certificate](docs/smaug-t/5-conversion-certificate.md), [release record](docs/smaug-t/6-release-record.md).

## PQC calculator

[`apps/`](apps) has a calculator built on these crates: a desktop program and a command-line
tool for testing and learning. It covers the four KpqC algorithms and ML-KEM, the hybrid KEM
example of the KCMVP implementation guide (P-256 with a PQC KEM), and checks against the
official KAT files. Windows builds are on the [Releases](https://github.com/p14jeffwest/kpqc-rs/releases)
page; details are in [apps/README.md](apps/README.md).

![PQC calculator, hybrid KEM](docs/calc/img/gui-hybrid.png)

## Security notes

These crates have not been independently audited or validated (KCMVP, CMVP). Each crate's README describes how it was checked and what the checks do not cover. Get a review before using them in production.

## Related work

A native Rust implementation of all four KpqC algorithms was published earlier by a team at Hansung University:

- *An Optimized Native Rust Implementation of the KpqC Algorithms*, IACR ePrint 2026/1420
- *Deploying Native-Rust KpqC: Pluggable Post-Quantum KEMs and Signatures across TLS, Space Links, and the OQS Ecosystem*, IACR ePrint 2026/2342
- Code: https://github.com/yulim4hyoung/kpqc-rust

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Each crate is a port of an upstream reference implementation; its `NOTICE` file carries the upstream license.
