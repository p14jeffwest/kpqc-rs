# kpqc-rs

Pure-Rust implementations of the KpqC (Korean Post-Quantum Cryptography) algorithms: SMAUG-T, NTRU+, HAETAE and AIMer.

> **Status:** `smaug-t` 0.1 is released. The other algorithms are in progress.
>
> **This implementation has not been audited.** Do not use it to protect real data.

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
| NTRU+ | KEM | `ntru-plus` | planned |
| HAETAE | signature | TBD | planned |
| AIMer | signature | TBD | planned |

## Related work

A native Rust implementation of all four KpqC algorithms was published earlier by a team at Hansung University:

- *An Optimized Native Rust Implementation of the KpqC Algorithms*, IACR ePrint 2026/1420
- *Deploying Native-Rust KpqC: Pluggable Post-Quantum KEMs and Signatures across TLS, Space Links, and the OQS Ecosystem*, IACR ePrint 2026/2342
- Code: https://github.com/yulim4hyoung/kpqc-rust

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Each crate is a port of an upstream reference implementation; its `NOTICE` file carries the upstream license.
