# smaug-t

Pure Rust implementation of **SMAUG-T**, a lattice-based key encapsulation mechanism (KEM) from the Korean Post-Quantum Cryptography (KpqC) competition.

> **This implementation has not been audited.** It has not been reviewed by a third party. Use it at your own risk.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`kem`](https://crates.io/crates/kem) 0.3 traits
- Byte-identical to the official Known-Answer Tests and to the C reference implementation v1.2.1
- Secrets are wiped with [`zeroize`](https://crates.io/crates/zeroize)
- Parameter sets: `SmaugT1`, `SmaugT3`, `SmaugT5` and `SmaugTiMER`

## Example

```rust
use smaug_t::{Decapsulate, Encapsulate, Kem, SmaugT3};

fn exchange<R: rand_core::CryptoRng>(rng: &mut R) {
    // Receiver: generate a key pair and publish the encapsulation key.
    let (dk, ek) = SmaugT3::generate_keypair_from_rng(rng);

    // Sender: encapsulate a fresh shared key to the encapsulation key.
    let (ct, k_send) = ek.encapsulate_with_rng(rng);

    // Receiver: recover the same shared key from the ciphertext.
    let k_recv = dk.decapsulate(&ct);
    assert_eq!(k_send, k_recv);
}
```

Decapsulation never fails. An invalid ciphertext yields a pseudorandom key (implicit rejection).

The decapsulation key is created from a 64-byte seed (`KeyInit`). The expanded key format of the C reference and the KAT files is available through `DecapsulationKey::from_expanded_bytes` and `to_expanded_bytes`.

## How it was verified

The port follows a staged C-to-Rust conversion method. Building and checking were done in separate sessions. Results for this release:

| Check | Result |
|---|---|
| Official KAT, all four parameter sets | 400 / 400 |
| Function-level comparison with C (fixed and boundary inputs) | 301,847 cases, 0 differences |
| Random differential testing against C | 69,471,000 cases, 0 differences |
| Coverage-guided fuzzing against C | 4 targets x 1 h, 0 crashes |
| Mutation score (`cargo-mutants`) | 98.0% |
| Run time vs. C reference (`gcc -O3`) | 0.89x to 1.05x |
| Stack | 16 KiB or less per operation |

These results say that no difference was found at this testing strength. They do not prove equivalence.

## Constant time

Secret-dependent comparisons and selections use [`ctutils`](https://crates.io/crates/ctutils). Value barriers use `core::hint::black_box`, which is best effort only. Constant-time behaviour of the compiled binaries has not yet been checked with dedicated tools. That work is in progress.

The compiler may keep copies of secrets in registers or on the stack, and `zeroize` cannot clear them.

## `hazmat` feature

The `hazmat` feature exposes deterministic and internal functions for known-answer and function-level tests. It has no semver guarantees. Do not enable it in production code.

## Minimum supported Rust version

Rust 1.87.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the SMAUG-T reference implementation, which is MIT licensed. See [NOTICE](NOTICE).
