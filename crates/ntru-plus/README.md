# ntru-plus

Pure Rust implementation of **NTRU+**, a lattice-based key encapsulation mechanism (KEM) from the Korean Post-Quantum Cryptography (KpqC) competition.

> **This implementation has not been audited.** It has not been reviewed by a third party. Use it at your own risk.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`kem`](https://crates.io/crates/kem) 0.3 traits
- Byte-identical to the official Known-Answer Tests and to the C reference implementation (`ntruplus/ntruplus` commit `0c64867`, specification revised 2026-07-10)
- Secrets are wiped with [`zeroize`](https://crates.io/crates/zeroize)
- Parameter sets: `NtruPlus768`, `NtruPlus864` and `NtruPlus1152`

## Example

```rust
use ntru_plus::{Encapsulate, Kem, NtruPlus768, TryDecapsulate};

fn exchange<R: rand_core::CryptoRng>(rng: &mut R) {
    // Receiver: generate a key pair and publish the encapsulation key.
    let (dk, ek) = NtruPlus768::generate_keypair_from_rng(rng);

    // Sender: encapsulate a fresh shared key to the encapsulation key.
    let (ct, k_send) = ek.encapsulate_with_rng(rng);

    // Receiver: recover the same shared key from the ciphertext.
    let k_recv = dk.try_decapsulate(&ct).expect("valid ciphertext");
    assert_eq!(k_send, k_recv);
}
```

Decapsulation uses **explicit rejection**, as the specification does: an invalid ciphertext gives `Err(DecapsulationError)`. The check runs in constant time, and the result is chosen only at the end.

Encapsulation keys are checked when they are loaded (`TryKeyInit`): a non-canonical encoding (a 12-bit coefficient `>= q`) is rejected with `InvalidKey`.

## Keys and seeds

The decapsulation key is created from a 64-byte seed `coins_f || coins_g` (`KeyInit`) and exports it (`KeyExport`).

- `Generate` draws 32 bytes for `f` until `f` is invertible, then 32 bytes for `g` until `g` is invertible, exactly as the C reference does. The accepted draws are the seed. This order is part of the semver contract: a NIST CTR_DRBG passed as the RNG reproduces the official KAT.
- `KeyInit` never fails. If a seed half gives a polynomial that is not invertible, it is replaced by the first 32 bytes of `SHAKE256(0xFF || coins)` until the polynomial is invertible. **This rule is specific to this crate.** It changes the result only for seeds that the C reference rejects; seeds made by `Generate` never take this path.

The secret key format of the C reference and the KAT files (`Encode(f) || Encode(h^-1) || F(pk)`) is `ExpandedDecapsulationKey` (`from_expanded_bytes`, `to_expanded_bytes`). That format does not contain the public key, so loading it computes `h` from `h^-1` and checks it against the stored hash `F(pk)`.

## How it was verified

The port follows a staged C-to-Rust conversion method. Building and checking were done in separate sessions. Results for this release:

| Check | Result |
|---|---|
| Official KAT, all three parameter sets | 300 / 300 |
| Function-level comparison with C (fixed and boundary inputs) | 157,676 cases, 0 differences |
| Random differential testing against C | 86,243,756 cases, 0 differences |
| Coverage-guided fuzzing against C | 4 targets x 24 h (136,806,886 runs), 0 crashes |
| Mutation score (`cargo-mutants`) | 97.9% |
| Run time vs. C reference (`gcc -O3`) | 0.78x to 1.05x |
| Stack (default release profile) | 32 KiB or less per operation |

These results say that no difference was found at this testing strength. They do not prove equivalence.

## Constant time

Secret-dependent comparisons use [`ctutils`](https://crates.io/crates/ctutils). Masks go through value barriers that use `core::hint::black_box`, which is best effort only. Constant-time behaviour of the compiled binaries has not yet been checked with dedicated tools. That work is in progress.

Key generation repeats until `f` and `g` are invertible. The number of rounds depends on the random coins but not on the accepted key, as in the C reference.

The compiler may keep copies of secrets in registers or on the stack, and `zeroize` cannot clear them.

## Stack use

Measured on x86_64: with the default release profile every public operation uses at most 32 KiB of stack; NTRU+1152 key generation needs up to 40 KiB in size-optimized builds (`opt-level` `s`, `z` or `1`).

## Features

- `getrandom`: system RNG through the `kem` traits (`generate_keypair`, `encapsulate`). Off by default.
- `hazmat`: deterministic and internal functions for known-answer and function-level tests. No semver guarantees. Do not enable it in production code.

## Minimum supported Rust version

Rust 1.87.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the NTRU+ reference implementation, which is MIT licensed. See [NOTICE](./NOTICE).
