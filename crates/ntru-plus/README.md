# ntru-plus

Pure Rust implementation of **NTRU+**, a lattice-based key encapsulation mechanism (KEM) from the Korean Post-Quantum Cryptography (KpqC) competition.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`kem`](https://crates.io/crates/kem) 0.3 traits
- Byte-identical to the official Known-Answer Tests and to the C reference implementation (`ntruplus/ntruplus` commit `0c64867`, specification revised 2026-07-10)
- Constant-time behaviour checked on the **compiled code**, not only in the source ([details](#constant-time))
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

## Security

**Audit status.** This crate has not been independently audited. The sections below describe how it was checked and what the checks do not cover. Get a review before using it in production.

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

Secret-dependent comparisons use [`ctutils`](https://crates.io/crates/ctutils). Masks go through value barriers that use `core::hint::black_box`, which is best effort only.

### Checks on the compiled code

Compilers can turn branch-free source code into secret-dependent branches, so the compiled code was checked as well. Version 0.1.0 was tested; 0.1.1 and 0.1.2 change only this README.

- **Method:** secret inputs are marked as undefined, and Valgrind memcheck reports every branch and every memory address that depends on them. Key generation, encapsulation and decapsulation were run for all parameter sets.
- **Compilers:** rustc 1.87.0, 1.100.0 and 1.102.0-nightly, each with `opt-level` 0, 1, 2, 3, `s`, `z`, and 3 with fat LTO (21 builds per target).
- **Targets:** x86_64, x86_64-v3 (AVX2) and aarch64 (Cortex-A72, in a virtual machine).
- **Division instructions:** the machine code for these targets and for thumbv7em (Cortex-M4) was searched for divisions, whose timing can depend on the operands. No division in the crate code has a secret operand.
- **Test of the method:** deliberate leaks were added in every build, and all of them were found.

**Result: in 567 combinations of parameter set, operation, build and target, no secret-dependent branch or memory address was found**, except for two places that are public by design: the number of key generation rounds (see below), and whether decapsulation returns `Ok` or `Err`.

The running time of decapsulation was also measured with valid and random ciphertexts (rustc 1.100.0, `opt-level` 2). On two x86_64 machines (Intel and AMD) the statistical test (dudect) found no difference, and on a Cortex-M4 board (nRF52840) the cycle counts were identical.

This is evidence for these compilers and options, not a proof. Power analysis, electromagnetic emission and speculative execution were not examined.

Key generation repeats until `f` and `g` are invertible. The number of rounds depends on the random coins but not on the accepted key, as in the C reference.

The compiler may keep copies of secrets in registers or on the stack, and `zeroize` cannot clear them.

## Stack use

Measured on x86_64: with the default release profile every public operation uses at most 32 KiB of stack; NTRU+1152 key generation needs up to 40 KiB in size-optimized builds (`opt-level` `s`, `z` or `1`).

## Features

- `getrandom`: system RNG through the `kem` traits (`generate_keypair`, `encapsulate`). Off by default.
- `hazmat`: deterministic and internal functions for known-answer and function-level tests. No semver guarantees. Do not enable it in production code.

## Minimum supported Rust version

Rust 1.87.

## Related crates

This crate is part of [kpqc-rs](https://github.com/p14jeffwest/kpqc-rs), pure Rust implementations of the four KpqC algorithms. All four are built and checked the same way.

| Crate | Algorithm | Type |
|---|---|---|
| [`smaug-t`](https://crates.io/crates/smaug-t) | SMAUG-T | KEM |
| `ntru-plus` (this crate) | NTRU+ | KEM |
| [`haetae-sig`](https://crates.io/crates/haetae-sig) | HAETAE | Signature |
| [`aimer-sig`](https://crates.io/crates/aimer-sig) | AIMer | Signature |

The repository also has a [PQC calculator](https://github.com/p14jeffwest/kpqc-rs/tree/main/apps) (desktop and command line) for trying all four.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the NTRU+ reference implementation, which is MIT licensed. See [NOTICE](./NOTICE).
