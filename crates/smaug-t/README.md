# smaug-t

Pure Rust implementation of **SMAUG-T**, a lattice-based key encapsulation mechanism (KEM) from the Korean Post-Quantum Cryptography (KpqC) competition.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`kem`](https://crates.io/crates/kem) 0.3 traits
- Byte-identical to the official Known-Answer Tests and to the C reference implementation v1.2.1
- Constant-time behaviour checked on the **compiled code**, not only in the source ([details](#constant-time))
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

With the `getrandom` feature, the system RNG can be used directly:

```rust,ignore
let (dk, ek) = SmaugT3::generate_keypair();
let (ct, k_send) = ek.encapsulate();
```

## Keys and seeds

The decapsulation key is created from a 64-byte seed `d || seed` (`KeyInit`) and exports it (`KeyExport`).

- `Generate` draws `d` (32 bytes), then the key generation seed (32 bytes), with two RNG calls, as the C reference does. This order is part of the semver contract: a NIST CTR_DRBG passed as the RNG reproduces the official KAT.
- The secret key format of the C reference and the KAT files (`s || d || pk`) is `ExpandedDecapsulationKey` (`from_expanded_bytes`, `to_expanded_bytes`). It holds no seed. `DecapsulationKey::expanded` and `to_expanded_bytes` give this form of a seed key.

## Security

**Audit status.** This crate has not been independently audited. The sections below describe how it was checked and what the checks do not cover. Get a review before using it in production.

## How it was verified

The port follows a staged C-to-Rust conversion method. Building and checking were done in separate sessions. Results for version 0.1.0 (0.2.0 passes the same official KAT):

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

Secret-dependent comparisons and selections use [`ctutils`](https://crates.io/crates/ctutils). Value barriers use `core::hint::black_box`, which is best effort only.

### Checks on the compiled code

Compilers can turn branch-free source code into secret-dependent branches, so the compiled code was checked as well. Version 0.1.0 was tested. Version 0.2.0 changes the key types and adds the `getrandom` feature; the arithmetic and the encapsulation and decapsulation code are the same as in 0.1.0, and this check was not repeated for 0.2.0. Version 0.2.1 changes only this README.

- **Method:** secret inputs are marked as undefined, and Valgrind memcheck reports every branch and every memory address that depends on them. Key generation, encapsulation and decapsulation were run for all parameter sets.
- **Compilers:** rustc 1.87.0, 1.100.0 and 1.102.0-nightly, each with `opt-level` 0, 1, 2, 3, `s`, `z`, and 3 with fat LTO (21 builds per target).
- **Targets:** x86_64, x86_64-v3 (AVX2) and aarch64 (Cortex-A72, in a virtual machine).
- **Division instructions:** the machine code for these targets and for thumbv7em (Cortex-M4) was searched for divisions, whose timing can depend on the operands. No division in the crate code has a secret operand.
- **Test of the method:** deliberate leaks were added in every build, and all of them were found.

**Result: in 756 combinations of parameter set, operation, build and target, no secret-dependent branch or memory address was found**, except for the following, which is public by design: key generation samples the sparse secret by rejection, so the number and positions of rejected candidates can be observed. They are independent of the accepted values.

This is evidence for these compilers and options, not a proof. Power analysis, electromagnetic emission and speculative execution were not examined.

The compiler may keep copies of secrets in registers or on the stack, and `zeroize` cannot clear them.

## `hazmat` feature

The `hazmat` feature exposes deterministic and internal functions for known-answer and function-level tests. It has no semver guarantees. Do not enable it in production code.

## Minimum supported Rust version

Rust 1.87.

## Related crates

This crate is part of [kpqc-rs](https://github.com/p14jeffwest/kpqc-rs), pure Rust implementations of the four KpqC algorithms. All four are built and checked the same way.

| Crate | Algorithm | Type |
|---|---|---|
| `smaug-t` (this crate) | SMAUG-T | KEM |
| [`ntru-plus`](https://crates.io/crates/ntru-plus) | NTRU+ | KEM |
| [`haetae-sig`](https://crates.io/crates/haetae-sig) | HAETAE | Signature |
| [`aimer-sig`](https://crates.io/crates/aimer-sig) | AIMer | Signature |

The repository also has a [PQC calculator](https://github.com/p14jeffwest/kpqc-rs/tree/main/apps) (desktop and command line) for trying all four.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the SMAUG-T reference implementation, which is MIT licensed. See [NOTICE](NOTICE).
