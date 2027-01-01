# aimer-sig

Pure Rust implementation of **AIMer** v3.0, a digital signature scheme from the Korean Post-Quantum Cryptography (KpqC) competition. Its security rests on the symmetric one-way function AIM3 and on hash functions, not on lattices.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`signature`](https://crates.io/crates/signature) 3 traits
- Follows the C reference implementation v3.0 (commit `1453a7c` of 2026-12-05) and gives the same bytes as its known-answer tests
- Constant-time behaviour checked on the **compiled code**, not only in the source ([how](#constant-time-verification))
- Secrets are wiped with [`zeroize`](https://crates.io/crates/zeroize)
- Parameter sets: `Aimer128f`, `Aimer128s`, `Aimer192f`, `Aimer192s`, `Aimer256f` and `Aimer256s`

## Example

```rust
use aimer_sig::signature::{Keypair, RandomizedSigner, Verifier};
use aimer_sig::{Aimer128f, SigningKey};

fn example<R: rand_core::CryptoRng>(rng: &mut R) {
    let sk = SigningKey::<Aimer128f>::generate(rng);
    let vk = sk.verifying_key();

    let sig = sk.sign_with_rng(rng, b"message");
    vk.verify(b"message", &sig).expect("valid signature");

    // with a context string of at most 255 bytes
    let sig = sk.try_sign_with_context_rng(rng, b"context", b"message").expect("short context");
    vk.verify_with_context(b"context", b"message", &sig).expect("valid signature");
}
```

## Parameter sets

| | NIST level | Verification key | Signing key | Signature |
|---|---|---|---|---|
| `Aimer128f` | 1 | 32 | 48 | 6,944 |
| `Aimer128s` | 1 | 32 | 48 | 4,704 |
| `Aimer192f` | 3 | 48 | 72 | 15,408 |
| `Aimer192s` | 3 | 48 | 72 | 10,320 |
| `Aimer256f` | 5 | 64 | 96 | 31,360 |
| `Aimer256s` | 5 | 64 | 96 | 20,224 |

Sizes are in bytes. The `f` sets are faster and the `s` sets have shorter signatures. Signing with an `s` set executes about 7 times as many instructions as with the `f` set of the same level.

## Signing

- `RandomizedSigner` (recommended) draws `SECURITY_BITS / 8` bytes from the RNG. This is the default of the C code. The computation differs from signature to signature, which makes fault injection and power analysis harder.
- `Signer` is deterministic: the randomness is all zero, as in the specification.
- The traits use the empty context string.

## Keys

`SigningKey` holds the format of the C code and of the KAT files, `pt || iv || ct`; `iv || ct` is the verification key. AIMer has no key generation seed. `generate` draws `pt` and `iv` with one RNG call each, and both again in the rare case that the pair is not usable. The RNG calls of key generation and signing are part of the semver contract: a NIST CTR_DRBG passed as the RNG reproduces the official KAT.

Loading a signing key computes `ct` again and rejects a key whose parts do not belong together with `InvalidKey`. The C code does not check this and gives signatures that do not verify.

Every byte string of the right length is a well-formed verification key and a well-formed signature.

## Security

- **Audit status.** This crate has not been independently audited. The sections below describe how it was checked and what the checks do not cover. Get a review before using it in production.
- **The scheme is young.** AIM3 was published with AIMer v3.0 in August 2026. Its predecessors AIM and AIM2 were attacked below their security targets ([ePrint 2023/1397](https://eprint.iacr.org/2023/1397), [ePrint 2026/903](https://eprint.iacr.org/2026/903)). We know of no independent analysis of AIM3.
- **Compatibility.** Signatures and keys of AIMer v1 and v2 are not compatible with v3.0. Where the text of the specification and the C code differ, this crate follows the C code and the KAT.
- **Constant time.** Secret values do not decide branches or memory addresses, with one exception: key generation shows that a candidate was rejected, and loading a key shows whether it is valid. The compiled code was checked with tools, see [below](#constant-time-verification).
- **What is public.** Which party stays hidden in each repetition is treated as public while signing. It follows from the hash `h2`, which is part of the signature.
- **Integer multiplication.** Field products use 64-bit integer multiplications of secret values. Their run time must not depend on the operands. This holds for x86-64, AArch64 and Cortex-M4 class processors. Processors with a multiplier of variable run time, such as Cortex-M3, are **not supported**.
- **Power analysis and fault injection** are out of scope. Attacks with a single power trace are published for the C reference code of August 2026 ([ePrint 2026/2795](https://eprint.iacr.org/2026/2795), [ePrint 2026/2859](https://eprint.iacr.org/2026/2859)). They target a matrix product with masks made from single key bits. This crate uses another method, as the C code does since December 2026, but that is no protection against power analysis. Signing also computes the same secret shares twice instead of storing them, and the effect of that on such attacks has not been studied.
- **Copies of secrets.** The compiler may keep copies in registers or on the stack, and `zeroize` cannot clear them. Values that are moved can leave copies behind, too.

## How it was verified

The port follows a staged C-to-Rust conversion method. Building and checking were done in separate sessions. Results for this release:

| Check | Result |
|---|---|
| Official KAT, all six parameter sets | 600 / 600 |
| Function-level comparison with C (fixed and boundary inputs) | 148,986 cases, 0 differences |
| Random differential testing against C | 97,888 cases, 0 differences |
| Coverage-guided fuzzing against C | 5 targets x 24 h, 0 crashes, 0 differences |
| Mutation score (`cargo-mutants`) | 97.6% |
| Line coverage | 98.8% |

The fuzz targets made more than 77 million runs, but most of them test field arithmetic and decoding. Key generation, signing and verification are slow: about 60,000 to 110,000 runs each.

These results say that no difference was found at this testing strength. They do not prove equivalence. That secrets are really gone from memory after wiping was checked by reading the code, not by a test.

## Constant-time verification

Compilers can turn branch-free source code into secret-dependent branches, so the compiled code was checked as well. Version 0.1.0 was tested; 0.1.1 changes only this README.

- **Method:** secret inputs are marked as undefined, and Valgrind memcheck reports every branch and every memory address that depends on them. Key generation, loading of a key, signing and the functions inside them were run.
- **Test of the method:** every run also contained two deliberate leaks, a branch and a memory address. The tool found both in every run.

| Target | rustc | `opt-level` | Parameter sets | Method |
|---|---|---|---|---|
| x86_64 | 1.87.0, 1.100.0, 1.102.0-nightly | 0, 1, 2, 3, `s`, `z`, 3 with fat LTO (21 builds) | all | memcheck |
| i686 | 1.87.0, 1.100.0 | 3; with 1.100.0 also 1, `z`, 3 with fat LTO (5 builds) | all | memcheck |
| aarch64 | 1.87.0, 1.100.0, 1.102.0-nightly | 3, 3 with fat LTO; with 1.100.0 also `z` (7 builds) | all | memcheck in an emulated machine |
| aarch64 | 1.100.0 | 0 | `f` sets only | memcheck in an emulated machine |
| aarch64, thumbv7em (Cortex-M4) | 1.87.0, 1.100.0, 1.102.0-nightly | same as x86_64 (21 builds each) | all | review of the branches in the machine code, not executed |

**Result: no secret-dependent branch or memory address was found**, except in the places that are public by design (see "Security" above).

This is evidence for these compilers and options, not a proof. Running times were not measured statistically. Power analysis, electromagnetic emission, speculative execution and instructions with data-dependent timing were not examined.

## Stack use

Measured on x86_64 with the default release profile, including the signature that is returned by value, in KiB:

| | `128f` | `128s` | `192f` | `192s` | `256f` | `256s` |
|---|---|---|---|---|---|---|
| Key generation, loading a key | 5 | 5 | 8 | 8 | 12 | 12 |
| Signing | 28 | 26 | 60 | 51 | 130 | 106 |
| Verification | 15 | 30 | 29 | 51 | 64 | 101 |

Size-optimized builds need up to 141 KiB for signing, and builds without optimization need more. These values are for direct calls. A signature is returned by value, so a caller that is not inlined, such as a wrapper function or a call through a function pointer, can hold one more copy of it (up to 31 KiB for `256f`): up to 172 KiB were measured for signing in that case. Stack use and speed on microcontrollers have not been measured.

## Features

- `getrandom`: exports the system RNG as `SysRng`, for `SigningKey::try_generate` and `try_sign_with_rng`. Off by default.
- `hazmat`: deterministic and internal functions for known-answer and function-level tests. No semver guarantees. Do not enable it in production code.

## Minimum supported Rust version

Rust 1.87.

## Related crates

This crate is part of [kpqc-rs](https://github.com/p14jeffwest/kpqc-rs), pure Rust implementations of the four KpqC algorithms. All four are built and checked the same way.

| Crate | Algorithm | Type |
|---|---|---|
| [`smaug-t`](https://crates.io/crates/smaug-t) | SMAUG-T | KEM |
| [`ntru-plus`](https://crates.io/crates/ntru-plus) | NTRU+ | KEM |
| [`haetae-sig`](https://crates.io/crates/haetae-sig) | HAETAE | Signature |
| `aimer-sig` (this crate) | AIMer | Signature |

The repository also has a [PQC calculator](https://github.com/p14jeffwest/kpqc-rs/tree/main/apps) (desktop and command line) for trying all four.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the AIMer reference implementation, which is MIT licensed. See [NOTICE](./NOTICE).
