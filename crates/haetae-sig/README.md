# haetae-sig

Pure Rust implementation of **HAETAE**, a lattice-based digital signature scheme from the Korean Post-Quantum Cryptography (KpqC) competition.

- `no_std`, no allocation, `#![forbid(unsafe_code)]`
- RustCrypto [`signature`](https://crates.io/crates/signature) 3 traits
- Follows the C reference implementation 1.2.1 and the specification of 2026-12-04
- Constant-time behaviour checked on the **compiled code**, not only in the source ([how](#constant-time-verification))
- Secrets are wiped with [`zeroize`](https://crates.io/crates/zeroize)
- Parameter sets: `Haetae2`, `Haetae3` and `Haetae5`

## Example

```rust
use haetae_sig::signature::{Keypair, RandomizedSigner, Verifier};
use haetae_sig::{Haetae2, SigningKey};

fn example<R: rand_core::CryptoRng>(rng: &mut R) {
    let sk = SigningKey::<Haetae2>::generate(rng);
    let vk = sk.verifying_key();

    let sig = sk.sign_with_rng(rng, b"message");
    vk.verify(b"message", &sig).expect("valid signature");

    // with a context string of at most 255 bytes
    let sig = sk.try_sign_with_context_rng(rng, b"context", b"message").expect("short context");
    vk.verify_with_context(b"context", b"message", &sig).expect("valid signature");
}
```

## Signing

- `RandomizedSigner` (recommended) draws 32 bytes `rnd` from the RNG.
- `Signer` is deterministic: `rnd` is 32 zero bytes. This is the definition of the Korean standard draft and of the C reference code. The figures of the specification derive the randomness from the key and the message alone; that variant is not implemented.
- The traits use the empty context string.

## Keys

| Bytes | `Haetae2` | `Haetae3` | `Haetae5` |
|---|---|---|---|
| Seed (`SigningKey`) | 32 | 32 | 32 |
| Expanded signing key | 1408 | 2112 | 2752 |
| Verification key | 992 | 1472 | 2080 |
| Signature | 1474 | 2349 | 2948 |

`SigningKey` is created from a 32-byte seed. `generate` and randomized signing each draw 32 bytes with one RNG call, as the C code does. This is part of the semver contract: a NIST CTR_DRBG passed as the RNG reproduces the official KAT.

`ExpandedSigningKey` is the secret key format of the C code and of the KAT files. Loading it checks the ranges and computes the verification key again. **The seed `K` in its last 32 bytes cannot be checked**: a key with a changed `K` is accepted and makes valid, but different signatures.

Verification keys are checked when they are loaded: a coefficient that key generation never outputs is rejected with `InvalidKey`.

## Security

- **Audit status.** This crate has not been independently audited. The sections below describe how it was checked and what the checks do not cover. Get a review before using it in production.
- **Constant time.** Secret values do not decide branches or memory addresses, with the exceptions below. Masks go through value barriers that use `core::hint::black_box`, which is best effort only. The compiled code was checked with tools, see [below](#constant-time-verification).
- **What is public.** The number of rejected keys and signing attempts, the number of hyperball candidates, and the *order* in which candidates of the Gaussian sampler are accepted are treated as public, as in the C code. For the last one this is an assumption: the values are hidden, but the pattern of accepted and rejected candidates can show in the timing.
- **Copies of secrets.** The compiler may keep copies in registers or on the stack, and `zeroize` cannot clear them. Values that are moved can leave copies behind, too.

## How it was verified

The port follows a staged C-to-Rust conversion method. Building and checking were done in separate sessions. Results for this release:

| Check | Result |
|---|---|
| Official KAT, all three parameter sets | 300 / 300 |
| Function-level comparison with C (fixed and boundary inputs) | 149,833 cases, 0 differences |
| Random differential testing against C | 1,283,186 cases, 0 differences |
| Coverage-guided fuzzing against C | 5 targets x 24 h (157,160,677 runs), 0 crashes, 0 differences |
| Mutation score (`cargo-mutants`) | 97.5% |
| Run time vs. C reference (`gcc -O3`, x86_64) | 0.25x to 0.98x |

After these runs one buffer in the signature encoder was changed to be wiped after use. The code that computes values did not change. The KAT, the function-level comparison, shorter differential and fuzzing runs, and the constant-time check on x86_64 (6 builds) were repeated with the final code.

These results say that no difference was found at this testing strength. They do not prove equivalence.

## Constant-time verification

Compilers can turn branch-free source code into secret-dependent branches, so the compiled code was checked as well. Version 0.1.0 was tested; 0.1.1 changes only this README.

- **Method:** secret inputs are marked as undefined, and Valgrind memcheck reports every branch and every memory address that depends on them. Key generation, loading of an expanded key, signing and the functions inside them were run for all parameter sets.
- **Test of the method:** every run also contained two deliberate leaks, a branch and a memory address. The tool found both in every run.

| Target | rustc | `opt-level` | Method |
|---|---|---|---|
| x86_64 | 1.87.0, 1.100.0, 1.102.0-nightly | 0, 1, 2, 3, `s`, `z`, 3 with fat LTO (21 builds) | memcheck |
| aarch64 | same | same (21 builds) | memcheck in an emulated machine, and review of the branches in the machine code |
| i686 | 1.87.0, 1.100.0 | 3, 3 with fat LTO; `s` with 1.100.0 only | memcheck |
| thumbv7em (Cortex-M4) | 1.87.0, 1.100.0, 1.102.0-nightly | same as x86_64 (21 builds) | review of the branches in the machine code, not executed |

**Result: no secret-dependent branch or memory address was found**, except in the places that are public by design (see "What is public" above; also the signature itself and whether a loaded key is valid).

In the three aarch64 builds with fat LTO the tool reported two or three further places. We read the machine code and judged that they are not leaks: two use a register that is always zero after the public decision to accept a signature, and one is the public count of accepted Gaussian candidates, shown with another line number.

This is evidence for these compilers and options, not a proof. Running times were not measured statistically. Power analysis, electromagnetic emission, speculative execution and instructions with data-dependent timing were not examined.

## Stack use

Signing needs a large stack: measured on x86_64 with the default release profile, about 85, 125 and 157 KiB for `Haetae2`, `Haetae3` and `Haetae5` (up to 230 KiB in size-optimized builds, more without optimization). It is therefore not suited for small embedded devices. Key generation needs 31 to 69 KiB and verification 33 to 61 KiB.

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
| `haetae-sig` (this crate) | HAETAE | Signature |
| [`aimer-sig`](https://crates.io/crates/aimer-sig) | AIMer | Signature |

The repository also has a [PQC calculator](https://github.com/p14jeffwest/kpqc-rs/tree/main/apps) (desktop and command line) for trying all four.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

This crate is a port of the HAETAE reference implementation, which is MIT licensed. See [NOTICE](./NOTICE).
