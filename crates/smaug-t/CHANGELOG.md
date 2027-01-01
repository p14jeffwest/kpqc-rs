# Changelog

## 0.2.1

- README only: links to the related crates.

## 0.2.0

### Breaking changes

- The C and KAT secret key format (`s || d || pk`) is now the new type `ExpandedDecapsulationKey`. `from_expanded_bytes` moved from `DecapsulationKey` to it.
- `DecapsulationKey` always holds its 64-byte seed. `to_seed() -> Option<…>` is replaced by `KeyExport::to_bytes`, which never fails.
- `DecapsulationKey` equality now also compares the seed. Compare `dk.expanded()` with an `ExpandedDecapsulationKey` to ignore it.

### Added

- `KeyExport` for `DecapsulationKey` (the seed `d || seed`).
- `DecapsulationKey::expanded`.
- `getrandom` feature: `generate_keypair()` and `encapsulate()` with the system RNG. Off by default; the crate stays `no_std`.
- The RNG call order of `Generate` (`d`, then the key generation seed) is now documented as part of the semver contract.

Outputs are unchanged: keys, ciphertexts and shared keys are the same as in 0.1 for the same seeds and RNG output.

## 0.1.1

- README only: constant-time checks on the compiled code.

## 0.1.0

- First release.
