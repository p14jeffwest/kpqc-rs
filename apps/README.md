# KpqC PQC calculator (`apps/`)

> **For testing and learning. Not independently audited or KCMVP-validated.**
> Secret keys are handled and printed as plain bytes. The hybrid KEM implements the
> *example* in KCMVP implementation guide Part 1 annex C.5; it does not claim to meet any
> validation requirement.

| Crate | What |
|---|---|
| `calc-core` | Name-based KEM and signature API (`DynKem`, `kem_by_name`, `DynSig`, `sig_by_name`), generic adapters, hybrid KEM, KAT replay (NIST CTR_DRBG) |
| `kpqc-cli` | `kpqc-calc` command-line tool |
| `kpqc-gui` | "PQC Calculator", the desktop GUI (egui/eframe): KEM, hybrid step-by-step view (sender and receiver side by side), signatures, vectors and KAT. Guide: `docs/calc/GUI-guide.md` |

All three are `publish = false`. Design (in Korean): `docs/calc/1-plan.md`, ADR-0011.

## Download for Windows

The [Releases](https://github.com/p14jeffwest/kpqc-rs/releases) page has
`kpqc-calc-<version>-windows-x64.zip` with `kpqc-gui.exe` (the desktop program), `kpqc-calc.exe`
(the command line), the KAT files and test vectors, and the licences. Unzip it and run
`kpqc-gui.exe`; nothing is installed. `SHA256SUMS.txt` next to the zip holds its SHA-256 hash.
GitHub Actions builds the zip from the tagged source (`.github/workflows/calc-release.yml`).

The programs are not code-signed, so Windows may show "Windows protected your PC" the first
time. Choose **More info**, then **Run anyway**.

![Hybrid KEM, sender and receiver side by side](../docs/calc/img/gui-hybrid.png)

![Signature tab with a valid HAETAE signature](../docs/calc/img/gui-sig-valid.png)

![Vectors and KAT tab](../docs/calc/img/gui-vectors-kat.png)

The GUI has four tabs: KEM, Hybrid (every step of the hybrid KEM, with both parties'
values), Signature, and Vectors and KAT (official KAT files and test vectors). A **Guide**
button in each tab walks through a test. Guide in Korean: `docs/calc/GUI-guide.md`.

To build the GUI from source instead (Rust 1.92 or later), run this from the repository root:

```sh
cargo run --release -p kpqc-gui
```

## Algorithms

- Single KEMs: `smaug-t-1`, `smaug-t-3`, `smaug-t-5`, `smaug-t-timer`, `ntru-plus-768`, `ntru-plus-864`, `ntru-plus-1152` (this repository), `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` (RustCrypto `ml-kem`).
- Hybrid KEMs: `p256+<kem>/<kdf>`, with `<kdf>` = `hkdf-sha256` or `sp800-56c-onestep-sha256`.
- Signatures: `haetae-2`, `haetae-3`, `haetae-5`, `aimer-128f`, `aimer-128s`, `aimer-192f`, `aimer-192s`, `aimer-256f`, `aimer-256s` (this repository).

`kpqc-calc list` prints every name with its sizes.

## Hybrid KEM

```text
(ct_PQ, K_PQ) = PQ.Encap(pk_PQ)
(eph_pk, K_T) = ECDH-P256(eph_sk, pk_T)       K_T = x-coordinate, 32 bytes
K_Z           = K_T || K_PQ
FixedInfo     = L(name) || L(eph_pk) || L(ct_PQ) || L(pk_PQ),   L(x) = u32_be(len x) || x
K_Hybrid      = KDF(K_Z, FixedInfo)            32 bytes
ciphertext    = eph_pk || ct_PQ
```

- `hkdf-sha256`: `HKDF-Expand(HKDF-Extract(salt = none, IKM = K_Z), info = FixedInfo, 32)`.
- `sp800-56c-onestep-sha256`: `SHA-256(00000001 || K_Z || FixedInfo)`.
- Public key `pk_T || pk_PQ`, secret key `sk_T || sk_PQ` (P-256 points are SEC1 uncompressed, 65 bytes).

These formats are calculator-specific. Locked vectors: `calc-core/tests/vectors/hybrid-kem.txt`.

## Usage

Build it (from the repository root); nothing is installed:

```sh
cargo build --release -p kpqc-cli
```

Then put `target/release` on `PATH` for the current window only:

| Shell | Command |
|---|---|
| cmd | `set PATH=%CD%\target\release;%PATH%` |
| PowerShell | `$env:PATH = "$PWD\target\release;$env:PATH"` |
| bash | `export PATH="$PWD/target/release:$PATH"` |

(`cargo install --path apps/kpqc-cli` installs it for the current user instead; `cargo uninstall kpqc-cli` removes it.)

The examples below work unchanged in cmd, PowerShell and bash:

```sh
kpqc-calc list
kpqc-calc kem keygen --alg smaug-t-3 --sk-out key.bin --pk-out key.pub
kpqc-calc kem encap  --alg smaug-t-3 --pk "@key.pub" --ct-out ct.bin
kpqc-calc kem decap  --alg smaug-t-3 --sk "@key.bin" --ct "@ct.bin"
kpqc-calc hybrid keygen --kem smaug-t-3 --kdf hkdf-sha256 --sk-out hkey.bin --pk-out hkey.pub
kpqc-calc hybrid encap  --kem smaug-t-3 --kdf hkdf-sha256 --pk "@hkey.pub" --ct-out hct.bin
kpqc-calc hybrid decap  --kem smaug-t-3 --kdf hkdf-sha256 --sk "@hkey.bin" --ct "@hct.bin"
kpqc-calc sig keygen --alg haetae-3 --sk-out sigkey.bin --pk-out sigkey.pub
kpqc-calc sig sign   --alg haetae-3 --sk "@sigkey.bin" --msg "hello" --sig-out sig.bin
kpqc-calc sig verify --alg haetae-3 --pk "@sigkey.pub" --msg "hello" --sig "@sig.bin"
kpqc-calc kat --alg smaug-t-3 --rsp baseline/smaug-t/kat/PQCkemKAT_smaugt_mode3.rsp
```

> **Windows note:** PowerShell treats an unquoted `@` specially, so keep the double
> quotes around `"@file"` arguments. cmd and bash do not care.

Test vectors and a step-by-step guide (in Korean): `apps/kpqc-cli/testdata/`, `docs/calc/CLI-guide.md`.

- Byte strings: hex (default), `--format base64`, `--format pem` (PEM-like `KPQC-CALC` labels, not a standard), or `@FILE` (binary, or PEM-like text).
- `--json` prints one JSON object.
- `--seed HEX` (48 bytes, as in `.rsp` files) makes key generation, encapsulation and signing deterministic with the NIST CTR_DRBG. Testing only.
- Secret keys are in seed form (64 bytes for SMAUG-T, NTRU+ and ML-KEM, 32 for HAETAE). AIMer has no seed form: its one format is `pt|iv|ct`, 48 to 96 bytes. `--expanded` also prints the C/KAT form where supported; `decap` and `sig sign` accept either form.
- A changed ciphertext: SMAUG-T and ML-KEM give another shared key (implicit rejection), NTRU+ gives an error (explicit rejection).
- Signatures: `--msg` is text or `"@FILE"` (the bytes of the file, never decoded), or use `--msg-hex`; `--ctx` / `--ctx-hex` set an optional context; signing is randomized unless `--deterministic` is given. `sig verify` exits with 0 (valid), 1 (not valid) or 2 (malformed input).

## License

MIT OR Apache-2.0, as the rest of the repository.
