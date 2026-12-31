KpqC PQC calculator for Windows (x64)
https://github.com/p14jeffwest/kpqc-rs

For testing and learning. Not independently audited or KCMVP-validated.
Secret keys are shown and saved as plain bytes.

  kpqc-gui.exe    desktop program: KEM, hybrid KEM, signatures, KAT and test vectors
  kpqc-calc.exe   command line; run "kpqc-calc --help" in a terminal opened in this folder

Algorithms: SMAUG-T, NTRU+, HAETAE, AIMer (this project's crates) and ML-KEM (RustCrypto),
and the hybrid KEM example of the KCMVP implementation guide (P-256 + a PQC KEM).

Nothing is installed. Keep the folders next to the programs: the Vectors and KAT tab reads
baseline\*\kat (official KAT files) and apps\kpqc-cli\testdata (test vectors) from the
folder the program starts in.

The programs are not code-signed. Windows may say "Windows protected your PC" the first
time: choose "More info", then "Run anyway". SHA256SUMS.txt on the release page holds the
hash of the zip.

Guides (in Korean): docs/calc/GUI-guide.md and docs/calc/CLI-guide.md in the repository.
Licence: MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE). Third-party licences:
THIRD-PARTY-NOTICES.txt.
