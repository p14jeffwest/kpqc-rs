//! Text and file formats shared by the CLI and the GUI: hex, base64 and the PEM-like
//! `KPQC-CALC <alg> <kind>` format (calculator-specific, not a standard).
//!
//! Files hold either raw binary or PEM-like text; [`decode_file`] tells them apart.

use crate::{Error, Result, Secret};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use zeroize::Zeroizing;

/// Text encoding of a byte string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encoding {
    /// Lowercase hex (default).
    #[default]
    Hex,
    /// Standard base64 with padding.
    Base64,
    /// PEM-like block with a `KPQC-CALC <alg> <kind>` label.
    Pem,
}

/// What a byte string is; gives the PEM label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Public key.
    PublicKey,
    /// Secret key (seed form).
    SecretKey,
    /// Secret key (expanded C/KAT form).
    ExpandedSecretKey,
    /// Ciphertext.
    Ciphertext,
    /// Shared key.
    SharedKey,
    /// Signature.
    Signature,
}

impl Kind {
    /// The label word(s).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PublicKey => "PUBLIC KEY",
            Self::SecretKey => "SECRET KEY",
            Self::ExpandedSecretKey => "EXPANDED SECRET KEY",
            Self::Ciphertext => "CIPHERTEXT",
            Self::SharedKey => "SHARED KEY",
            Self::Signature => "SIGNATURE",
        }
    }

    /// Secret material (shown masked, warned about).
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::SecretKey | Self::ExpandedSecretKey | Self::SharedKey
        )
    }
}

/// SHA-256, to identify a file on screen.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// The PEM-like block `-----BEGIN <label>-----`, base64 in 64-character lines.
#[must_use]
pub fn pem(label: &str, bytes: &[u8]) -> String {
    let b = B64.encode(bytes);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s.push_str(&String::from_utf8_lossy(chunk));
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----"));
    s
}

/// The PEM label for `alg` and `kind`: `KPQC-CALC <alg> <kind>`.
#[must_use]
pub fn pem_label(alg: &str, kind: Kind) -> String {
    format!("KPQC-CALC {alg} {}", kind.label())
}

/// Encodes `bytes` as text.
#[must_use]
pub fn encode(enc: Encoding, alg: &str, kind: Kind, bytes: &[u8]) -> String {
    match enc {
        Encoding::Hex => hex::encode(bytes),
        Encoding::Base64 => B64.encode(bytes),
        Encoding::Pem => pem(&pem_label(alg, kind), bytes),
    }
}

/// Decodes the body of the first PEM-like block in `text` (lines between `-----`
/// markers). Text after the first `-----END` line is ignored.
///
/// # Errors
/// [`Error::Invalid`] if there is no block or the base64 is bad.
pub fn parse_pem(text: &str) -> Result<Secret> {
    let mut body = Zeroizing::new(String::new());
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with("-----BEGIN ") {
            inside = true;
        } else if line.starts_with("-----END ") {
            if inside {
                return B64
                    .decode(body.as_bytes())
                    .map(Zeroizing::new)
                    .map_err(|e| Error::Invalid(format!("PEM-like body: {e}")));
            }
        } else if inside {
            body.push_str(line);
        }
    }
    Err(Error::Invalid("no complete PEM-like block".into()))
}

/// Decodes text: a PEM-like block if it starts with `-----BEGIN `, else hex or base64
/// as `enc` says (whitespace is ignored).
///
/// # Errors
/// [`Error::Invalid`] for bad text.
pub fn decode_text(enc: Encoding, text: &str) -> Result<Secret> {
    let t = text.trim();
    if t.starts_with("-----BEGIN ") {
        return parse_pem(t);
    }
    let compact: Zeroizing<String> = Zeroizing::new(t.split_whitespace().collect());
    let r = match enc {
        Encoding::Hex => hex::decode(compact.as_bytes()).map_err(|e| format!("hex: {e}")),
        Encoding::Base64 | Encoding::Pem => B64
            .decode(compact.as_bytes())
            .map_err(|e| format!("base64: {e}")),
    };
    r.map(Zeroizing::new).map_err(Error::Invalid)
}

/// Decodes file contents: PEM-like text if it starts with `-----BEGIN `, else the raw
/// bytes.
///
/// # Errors
/// [`Error::Invalid`] for a bad PEM-like block.
pub fn decode_file(raw: &[u8]) -> Result<Secret> {
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(raw.len());
    if raw[start..].starts_with(b"-----BEGIN ") {
        parse_pem(&String::from_utf8_lossy(raw))
    } else {
        Ok(Zeroizing::new(raw.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let data: Vec<u8> = (0..=200).collect();
        for enc in [Encoding::Hex, Encoding::Base64, Encoding::Pem] {
            let t = encode(enc, "smaug-t-3", Kind::PublicKey, &data);
            assert_eq!(decode_text(enc, &t).unwrap().as_slice(), data.as_slice());
            assert_eq!(
                decode_file(t.as_bytes()).unwrap().as_slice(),
                if enc == Encoding::Pem {
                    data.as_slice()
                } else {
                    t.as_bytes()
                }
            );
        }
    }

    #[test]
    fn pem_label_and_first_block() {
        let t = encode(Encoding::Pem, "ml-kem-768", Kind::Ciphertext, &[1, 2, 3]);
        assert!(t.starts_with("-----BEGIN KPQC-CALC ml-kem-768 CIPHERTEXT-----\n"));
        let two = format!("{t}\n{}", pem("X", &[9]));
        assert_eq!(parse_pem(&two).unwrap().as_slice(), &[1, 2, 3]);
        assert!(parse_pem("-----BEGIN X-----\nAAAA").is_err());
    }

    #[test]
    fn hex_ignores_whitespace_and_rejects_junk() {
        assert_eq!(
            decode_text(Encoding::Hex, " 0a0b\n0c ").unwrap().as_slice(),
            &[10, 11, 12]
        );
        assert!(decode_text(Encoding::Hex, "zz").is_err());
        assert_eq!(decode_file(&[0, 1, 2]).unwrap().as_slice(), &[0, 1, 2]);
    }
}
