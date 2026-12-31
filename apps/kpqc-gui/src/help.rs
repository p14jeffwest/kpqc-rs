//! Hover help texts, kept in one place. Rule: what the control does (one line), then the
//! expected result or a caution (one line).

// ---- KEM and Hybrid: setup -----------------------------------------------------------

pub const ALGORITHM: &str = "The KEM to use: a single PQC KEM, or a hybrid (P-256 + PQC + KDF).\nChanging it clears keys, ciphertext and shared keys.";
pub const ROLE_BOTH: &str = "Play both sides: generate keys, encapsulate and decapsulate here.";
pub const ROLE_SENDER: &str = "Play the sender: you get someone's public key and encapsulate to it.";
pub const ROLE_RECEIVER: &str = "Play the receiver: you own the key pair and decapsulate what you receive.";
pub const PQC_KEM: &str = "The post-quantum KEM that is combined with ECDH on P-256.\nThe same choice as the single KEM of that name in the KEM tab.";
pub const KDF_HKDF: &str = "HKDF-SHA256 (RFC 5869): extract, then expand, over K_Z and FixedInfo.";
pub const KDF_ONESTEP: &str = "One-step KDF with SHA-256 (NIST SP 800-56C): one hash over a counter, K_Z and FixedInfo.";

// ---- KEM and Hybrid: actions ---------------------------------------------------------

pub const KEYGEN: &str = "Generate keys: makes a key pair. The receiver does this and gives pk to the sender.\nClears ciphertext and shared keys.";
pub const RANDOM: &str = "Random: keys from the OS random number generator: different every time.";
pub const SEED: &str = "Keys from a 48-byte seed through the NIST CTR_DRBG: same seed, same keys.\nThe default seed is NIST KAT count 0.";
pub const ENCAP: &str = "Encapsulate: the sender makes ct and a shared key from pk.\nNobody chooses the shared key: it comes from the random input m.";
pub const RANDOM_M: &str = "Random m, fresh for every encapsulation: ct and the shared key change each time.";
pub const FIXED_M: &str = "Fixed m: use a fixed encapsulation input: the same pk and m always give the same ct and shared key.";
pub const DECAP: &str = "Decapsulate: the receiver recovers the shared key from ct with sk.\nIt should equal the sender's.";
pub const FLIP_CT: &str = "Changes one byte of ct, then decapsulate to see what happens.\nML-KEM, SMAUG-T: another key, no error (implicit rejection). NTRU+: an error, no key.";
pub const FLIP_CT_PQ: &str = "Changes the last byte of ct (in ct_PQ).\nThen decapsulate: another K_PQ (implicit rejection), or an error with NTRU+.";
pub const FLIP_EPH: &str = "Changes byte 64 of ct (the y coordinate of eph_pk).\nThen decapsulate: the point is no longer on the curve, so it fails.";
pub const MEASURE: &str = "Runs the action as many times as the runs field says and logs median, min and max.\nValues on screen are not changed.";
pub const RUNS: &str = "How many runs the timer buttons measure. Drag, or click and type.";
pub const RESET: &str = "Back to the default value.";

// ---- KEM and Hybrid: view ------------------------------------------------------------

pub const ENC_HEX: &str = "Show values as hexadecimal.";
pub const ENC_B64: &str = "Show values as base64.";
pub const ENC_PEM: &str = "Show values as PEM (base64 with a label line), the format of the CLI files.";
pub const SECRETS: &str = "Secret keys and shared keys are masked by default.\nClick to show or hide them.";
pub const COMPARE_KDFS: &str = "Also show K_Hybrid from the other KDF, over the same K_Z and FixedInfo.";
pub const INPUTS: &str = "The pk, sk and ct fields: load from or save to files (same format as the CLI).";
pub const EXPECTED: &str = "Paste a shared key you expect (from a file, a KAT or another implementation).\nIt is compared with the computed one.";

// ---- Signature -----------------------------------------------------------------------

pub const SIG_ALGORITHM: &str = "The signature algorithm to use.\nChanging it clears the keys and the signature; message and context stay.";
pub const SIG_ROLE_BOTH: &str = "Play both sides: generate keys, sign and verify here.";
pub const SIG_ROLE_SIGNER: &str = "Play the signer: you own the key pair and sign messages.";
pub const SIG_ROLE_VERIFIER: &str = "Play the verifier: you have a public key, a message and a signature, and check them.";
pub const SIG_KEYGEN: &str = "Generate keys. The signer keeps the secret key and hands out the public key.\nClears the signature, which belongs to the old key.";
pub const SIGN: &str = "Signs the message (and context) with the secret key.\nAn empty public key field is filled in from the secret key.";
pub const VERIFY: &str = "Checks the signature with the public key, message and context.\nThe secret key is not used.";
pub const SIGN_RANDOM: &str = "Random: fresh random numbers for every signature: the signature is different each time.\nThe usual way.";
pub const SIGN_DETERMINISTIC: &str = "Deterministic: no random numbers: the same key, message and context always give the same signature.\nFor comparing implementations.";
pub const SIGN_FIXED: &str = "Use the random bytes of the KAT record you opened.\nSigning then gives the signature of the file.";
pub const MEASURE_SIGN: &str = "Signs as many times as the runs field says and logs median, min and max. Values on screen are not changed.\nHAETAE retries inside, so its times vary: a large maximum is normal.";
pub const STOP: &str = "Measuring. Click to stop after the current run and log the runs so far.";
pub const STOP_CHECK: &str = "Running. Click to stop after the current record; what was done so far is kept.";
pub const CHANGE_TARGET: &str = "Which value Flip byte changes.";
pub const CHANGE_BYTE: &str = "Changes one byte of the chosen value; the log shows which.\nThen verify: the signature should no longer be valid.";
pub const CHANGED_ALREADY: &str = "This value is already changed. Restore it first (button on the right).";
pub const RESTORE: &str = "Puts every changed value back.\nThen verify: the signature should be valid again.";
pub const VERDICT: &str = "Result of Verify for the values shown. Any change of a value clears it.\nCannot check: an input is malformed, so nothing was verified.";
pub const MSG_TEXT: &str = "Type the message. Signed as UTF-8, with nothing added at the end.";
pub const MSG_HEX: &str = "Type the bytes of the message in hex.";
pub const MSG_FILE: &str = "Sign the bytes of a file, as they are. PEM is not decoded here.";
pub const CONTEXT: &str = "Optional bytes that say what the signature is for. Not part of the message.\nSigner and verifier must use the same context.";
pub const CTX_TEXT: &str = "Type the context as text (UTF-8).";
pub const CTX_HEX: &str = "Type the context in hex.";

// ---- Vectors and KAT -----------------------------------------------------------------

pub const SRC_KAT: &str = "Compare with the official answer file (KAT) of the KpqC submission.\nChecks that this implementation gives the same results.";
pub const SRC_VECTORS: &str = "Check folders of keys with ct and ss, or with a message and a signature (CLI format).\nFor values made by another implementation or a card.";
pub const KAT_ALG: &str = "The algorithm to replay. Only algorithms with an answer file are listed.";
pub const KAT_RSP: &str = "NIST .rsp file, or the short AIMer form (SHA-256 of each signature) with PQCsignKAT.req next to it.\nChosen automatically with the algorithm; you can pick another.";
pub const FIRST_10: &str = "The first 10 records: a quick check.";
pub const ALL_100: &str = "All 100 records: takes longer (signatures: up to half a minute).";
pub const RUN_KAT: &str = "For each record: keys from the seed, then encapsulation or signing.\nChecks that every value equals the file (AIMer signatures: their SHA-256).";
pub const VEC_FOLDER: &str = "A folder of vector folders. Each holds alg.txt, seed, pk, sk, and ct, ss or msg, ctx, sig.";
pub const CHECK: &str = "For each folder: decap(sk, ct) = ss or the signature verifies (answer), the seed gives pk,\nand a fresh encapsulation or signature with these keys works (round trip).";
pub const RUN_ALL: &str = "The test vectors, plus the first 10 KAT records of every algorithm with a KAT file.\nA regression check before a commit or a release.";
pub const OPEN_IN_KEM: &str = "Fills the KEM tab with this record: seed, fixed m, pk, sk, ct and the expected ss.\nThen KeyGen (Seed) and Encap (Fix m) reproduce it.";
pub const OPEN_IN_SIGNATURE: &str = "Fills the Signature tab with this record: seed, message, context, random bytes and keys.\nThen Sign (KAT) reproduces the signature of the file.";
pub const DIFF: &str = "Shows where the expected and computed values first differ.\npk differs: key generation. ct or sig differs: encapsulation or signing.";
pub const BADGE: &str = "ok: equals the file, or the check passed. differs, fails: it does not (open Diff).";

/// The Guide button.
pub const GUIDE: &str = "Test paths, step by step: the window follows the buttons you click and \
                         outlines the next one. Click again to close it.";
/// The copy button of a command in the Guide window.
pub const GUIDE_COPY: &str = "Copy the command for the other side";

#[cfg(test)]
mod tests {
    /// Every help text: at most two lines, each short enough for a tooltip.
    #[test]
    fn help_texts_are_short() {
        let src = include_str!("help.rs");
        for line in src.lines().filter(|l| l.starts_with("pub const")) {
            let text = line.split('"').nth(1).unwrap();
            let parts: Vec<&str> = text.split("\\n").collect();
            assert!(parts.len() <= 2, "more than two lines: {text}");
            for p in parts {
                assert!(p.len() <= 110, "line too long ({}): {p}", p.len());
            }
        }
    }
}
