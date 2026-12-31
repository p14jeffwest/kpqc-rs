//! Signatures selected by name: [`DynSig`], [`sig_by_name`], and the generic adapter.
//!
//! To add an algorithm: implement [`SigSpec`] for a marker type, add its name to
//! [`SIGNATURES`] and to [`sig_by_name`]. Nothing here assumes that a secret key is a
//! seed, that there is a second secret key format, or that signatures are short.
//!
//! **Stack.** Signing can need several hundred KiB of stack without optimization. Call
//! the operations inside [`with_large_stack`] when the thread may be small (the main
//! thread of a Windows program has 1 MiB).

use crate::rng::Bridge;
use crate::{CalcRng, Error, Result, Secret, check_len};
use core::marker::PhantomData;
use haetae_sig::signature::Keypair;
use zeroize::Zeroizing;

/// Byte lengths of a signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigSizes {
    /// Public (verification) key.
    pub public_key: usize,
    /// Secret key in the calculator's format (see [`DynSig::secret_key_form`]).
    pub secret_key: usize,
    /// Secret key in a second, longer format (C reference, KAT), if there is one.
    pub expanded_secret_key: Option<usize>,
    /// Signature.
    pub signature: usize,
    /// Longest context string.
    pub max_context: usize,
    /// Random bytes one randomized signature draws.
    pub sign_random: usize,
}

/// Where the context strings of the official KAT come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatContext {
    /// Always empty.
    Empty,
    /// Drawn from the KAT DRBG after the signing randomness: one length byte, then the
    /// context. The `.rsp` file does not show it (HAETAE).
    Drbg,
}

/// A signature algorithm selected at run time, with byte-string inputs and outputs.
///
/// Inputs of the wrong length give [`Error::Length`], malformed ones [`Error::Invalid`].
/// Only a well-formed signature that does not verify gives [`Error::BadSignature`].
pub trait DynSig: Send + Sync {
    /// The algorithm name, as accepted by [`sig_by_name`].
    fn name(&self) -> &str;

    /// Byte lengths.
    fn sizes(&self) -> SigSizes;

    /// What the calculator's secret key format holds, for display (`"seed"`, `"pt|iv|ct"`).
    fn secret_key_form(&self) -> &'static str;

    /// How the official KAT chooses the context.
    fn kat_context(&self) -> KatContext;

    /// Generates a key pair: `(secret key, public key)`.
    ///
    /// # Errors
    /// Only on internal failures.
    fn keygen(&self, rng: &mut dyn CalcRng) -> Result<(Secret, Vec<u8>)>;

    /// Signs `msg` with the context `ctx` (may be empty) and randomness from `rng`.
    /// `sk` is in either format.
    ///
    /// # Errors
    /// [`Error::Length`] or [`Error::Invalid`] for a bad key or a context that is too long.
    fn sign(&self, sk: &[u8], ctx: &[u8], msg: &[u8], rng: &mut dyn CalcRng) -> Result<Vec<u8>>;

    /// Signs without randomness: the same inputs always give the same signature.
    ///
    /// # Errors
    /// As for [`DynSig::sign`].
    fn sign_deterministic(&self, sk: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>>;

    /// Verifies `sig` for `msg` and `ctx`.
    ///
    /// # Errors
    /// [`Error::BadSignature`] if it does not verify; [`Error::Length`] or
    /// [`Error::Invalid`] if the check could not be made because an input is malformed.
    fn verify(&self, pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;

    /// The public key that belongs to `sk`.
    ///
    /// # Errors
    /// [`Error::Length`] or [`Error::Invalid`] for a bad key.
    fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>>;

    /// `sk` in the longer (C reference, KAT) format.
    ///
    /// # Errors
    /// [`Error::Unsupported`] if the algorithm has only one format.
    fn expanded_secret_key(&self, sk: &[u8]) -> Result<Secret>;
}

/// Names of the signature algorithms.
pub const SIGNATURES: &[&str] = &[
    "haetae-2",
    "haetae-3",
    "haetae-5",
    "aimer-128f",
    "aimer-128s",
    "aimer-192f",
    "aimer-192s",
    "aimer-256f",
    "aimer-256s",
];

/// Selects a signature algorithm by name (`haetae-3`).
///
/// # Errors
/// [`Error::UnknownAlgorithm`] if the name is not supported.
pub fn sig_by_name(name: &str) -> Result<Box<dyn DynSig>> {
    Ok(match name {
        "haetae-2" => Box::new(SigAdapter::<haetae_sig::Haetae2>::new()),
        "haetae-3" => Box::new(SigAdapter::<haetae_sig::Haetae3>::new()),
        "haetae-5" => Box::new(SigAdapter::<haetae_sig::Haetae5>::new()),
        "aimer-128f" => Box::new(SigAdapter::<aimer_sig::Aimer128f>::new()),
        "aimer-128s" => Box::new(SigAdapter::<aimer_sig::Aimer128s>::new()),
        "aimer-192f" => Box::new(SigAdapter::<aimer_sig::Aimer192f>::new()),
        "aimer-192s" => Box::new(SigAdapter::<aimer_sig::Aimer192s>::new()),
        "aimer-256f" => Box::new(SigAdapter::<aimer_sig::Aimer256f>::new()),
        "aimer-256s" => Box::new(SigAdapter::<aimer_sig::Aimer256s>::new()),
        _ => return Err(Error::UnknownAlgorithm(name.to_string())),
    })
}

/// Stack for one signature operation. Address space only: the system commits the pages
/// that are used.
const STACK_BYTES: usize = 8 << 20;

/// Runs `f` on a thread with a stack that is large enough for every algorithm. Take
/// timings inside `f`: starting the thread costs time, too.
///
/// # Panics
/// If the thread cannot be started, or with the panic of `f`.
pub fn with_large_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        // As `std::thread::spawn`: without a thread the program cannot go on.
        #[allow(clippy::expect_used)]
        let h = std::thread::Builder::new()
            .name("signature".into())
            .stack_size(STACK_BYTES)
            .spawn_scoped(s, f)
            .expect("cannot start a thread");
        h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

/// What the adapter needs from a signature crate. The adapter checks every length, so
/// the functions get inputs of a length that [`SigSpec::SIZES`] allows.
pub trait SigSpec: Send + Sync {
    /// Calculator name.
    const NAME: &'static str;
    /// Byte lengths.
    const SIZES: SigSizes;
    /// See [`DynSig::secret_key_form`].
    const SECRET_KEY_FORM: &'static str;
    /// See [`DynSig::kat_context`].
    const KAT_CONTEXT: KatContext;

    /// A loaded signing key, whatever format it came from.
    type SigningKey;

    /// A new secret key in the calculator's format.
    fn generate(rng: &mut dyn CalcRng) -> Secret;

    /// Loads a secret key in either format.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the library rejects it.
    fn load(sk: &[u8]) -> Result<Self::SigningKey>;

    /// The public key.
    fn public_key(sk: &Self::SigningKey) -> Vec<u8>;

    /// The longer format, if there is one.
    fn expanded(sk: &Self::SigningKey) -> Option<Secret>;

    /// Signs; deterministic without `rng`. `None` if the library refuses the inputs.
    fn sign(
        sk: &Self::SigningKey,
        ctx: &[u8],
        msg: &[u8],
        rng: Option<&mut dyn CalcRng>,
    ) -> Option<Vec<u8>>;

    /// Verifies.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a malformed public key, else [`Error::BadSignature`].
    fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
}

/// [`DynSig`] for a [`SigSpec`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SigAdapter<S>(PhantomData<fn() -> S>);

impl<S: SigSpec> SigAdapter<S> {
    /// The adapter.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }

    fn load(sk: &[u8]) -> Result<S::SigningKey> {
        let mut lens = vec![S::SIZES.secret_key];
        lens.extend(S::SIZES.expanded_secret_key);
        check_len("secret key", sk, &lens)?;
        S::load(sk)
    }

    fn check_context(ctx: &[u8]) -> Result<()> {
        let max = S::SIZES.max_context;
        if ctx.len() > max {
            return Err(Error::Invalid(format!(
                "context: at most {max} bytes, got {}",
                ctx.len()
            )));
        }
        Ok(())
    }

    fn sign_with(
        sk: &[u8],
        ctx: &[u8],
        msg: &[u8],
        rng: Option<&mut dyn CalcRng>,
    ) -> Result<Vec<u8>> {
        Self::check_context(ctx)?;
        let sk = Self::load(sk)?;
        S::sign(&sk, ctx, msg, rng)
            .ok_or_else(|| Error::Invalid(format!("{}: signing failed", S::NAME)))
    }
}

impl<S: SigSpec> DynSig for SigAdapter<S> {
    fn name(&self) -> &str {
        S::NAME
    }

    fn sizes(&self) -> SigSizes {
        S::SIZES
    }

    fn secret_key_form(&self) -> &'static str {
        S::SECRET_KEY_FORM
    }

    fn kat_context(&self) -> KatContext {
        S::KAT_CONTEXT
    }

    fn keygen(&self, rng: &mut dyn CalcRng) -> Result<(Secret, Vec<u8>)> {
        let sk = S::generate(rng);
        let pk = S::public_key(&S::load(&sk)?);
        Ok((sk, pk))
    }

    fn sign(&self, sk: &[u8], ctx: &[u8], msg: &[u8], rng: &mut dyn CalcRng) -> Result<Vec<u8>> {
        Self::sign_with(sk, ctx, msg, Some(rng))
    }

    fn sign_deterministic(&self, sk: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        Self::sign_with(sk, ctx, msg, None)
    }

    fn verify(&self, pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        check_len("public key", pk, &[S::SIZES.public_key])?;
        check_len("signature", sig, &[S::SIZES.signature])?;
        Self::check_context(ctx)?;
        S::verify(pk, ctx, msg, sig)
    }

    fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>> {
        Ok(S::public_key(&Self::load(sk)?))
    }

    fn expanded_secret_key(&self, sk: &[u8]) -> Result<Secret> {
        S::expanded(&Self::load(sk)?)
            .ok_or_else(|| Error::Unsupported(format!("{}: expanded secret keys", S::NAME)))
    }
}

/// Seed length of HAETAE keys.
const HAETAE_SEED: usize = 32;

macro_rules! haetae_spec {
    ($($p:ty => $name:literal),*) => {$(
        impl SigSpec for $p {
            const NAME: &'static str = $name;
            const SIZES: SigSizes = SigSizes {
                public_key: <$p as haetae_sig::ParameterSet>::VK_BYTES,
                secret_key: HAETAE_SEED,
                expanded_secret_key: Some(<$p as haetae_sig::ParameterSet>::SK_BYTES),
                signature: <$p as haetae_sig::ParameterSet>::SIG_BYTES,
                max_context: 255,
                sign_random: 32,
            };
            const SECRET_KEY_FORM: &'static str = "seed";
            const KAT_CONTEXT: KatContext = KatContext::Drbg;

            type SigningKey = haetae_sig::ExpandedSigningKey<$p>;

            fn generate(rng: &mut dyn CalcRng) -> Secret {
                // The library draws the seed with one call of 32 bytes, too.
                let mut seed = Zeroizing::new(vec![0; HAETAE_SEED]);
                rng.fill(&mut seed);
                seed
            }

            fn load(sk: &[u8]) -> Result<Self::SigningKey> {
                if let Ok(seed) = <[u8; HAETAE_SEED]>::try_from(sk) {
                    let seed = Zeroizing::new(seed);
                    return Ok(haetae_sig::SigningKey::<$p>::from_seed(&seed).to_expanded());
                }
                sk.try_into()
                    .ok()
                    .and_then(|sk| haetae_sig::ExpandedSigningKey::from_expanded_bytes(sk).ok())
                    .ok_or_else(|| Error::Invalid(format!("{}: secret key rejected", $name)))
            }

            fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
                sk.verifying_key().as_bytes().to_vec()
            }

            fn expanded(sk: &Self::SigningKey) -> Option<Secret> {
                Some(Zeroizing::new(sk.to_expanded_bytes().to_vec()))
            }

            fn sign(
                sk: &Self::SigningKey,
                ctx: &[u8],
                msg: &[u8],
                rng: Option<&mut dyn CalcRng>,
            ) -> Option<Vec<u8>> {
                match rng {
                    Some(rng) => sk.try_sign_with_context_rng(&mut Bridge(rng), ctx, msg),
                    None => sk.sign_with_context(ctx, msg),
                }
                .ok()
                .map(|s| s.as_bytes().to_vec())
            }

            fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
                let pk = haetae_sig::VerifyingKey::<$p>::try_from(pk)
                    .map_err(|_| Error::Invalid(format!("{}: public key rejected", $name)))?;
                let sig = haetae_sig::Signature::<$p>::try_from(sig).map_err(|_| Error::BadSignature)?;
                pk.verify_with_context(ctx, msg, &sig).map_err(|_| Error::BadSignature)
            }
        }
    )*};
}

haetae_spec!(
    haetae_sig::Haetae2 => "haetae-2",
    haetae_sig::Haetae3 => "haetae-3",
    haetae_sig::Haetae5 => "haetae-5"
);

macro_rules! aimer_spec {
    ($($p:ty => $name:literal),*) => {$(
        impl SigSpec for $p {
            const NAME: &'static str = $name;
            const SIZES: SigSizes = SigSizes {
                public_key: <$p as aimer_sig::ParameterSet>::VK_BYTES,
                secret_key: <$p as aimer_sig::ParameterSet>::SK_BYTES,
                expanded_secret_key: None,
                signature: <$p as aimer_sig::ParameterSet>::SIG_BYTES,
                max_context: 255,
                sign_random: <$p as aimer_sig::ParameterSet>::SECURITY_BITS / 8,
            };
            // There is no key seed: the C and KAT format is the only one.
            const SECRET_KEY_FORM: &'static str = "pt|iv|ct";
            const KAT_CONTEXT: KatContext = KatContext::Empty;

            type SigningKey = aimer_sig::SigningKey<$p>;

            fn generate(rng: &mut dyn CalcRng) -> Secret {
                let sk = aimer_sig::SigningKey::<$p>::generate(&mut Bridge(rng));
                Zeroizing::new(sk.to_bytes().to_vec())
            }

            fn load(sk: &[u8]) -> Result<Self::SigningKey> {
                aimer_sig::SigningKey::try_from(sk).map_err(|_| {
                    Error::Invalid(format!("{}: secret key rejected (pt, iv and ct do not belong together)", $name))
                })
            }

            fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
                sk.verifying_key().as_bytes().to_vec()
            }

            fn expanded(_: &Self::SigningKey) -> Option<Secret> {
                None
            }

            fn sign(
                sk: &Self::SigningKey,
                ctx: &[u8],
                msg: &[u8],
                rng: Option<&mut dyn CalcRng>,
            ) -> Option<Vec<u8>> {
                match rng {
                    Some(rng) => sk.try_sign_with_context_rng(&mut Bridge(rng), ctx, msg),
                    None => sk.sign_with_context(ctx, msg),
                }
                .ok()
                .map(|s| s.as_bytes().to_vec())
            }

            fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
                let pk = aimer_sig::VerifyingKey::<$p>::try_from(pk)
                    .map_err(|_| Error::Invalid(format!("{}: public key rejected", $name)))?;
                let sig = aimer_sig::Signature::<$p>::try_from(sig).map_err(|_| Error::BadSignature)?;
                pk.verify_with_context(ctx, msg, &sig).map_err(|_| Error::BadSignature)
            }
        }
    )*};
}

aimer_spec!(
    aimer_sig::Aimer128f => "aimer-128f",
    aimer_sig::Aimer128s => "aimer-128s",
    aimer_sig::Aimer192f => "aimer-192f",
    aimer_sig::Aimer192s => "aimer-192s",
    aimer_sig::Aimer256f => "aimer-256f",
    aimer_sig::Aimer256s => "aimer-256s"
);
