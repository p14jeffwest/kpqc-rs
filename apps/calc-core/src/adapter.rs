//! One generic adapter from the RustCrypto `kem` 0.3 traits to [`DynKem`].
//!
//! Any `K: kem::Kem` whose decapsulation key is created from a seed (`KeyInit`, so
//! `K: FromSeed`) becomes a [`DynKem`] through [`KemAdapter<K>`]. The few things the
//! `kem` traits do not cover (the name, exporting the seed, the expanded key format)
//! come from the small [`KemSpec`] hook. Gaps found here are recorded in
//! `docs/calc/API-feedback.md`.

use crate::rng::Bridge;
use crate::{CalcRng, DynKem, Error, KemSizes, Result, Secret, check_len};
use core::marker::PhantomData;
use hybrid_array::{Array, ArraySize};
use kem::{
    Ciphertext, Decapsulator, Encapsulate, FromSeed, Generate, Kem, KeyExport, KeySizeUser,
    TryDecapsulate, TryKeyInit,
};
use zeroize::Zeroizing;

/// Seed of a KEM (the calculator's secret key format).
pub type SeedOf<K> = Array<u8, <K as FromSeed>::SeedSize>;

/// What the `kem` 0.3 traits do not provide.
pub trait KemSpec: Kem + FromSeed {
    /// Calculator name (`smaug-t-3`).
    const NAME: &'static str;

    /// Bytes of the message `m` that encapsulation draws.
    const MSG_LEN: usize = 32;

    /// A changed ciphertext is an error instead of another shared key.
    const EXPLICIT_REJECTION: bool = false;

    /// Decapsulation key loaded from the expanded format. Some crates use the same type
    /// as for the seed format, some a separate one.
    type Expanded: Decapsulator<Kem = Self> + TryDecapsulate;

    /// The seed the decapsulation key was made from, if known.
    fn export_seed(dk: &Self::DecapsulationKey) -> Option<Zeroizing<SeedOf<Self>>>;

    /// Length of the expanded (C, KAT) secret key, if supported.
    fn expanded_len() -> Option<usize> {
        None
    }

    /// The expanded (C, KAT) secret key, if supported.
    fn to_expanded(_dk: &Self::DecapsulationKey) -> Option<Secret> {
        None
    }

    /// Loads an expanded secret key of length [`Self::expanded_len`].
    ///
    /// # Errors
    /// [`Error::Unsupported`] by default; [`Error::Invalid`] if the key is rejected.
    fn from_expanded(_bytes: &[u8]) -> Result<Self::Expanded> {
        Err(Error::Unsupported(format!(
            "{}: expanded secret keys",
            Self::NAME
        )))
    }
}

/// The generic adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct KemAdapter<K>(PhantomData<K>);

impl<K> KemAdapter<K> {
    /// The adapter for `K`.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

type EkOf<K> = <K as Kem>::EncapsulationKey;
type PkSize<K> = <EkOf<K> as KeySizeUser>::KeySize;

fn size<N: ArraySize>() -> usize {
    N::USIZE
}

/// A loaded decapsulation key, by input format.
enum LoadedKey<K: KemSpec> {
    Seed(K::DecapsulationKey),
    Expanded(K::Expanded),
}

fn decapsulate<K: KemSpec, D: Decapsulator<Kem = K> + TryDecapsulate>(
    dk: &D,
    ct: &Ciphertext<K>,
) -> Result<Secret> {
    let ss = dk
        .try_decapsulate(ct)
        .map_err(|e| Error::Invalid(format!("{}: {e}", K::NAME)))?;
    let ss = Zeroizing::new(ss);
    Ok(Zeroizing::new(ss.to_vec()))
}

impl<K: KemSpec> KemAdapter<K> {
    fn seed_len() -> usize {
        size::<K::SeedSize>()
    }

    fn sk_lens() -> Vec<usize> {
        let mut v = vec![Self::seed_len()];
        v.extend(K::expanded_len());
        v
    }

    fn load_dk(sk: &[u8]) -> Result<LoadedKey<K>> {
        check_len("secret key", sk, &Self::sk_lens())?;
        if sk.len() == Self::seed_len() {
            let seed = Zeroizing::new(
                SeedOf::<K>::try_from(sk).map_err(|_| Error::Invalid("seed".into()))?,
            );
            Ok(LoadedKey::Seed(K::from_seed(&seed).0))
        } else {
            K::from_expanded(sk).map(LoadedKey::Expanded)
        }
    }

    fn load_ek(pk: &[u8]) -> Result<EkOf<K>> {
        check_len("public key", pk, &[size::<PkSize<K>>()])?;
        let arr = Array::<u8, PkSize<K>>::try_from(pk)
            .map_err(|_| Error::Invalid("public key".into()))?;
        <EkOf<K> as TryKeyInit>::new(&arr)
            .map_err(|_| Error::Invalid(format!("{}: public key rejected", K::NAME)))
    }
}

impl<K: KemSpec> DynKem for KemAdapter<K> {
    fn name(&self) -> &str {
        K::NAME
    }

    fn sizes(&self) -> KemSizes {
        KemSizes {
            public_key: size::<PkSize<K>>(),
            secret_key: Self::seed_len(),
            expanded_secret_key: K::expanded_len(),
            ciphertext: size::<K::CiphertextSize>(),
            shared_key: size::<K::SharedKeySize>(),
            encap_random: K::MSG_LEN,
        }
    }

    fn explicit_rejection(&self) -> bool {
        K::EXPLICIT_REJECTION
    }

    fn keygen(&self, rng: &mut dyn CalcRng) -> Result<(Secret, Vec<u8>)> {
        // `Generate` draws randomness in the same pattern as the C reference, which
        // keeps KAT replay with the CTR_DRBG exact.
        let dk = K::DecapsulationKey::generate_from_rng(&mut Bridge(rng));
        let seed = K::export_seed(&dk)
            .ok_or_else(|| Error::Unsupported(format!("{}: seed export", K::NAME)))?;
        let pk = dk.encapsulation_key().to_bytes().to_vec();
        Ok((Zeroizing::new(seed.to_vec()), pk))
    }

    fn encap(&self, pk: &[u8], rng: &mut dyn CalcRng) -> Result<(Vec<u8>, Secret)> {
        let ek = Self::load_ek(pk)?;
        let (ct, ss) = ek.encapsulate_with_rng(&mut Bridge(rng));
        let ss = Zeroizing::new(ss);
        Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
    }

    fn decap(&self, sk: &[u8], ct: &[u8]) -> Result<Secret> {
        check_len("ciphertext", ct, &[size::<K::CiphertextSize>()])?;
        let dk = Self::load_dk(sk)?;
        let ct = Ciphertext::<K>::try_from(ct).map_err(|_| Error::Invalid("ciphertext".into()))?;
        match &dk {
            LoadedKey::Seed(dk) => decapsulate::<K, _>(dk, &ct),
            LoadedKey::Expanded(dk) => decapsulate::<K, _>(dk, &ct),
        }
    }

    fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>> {
        let ek = match &Self::load_dk(sk)? {
            LoadedKey::Seed(dk) => dk.encapsulation_key().to_bytes(),
            LoadedKey::Expanded(dk) => dk.encapsulation_key().to_bytes(),
        };
        Ok(ek.to_vec())
    }

    fn expanded_secret_key(&self, sk: &[u8]) -> Result<Secret> {
        match Self::load_dk(sk)? {
            LoadedKey::Seed(dk) => K::to_expanded(&dk)
                .ok_or_else(|| Error::Unsupported(format!("{}: expanded secret keys", K::NAME))),
            // Loaded, so valid: it already is the expanded form.
            LoadedKey::Expanded(_) => Ok(Zeroizing::new(sk.to_vec())),
        }
    }
}

macro_rules! smaug_spec {
    ($($p:ty => $name:literal),*) => {$(
        impl KemSpec for $p {
            const NAME: &'static str = $name;
            const MSG_LEN: usize = <$p as smaug_t::ParameterSet>::MSG_BYTES;
            type Expanded = Self::DecapsulationKey;

            fn export_seed(dk: &Self::DecapsulationKey) -> Option<Zeroizing<SeedOf<Self>>> {
                // `smaug-t` 0.1 has no `KeyExport` on the decapsulation key
                // (docs/calc/API-feedback.md F-1).
                dk.to_seed().map(Zeroizing::new)
            }

            fn expanded_len() -> Option<usize> {
                Some(<$p as smaug_t::ParameterSet>::SK_BYTES)
            }

            fn to_expanded(dk: &Self::DecapsulationKey) -> Option<Secret> {
                Some(Zeroizing::new(dk.to_expanded_bytes().to_vec()))
            }

            fn from_expanded(bytes: &[u8]) -> Result<Self::DecapsulationKey> {
                let arr = Zeroizing::new(
                    Array::<u8, <$p as smaug_t::ParameterSet>::SecretKeySize>::try_from(bytes)
                        .map_err(|_| Error::Invalid("expanded secret key".into()))?,
                );
                smaug_t::DecapsulationKey::<$p>::from_expanded_bytes(&arr)
                    .map_err(|_| Error::Invalid(format!("{}: expanded secret key rejected", $name)))
            }
        }
    )*};
}

smaug_spec!(
    smaug_t::SmaugT1 => "smaug-t-1",
    smaug_t::SmaugT3 => "smaug-t-3",
    smaug_t::SmaugT5 => "smaug-t-5",
    smaug_t::SmaugTiMER => "smaug-t-timer"
);

macro_rules! mlkem_spec {
    ($($p:ty => $name:literal),*) => {$(
        impl KemSpec for $p {
            const NAME: &'static str = $name;
            type Expanded = Self::DecapsulationKey;

            fn export_seed(dk: &Self::DecapsulationKey) -> Option<Zeroizing<SeedOf<Self>>> {
                Some(Zeroizing::new(KeyExport::to_bytes(dk)))
            }
        }
    )*};
}

mlkem_spec!(
    ml_kem::MlKem512 => "ml-kem-512",
    ml_kem::MlKem768 => "ml-kem-768",
    ml_kem::MlKem1024 => "ml-kem-1024"
);

macro_rules! ntruplus_spec {
    ($($p:ty => $name:literal),*) => {$(
        impl KemSpec for $p {
            const NAME: &'static str = $name;
            const MSG_LEN: usize = <$p as ntru_plus::ParameterSet>::MSG_BYTES;
            const EXPLICIT_REJECTION: bool = true;
            type Expanded = ntru_plus::ExpandedDecapsulationKey<$p>;

            fn export_seed(dk: &Self::DecapsulationKey) -> Option<Zeroizing<SeedOf<Self>>> {
                Some(Zeroizing::new(KeyExport::to_bytes(dk)))
            }

            fn expanded_len() -> Option<usize> {
                Some(<$p as ntru_plus::ParameterSet>::SK_BYTES)
            }

            fn to_expanded(dk: &Self::DecapsulationKey) -> Option<Secret> {
                Some(Zeroizing::new(dk.to_expanded_bytes().to_vec()))
            }

            fn from_expanded(bytes: &[u8]) -> Result<Self::Expanded> {
                let arr = Zeroizing::new(
                    Array::<u8, <$p as ntru_plus::ParameterSet>::ExpandedKeySize>::try_from(bytes)
                        .map_err(|_| Error::Invalid("expanded secret key".into()))?,
                );
                ntru_plus::ExpandedDecapsulationKey::<$p>::from_expanded_bytes(&arr)
                    .map_err(|_| Error::Invalid(format!("{}: expanded secret key rejected", $name)))
            }
        }
    )*};
}

ntruplus_spec!(
    ntru_plus::NtruPlus768 => "ntru-plus-768",
    ntru_plus::NtruPlus864 => "ntru-plus-864",
    ntru_plus::NtruPlus1152 => "ntru-plus-1152"
);
