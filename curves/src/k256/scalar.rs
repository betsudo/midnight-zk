// SPDX-License-Identifier: Apache-2.0

//! secp256k1 scalar with the field traits used by Ledger 9.

use core::{
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use ff::{Field, FieldBits, PrimeField, PrimeFieldBits};
use generic_array::{typenum::U32, GenericArray};
use k256::{
    elliptic_curve::{
        bigint::{ArrayEncoding, U256},
        ff::{Field as BackendField, PrimeField as BackendPrimeField},
        zeroize::DefaultIsZeroes,
        Curve,
    },
    Scalar, Secp256k1,
};
use rand_core::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

/// Scalar modulo the secp256k1 group order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Fq(pub(super) Scalar);

impl DefaultIsZeroes for Fq {}

impl AsRef<Scalar> for Fq {
    fn as_ref(&self) -> &Scalar {
        &self.0
    }
}

impl From<Scalar> for Fq {
    fn from(value: Scalar) -> Self {
        Self(value)
    }
}

impl From<Fq> for Scalar {
    fn from(value: Fq) -> Self {
        value.0
    }
}

impl ConstantTimeEq for Fq {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        self.0.ct_eq(&rhs.0)
    }
}

impl ConditionallySelectable for Fq {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(Scalar::conditional_select(&a.0, &b.0, choice))
    }
}

macro_rules! scalar_op {
    ($trait:ident, $method:ident, $assign_trait:ident, $assign:ident, $op:tt, $op_assign:tt) => {
        impl $trait<&Self> for Fq {
            type Output = Self;

            fn $method(self, rhs: &Self) -> Self {
                Self(self.0 $op rhs.0)
            }
        }

        impl $trait for Fq {
            type Output = Self;

            fn $method(self, rhs: Self) -> Self {
                self.$method(&rhs)
            }
        }

        impl $trait<Fq> for &Fq {
            type Output = Fq;

            fn $method(self, rhs: Fq) -> Fq {
                (*self).$method(&rhs)
            }
        }

        impl $trait<&Fq> for &Fq {
            type Output = Fq;

            fn $method(self, rhs: &Fq) -> Fq {
                (*self).$method(rhs)
            }
        }

        impl $assign_trait<&Self> for Fq {
            fn $assign(&mut self, rhs: &Self) {
                self.0 $op_assign rhs.0;
            }
        }

        impl $assign_trait for Fq {
            fn $assign(&mut self, rhs: Self) {
                self.$assign(&rhs);
            }
        }
    };
}

scalar_op!(Add, add, AddAssign, add_assign, +, +=);
scalar_op!(Sub, sub, SubAssign, sub_assign, -, -=);
scalar_op!(Mul, mul, MulAssign, mul_assign, *, *=);

impl Neg for Fq {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl Neg for &Fq {
    type Output = Fq;

    fn neg(self) -> Fq {
        -*self
    }
}

impl Sum for Fq {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Add::add)
    }
}

impl<'a> Sum<&'a Fq> for Fq {
    fn sum<I: Iterator<Item = &'a Fq>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for Fq {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, Mul::mul)
    }
}

impl<'a> Product<&'a Fq> for Fq {
    fn product<I: Iterator<Item = &'a Fq>>(iter: I) -> Self {
        iter.copied().product()
    }
}

impl From<u32> for Fq {
    fn from(value: u32) -> Self {
        Self(Scalar::from(value))
    }
}

impl From<u128> for Fq {
    fn from(value: u128) -> Self {
        Self(Scalar::from(value))
    }
}

impl From<u64> for Fq {
    fn from(value: u64) -> Self {
        Self(Scalar::from(value))
    }
}

impl Field for Fq {
    const ZERO: Self = Self(Scalar::ZERO);
    const ONE: Self = Self(Scalar::ONE);

    fn random(mut rng: impl RngCore) -> Self {
        // Keep the existing uniform rejection sampling and seeded byte order.
        let mut bytes = <Self as PrimeField>::Repr::default();
        loop {
            rng.fill_bytes(&mut bytes);
            if let Some(value) = Self::from_repr_vartime(bytes) {
                return value;
            }
        }
    }

    fn square(&self) -> Self {
        Self(BackendField::square(&self.0))
    }

    fn double(&self) -> Self {
        Self(BackendField::double(&self.0))
    }

    fn invert(&self) -> CtOption<Self> {
        BackendField::invert(&self.0).map(Self)
    }

    fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        let (valid, root) = BackendField::sqrt_ratio(&num.0, &div.0);
        (valid, Self(root))
    }
}

impl PrimeField for Fq {
    type Repr = GenericArray<u8, U32>;

    fn from_repr(bytes: Self::Repr) -> CtOption<Self> {
        let bytes: [u8; 32] = bytes.into();
        BackendPrimeField::from_repr(bytes.into()).map(Self)
    }

    fn to_repr(&self) -> Self::Repr {
        let bytes: [u8; 32] = BackendPrimeField::to_repr(&self.0).into();
        bytes.into()
    }

    fn is_odd(&self) -> Choice {
        BackendPrimeField::is_odd(&self.0)
    }

    const MODULUS: &'static str = <Scalar as BackendPrimeField>::MODULUS;
    const NUM_BITS: u32 = <Scalar as BackendPrimeField>::NUM_BITS;
    const CAPACITY: u32 = <Scalar as BackendPrimeField>::CAPACITY;
    const TWO_INV: Self = Self(<Scalar as BackendPrimeField>::TWO_INV);
    const MULTIPLICATIVE_GENERATOR: Self =
        Self(<Scalar as BackendPrimeField>::MULTIPLICATIVE_GENERATOR);
    const S: u32 = <Scalar as BackendPrimeField>::S;
    const ROOT_OF_UNITY: Self = Self(<Scalar as BackendPrimeField>::ROOT_OF_UNITY);
    const ROOT_OF_UNITY_INV: Self = Self(<Scalar as BackendPrimeField>::ROOT_OF_UNITY_INV);
    const DELTA: Self = Self(<Scalar as BackendPrimeField>::DELTA);
}

#[cfg(target_pointer_width = "32")]
type BitWord = u32;
#[cfg(target_pointer_width = "64")]
type BitWord = u64;

const BIT_WORD_BYTES: usize = core::mem::size_of::<BitWord>();
type ScalarWords = [BitWord; 32 / BIT_WORD_BYTES];

// RustCrypto may choose a wider arithmetic word than bitvec accepts on this
// target. Preserve the word size exposed by the original ff 0.13 interface.
fn legacy_scalar_bits(value: &U256) -> FieldBits<ScalarWords> {
    let bytes = value.to_le_byte_array();
    let words: ScalarWords = core::array::from_fn(|i| {
        let start = i * BIT_WORD_BYTES;
        let mut word = [0; BIT_WORD_BYTES];
        word.copy_from_slice(&bytes[start..start + BIT_WORD_BYTES]);
        BitWord::from_le_bytes(word)
    });
    words.into()
}

impl PrimeFieldBits for Fq {
    type ReprBits = ScalarWords;

    fn to_le_bits(&self) -> FieldBits<Self::ReprBits> {
        legacy_scalar_bits(&U256::from(&self.0))
    }

    fn char_le_bits() -> FieldBits<Self::ReprBits> {
        legacy_scalar_bits(<Secp256k1 as Curve>::ORDER.as_ref())
    }
}
