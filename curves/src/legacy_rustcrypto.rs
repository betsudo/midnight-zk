// This file is part of MIDNIGHT-ZK.
// Copyright (C) 2026 Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Shared ff 0.13 field and scalar adapters for RustCrypto 0.14.

use ff::FieldBits;
use primeorder::elliptic_curve::bigint::{ArrayEncoding, U256};

#[cfg(target_pointer_width = "32")]
type BitWord = u32;
#[cfg(target_pointer_width = "64")]
type BitWord = u64;

const BIT_WORD_BYTES: usize = core::mem::size_of::<BitWord>();
pub(crate) type ScalarWords = [BitWord; 32 / BIT_WORD_BYTES];

// RustCrypto may choose a wider arithmetic word than bitvec accepts on this
// target. Preserve the word size exposed by the original ff 0.13 interface.
pub(crate) fn legacy_scalar_bits(value: &U256) -> FieldBits<ScalarWords> {
    let bytes = value.to_le_byte_array();
    let words: ScalarWords = core::array::from_fn(|i| {
        let start = i * BIT_WORD_BYTES;
        let mut word = [0; BIT_WORD_BYTES];
        word.copy_from_slice(&bytes[start..start + BIT_WORD_BYTES]);
        BitWord::from_le_bytes(word)
    });
    words.into()
}

macro_rules! legacy_rustcrypto_field {
    ($(#[$description:meta])* $name:ident, $backend:ty) => {
        use core::{
            iter::{Product, Sum},
            ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
        };
        use ff::{Field, PrimeField};
        use generic_array::{typenum::U32, GenericArray};
        use primeorder::elliptic_curve::ff::{Field as BackendField, PrimeField as BackendPrimeField};
        use rand_core::RngCore;
        use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
        type Backend = $backend;

        $(#[$description])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        #[repr(transparent)]
        pub struct $name(pub(super) Backend);

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, rhs: &Self) -> Choice {
                self.0.ct_eq(&rhs.0)
            }
        }

        impl ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self(Backend::conditional_select(&a.0, &b.0, choice))
            }
        }

        impl Add<&$name> for &$name {
            type Output = $name;
            fn add(self, rhs: &$name) -> $name { $name(self.0 + rhs.0) }
        }

        impl Sub<&$name> for &$name {
            type Output = $name;
            fn sub(self, rhs: &$name) -> $name { $name(self.0 - rhs.0) }
        }

        impl Mul<&$name> for &$name {
            type Output = $name;
            fn mul(self, rhs: &$name) -> $name { $name(self.0 * rhs.0) }
        }

        impl AddAssign<&Self> for $name {
            fn add_assign(&mut self, rhs: &Self) { self.0 += rhs.0; }
        }
        impl SubAssign<&Self> for $name {
            fn sub_assign(&mut self, rhs: &Self) { self.0 -= rhs.0; }
        }
        impl MulAssign<&Self> for $name {
            fn mul_assign(&mut self, rhs: &Self) { self.0 *= rhs.0; }
        }

        impl_add_sub!($name);
        impl_add_sub_assign!($name);
        impl_mul!($name);
        impl_mul_assign!($name);

        impl Neg for $name {
            type Output = Self;

            fn neg(self) -> Self {
                Self(-self.0)
            }
        }

        impl Neg for &$name {
            type Output = $name;

            fn neg(self) -> $name {
                -*self
            }
        }

        impl Sum for $name {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, Add::add)
            }
        }

        impl<'a> Sum<&'a $name> for $name {
            fn sum<I: Iterator<Item = &'a $name>>(iter: I) -> Self {
                iter.copied().sum()
            }
        }

        impl Product for $name {
            fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, Mul::mul)
            }
        }

        impl<'a> Product<&'a $name> for $name {
            fn product<I: Iterator<Item = &'a $name>>(iter: I) -> Self {
                iter.copied().product()
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(Backend::from(value))
            }
        }

        impl Field for $name {
            const ZERO: Self = Self(Backend::ZERO);
            const ONE: Self = Self(Backend::ONE);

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

        impl PrimeField for $name {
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

            const MODULUS: &'static str = <Backend as BackendPrimeField>::MODULUS;
            const NUM_BITS: u32 = <Backend as BackendPrimeField>::NUM_BITS;
            const CAPACITY: u32 = <Backend as BackendPrimeField>::CAPACITY;
            const TWO_INV: Self = Self(<Backend as BackendPrimeField>::TWO_INV);
            const MULTIPLICATIVE_GENERATOR: Self =
                Self(<Backend as BackendPrimeField>::MULTIPLICATIVE_GENERATOR);
            const S: u32 = <Backend as BackendPrimeField>::S;
            const ROOT_OF_UNITY: Self = Self(<Backend as BackendPrimeField>::ROOT_OF_UNITY);
            const ROOT_OF_UNITY_INV: Self = Self(<Backend as BackendPrimeField>::ROOT_OF_UNITY_INV);
            const DELTA: Self = Self(<Backend as BackendPrimeField>::DELTA);
        }

    };
}
macro_rules! legacy_rustcrypto_scalar {
    ($(#[$description:meta])* $name:ident, $backend:ty, $curve:ty) => {
        legacy_rustcrypto_field!($(#[$description])* $name, $backend);
        use ff::{FieldBits, PrimeFieldBits};
        use primeorder::elliptic_curve::{bigint::U256, zeroize::DefaultIsZeroes, Curve};

        impl DefaultIsZeroes for $name {}

        impl AsRef<Backend> for $name {
            fn as_ref(&self) -> &Backend {
                &self.0
            }
        }

        impl From<Backend> for $name {
            fn from(value: Backend) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Backend {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl From<u32> for $name {
            fn from(value: u32) -> Self {
                Self(Backend::from(value))
            }
        }

        impl From<u128> for $name {
            fn from(value: u128) -> Self {
                Self(Backend::from(value))
            }
        }

        impl PrimeFieldBits for $name {
            type ReprBits = crate::legacy_rustcrypto::ScalarWords;

            fn to_le_bits(&self) -> FieldBits<Self::ReprBits> {
                crate::legacy_rustcrypto::legacy_scalar_bits(&U256::from(&self.0))
            }

            fn char_le_bits() -> FieldBits<Self::ReprBits> {
                crate::legacy_rustcrypto::legacy_scalar_bits(<$curve as Curve>::ORDER.as_ref())
            }
        }
    };
}
