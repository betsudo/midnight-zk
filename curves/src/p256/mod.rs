// This file is part of MIDNIGHT-ZK.
// Copyright (C) 2025 Midnight Foundation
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

//! secp256r1 points backed by RustCrypto with Ledger 9 field and group traits.

mod base;
mod scalar;
#[cfg(test)]
mod tests;

pub use base::Fp;
pub use scalar::Fq;

use core::{
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};
use ff::{Field, PrimeField};
use generic_array::{typenum::U33, GenericArray};
use group::{
    cofactor::CofactorGroup,
    prime::{PrimeCurve, PrimeCurveAffine, PrimeGroup},
    Curve, Group, GroupEncoding,
};
use p256::{
    elliptic_curve::{
        group::{Group as BackendGroup, GroupEncoding as BackendEncoding},
        point::AffineCoordinates,
        sec1::{FromSec1Point, ToSec1Point},
        zeroize::DefaultIsZeroes,
        BatchNormalize,
    },
    AffinePoint, NistP256, ProjectivePoint, Sec1Point,
};
use primeorder::PrimeCurveParams;
use rand_core::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

/// secp256r1 point in projective coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct P256(ProjectivePoint);

/// secp256r1 point in affine coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct P256Affine(AffinePoint);

impl P256 {
    /// Additive identity.
    pub const IDENTITY: Self = Self(ProjectivePoint::IDENTITY);
    /// Generator of the prime-order group.
    pub const GENERATOR: Self = Self(ProjectivePoint::GENERATOR);

    /// Convert to affine coordinates.
    pub fn to_affine(&self) -> P256Affine {
        P256Affine(self.0.to_affine())
    }
}

impl P256Affine {
    /// Additive identity.
    pub const IDENTITY: Self = Self(AffinePoint::IDENTITY);
    /// Generator of the prime-order group.
    pub const GENERATOR: Self = Self(AffinePoint::GENERATOR);
}

macro_rules! point_traits {
    ($name:ident, $inner:ident) => {
        impl AsRef<$inner> for $name {
            fn as_ref(&self) -> &$inner {
                &self.0
            }
        }

        impl From<$inner> for $name {
            fn from(point: $inner) -> Self {
                Self(point)
            }
        }

        impl From<$name> for $inner {
            fn from(point: $name) -> Self {
                point.0
            }
        }

        impl DefaultIsZeroes for $name {}

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, rhs: &Self) -> Choice {
                self.0.ct_eq(&rhs.0)
            }
        }

        impl ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self($inner::conditional_select(&a.0, &b.0, choice))
            }
        }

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

        impl GroupEncoding for $name {
            type Repr = GenericArray<u8, U33>;

            fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
                let bytes: [u8; 33] = (*bytes).into();
                <$inner as BackendEncoding>::from_bytes(&bytes.into()).map(Self)
            }

            fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
                Self::from_bytes(bytes)
            }

            fn to_bytes(&self) -> Self::Repr {
                let bytes: [u8; 33] = <$inner as BackendEncoding>::to_bytes(&self.0).into();
                bytes.into()
            }
        }
    };
}

point_traits!(P256, ProjectivePoint);
point_traits!(P256Affine, AffinePoint);

impl Group for P256 {
    type Scalar = Fq;

    fn random(mut rng: impl RngCore) -> Self {
        Self::GENERATOR * Fq::random(&mut rng)
    }

    fn identity() -> Self {
        Self::IDENTITY
    }

    fn generator() -> Self {
        Self::GENERATOR
    }

    fn is_identity(&self) -> Choice {
        BackendGroup::is_identity(&self.0)
    }

    fn double(&self) -> Self {
        Self(BackendGroup::double(&self.0))
    }
}

impl Curve for P256 {
    type AffineRepr = P256Affine;

    fn to_affine(&self) -> P256Affine {
        P256::to_affine(self)
    }

    fn batch_normalize(points: &[Self], affine: &mut [P256Affine]) {
        assert_eq!(points.len(), affine.len());
        let points: Vec<_> = points.iter().map(|point| point.0).collect();
        let normalized =
            <ProjectivePoint as BatchNormalize<[ProjectivePoint]>>::batch_normalize(&points);
        for (out, point) in affine.iter_mut().zip(normalized) {
            *out = P256Affine(point);
        }
    }
}

impl PrimeGroup for P256 {}

impl PrimeCurve for P256 {
    type Affine = P256Affine;
}

impl PrimeCurveAffine for P256Affine {
    type Scalar = Fq;
    type Curve = P256;

    fn identity() -> Self {
        Self::IDENTITY
    }

    fn generator() -> Self {
        Self::GENERATOR
    }

    fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    fn to_curve(&self) -> P256 {
        P256(self.0.into())
    }
}

impl CofactorGroup for P256 {
    type Subgroup = Self;

    fn clear_cofactor(&self) -> Self {
        *self
    }

    fn into_subgroup(self) -> CtOption<Self> {
        CtOption::new(self, Choice::from(1))
    }

    fn is_torsion_free(&self) -> Choice {
        Choice::from(1)
    }
}

macro_rules! point_add_sub {
    ($rhs:ident) => {
        impl Add<&$rhs> for &P256 {
            type Output = P256;

            fn add(self, rhs: &$rhs) -> P256 {
                P256(self.0 + rhs.0)
            }
        }

        impl Sub<&$rhs> for &P256 {
            type Output = P256;

            fn sub(self, rhs: &$rhs) -> P256 {
                P256(self.0 - rhs.0)
            }
        }

        impl AddAssign<&$rhs> for P256 {
            fn add_assign(&mut self, rhs: &$rhs) {
                self.0 += rhs.0;
            }
        }

        impl SubAssign<&$rhs> for P256 {
            fn sub_assign(&mut self, rhs: &$rhs) {
                self.0 -= rhs.0;
            }
        }

        impl_add_sub!(P256, $rhs);
        impl_add_sub_assign!(P256, $rhs);
    };
}
point_add_sub!(P256);
point_add_sub!(P256Affine);

impl Mul<&Fq> for &P256 {
    type Output = P256;

    fn mul(self, rhs: &Fq) -> P256 {
        P256(self.0 * rhs.0)
    }
}
impl_mul!(P256, Fq);

impl Mul<&Fq> for &P256Affine {
    type Output = P256;

    fn mul(self, rhs: &Fq) -> P256 {
        P256(self.0 * rhs.0)
    }
}
impl_mul!(P256Affine, Fq, P256);

impl MulAssign<&Fq> for P256 {
    fn mul_assign(&mut self, rhs: &Fq) {
        self.0 *= rhs.0;
    }
}
impl_mul_assign!(P256, Fq);

impl Sum for P256 {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, Add::add)
    }
}

impl<'a> Sum<&'a P256> for P256 {
    fn sum<I: Iterator<Item = &'a P256>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl From<P256Affine> for P256 {
    fn from(affine: P256Affine) -> Self {
        affine.to_curve()
    }
}

impl From<&P256Affine> for P256 {
    fn from(affine: &P256Affine) -> Self {
        affine.to_curve()
    }
}

impl From<P256> for P256Affine {
    fn from(point: P256) -> Self {
        point.to_affine()
    }
}

impl From<&P256> for P256Affine {
    fn from(point: &P256) -> Self {
        point.to_affine()
    }
}

/// Returns the affine x-coordinate as an Fp element.
pub fn affine_x(point: &P256Affine) -> Fp {
    let bytes: [u8; 32] = point.0.x().into();
    Fp::from_repr(bytes.into()).expect("valid affine x coordinate")
}

/// Returns the affine y-coordinate as an Fp element.
pub fn affine_y(point: &P256Affine) -> Fp {
    let encoded = point.0.to_sec1_point(false);
    let bytes: [u8; 32] = (*encoded.y().expect("uncompressed point has y coordinate")).into();
    Fp::from_repr(bytes.into()).expect("valid affine y coordinate")
}

/// Constructs an affine point from x and y field elements.
pub fn affine_from_xy(x: Fp, y: Fp) -> Option<P256Affine> {
    let x: [u8; 32] = x.to_repr().into();
    let y: [u8; 32] = y.to_repr().into();
    let encoded = Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
    AffinePoint::from_sec1_point(&encoded).into_option().map(P256Affine)
}

/// P-256 curve coefficient a.
pub const CURVE_A: Fp = Fp(<NistP256 as PrimeCurveParams>::EQUATION_A);

/// P-256 curve coefficient b.
pub const CURVE_B: Fp = Fp(<NistP256 as PrimeCurveParams>::EQUATION_B);
