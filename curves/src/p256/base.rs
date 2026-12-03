// SPDX-License-Identifier: Apache-2.0

use p256::{elliptic_curve::hazmat::FieldArithmetic, NistP256};

legacy_rustcrypto_field!(
    /// Base field element for secp256r1.
    Fp, <NistP256 as FieldArithmetic>::FieldElement
);
