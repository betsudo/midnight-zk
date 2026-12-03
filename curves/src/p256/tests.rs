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

use super::*;
use rand_core::SeedableRng;
use rand_xorshift::XorShiftRng;

/// Compare with the seeded bytes of the previous Ledger 9 backend.
#[test]
fn seeded_fields_and_point_match_ledger9() {
    let mut rng = XorShiftRng::from_seed([0x42; 16]);
    for expected in [
        "1a484212424842421a4242124242424288d04042da8010121042421248424242",
        "181ec2064a58429090da1090d89a10c01c6e34d698fc3654d468e4420afc6606",
    ] {
        let field = Fp::random(&mut rng);
        let repr = field.to_repr();
        assert_eq!(hex::encode(repr), expected);
        assert_eq!(Fp::from_repr(repr).unwrap(), field);
    }
    let scalar = Fq::random(&mut rng);
    assert_eq!(
        hex::encode(scalar.to_repr()),
        "543657739ad666908aaea5f1189a12c0d8f13d0a032449acfe1e4470b488d224"
    );
    let point = P256::generator() * scalar;
    assert_eq!(
        hex::encode(point.to_bytes()),
        "029311e326aa077bd6dbf3f290062be1310fe83e2e149f9c0ac2bd9b7c48a2a73e"
    );
    assert_eq!(P256::from_bytes(&point.to_bytes()).unwrap(), point);
    let affine = point.to_affine();
    assert_eq!(
        affine_from_xy(affine_x(&affine), affine_y(&affine)),
        Some(affine)
    );
}

#[test]
fn identity_and_checked_encodings_preserve_the_old_contract() {
    let identity = P256::identity();
    let zero = [0; 33].into();
    assert_eq!(identity.to_bytes(), zero);
    assert_eq!(P256::from_bytes(&zero).unwrap(), identity);
    assert_eq!(
        P256Affine::from_bytes(&zero).unwrap(),
        P256Affine::identity()
    );
    let invalid = [0xff; 33].into();
    assert!(bool::from(P256::from_bytes(&invalid).is_none()));
    assert!(bool::from(P256::from_bytes_unchecked(&invalid).is_none()));
    assert!(bool::from(
        P256Affine::from_bytes_unchecked(&invalid).is_none()
    ));
    assert!(bool::from(Fp::from_repr([0xff; 32].into()).is_none()));
    assert!(bool::from(Fq::from_repr([0xff; 32].into()).is_none()));

    let points = [P256::generator(), identity, P256::generator().double()];
    let mut normalized = [P256Affine::identity(); 3];
    P256::batch_normalize(&points, &mut normalized);
    for (point, affine) in points.iter().zip(normalized.iter()) {
        assert_eq!(affine.to_curve(), *point);
        assert_eq!(point.clear_cofactor(), *point);
        assert_eq!(point.into_subgroup().unwrap(), *point);
        assert!(bool::from(point.is_torsion_free()));
    }
}
