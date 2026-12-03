//! We implement the multi-open technique developed in Halo 2. It is designed to
//! efficiently open multiple polynomials at multiple points while minimizing
//! proof size and verification time. In a nutshell, multiple opening queries
//! are batched into a single query by combining the target
//! polynomials/commitments and evaluation points using verifier-chosen
//! random scalars.
//!
//! For a more detailed explanation, see the [Halo 2 Book](https://zcash.github.io/halo2/design/proving-system/multipoint-opening.html) on Multipoint Openings.

use std::marker::PhantomData;

use midnight_curves::pairing::Engine;

#[cfg(all(feature = "native-memory", not(target_family = "wasm")))]
pub mod authenticated_srs;

/// Storage backing for SRS bases (owned `Vec` vs mmap view).
pub(crate) mod bases;
/// Multiscalar multiplication engines
pub mod msm;
/// KZG commitment scheme
pub mod params;
mod utils;

use std::{fmt::Debug, hash::Hash, io};

use ff::Field;
use group::Group;
use midnight_curves::pairing::MultiMillerLoop;
use rand_core::OsRng;

#[cfg(feature = "truncated-challenges")]
use crate::utils::arithmetic::{truncate, truncated_powers};
use crate::{
    poly::{
        Coeff, Error, LagrangeCoeff, Polynomial, ProverQuery,
        commitment::{MultiOpenError, Params, PolynomialCommitmentScheme},
        kzg::{
            msm::{DualMSM, MSMKZG, msm_specific},
            params::{ParamsKZG, ParamsVerifierKZG},
            utils::construct_intermediate_sets,
        },
        polynomial_inner_product,
        query::{CommitmentLabel, VerifierQuery},
    },
    transcript::{Hashable, Sampleable, Transcript},
    utils::{
        arithmetic::{
            CurveAffine, CurveExt, MSM, eval_polynomial, evals_inner_product, inner_product,
            lagrange_interpolate, msm_inner_product, powers,
        },
        helpers::ProcessedSerdeObject,
    },
};

fn commit_with_basis<C: CurveAffine>(
    scalars: &[C::Scalar],
    basis: &bases::BasesStorage<C::Curve>,
) -> io::Result<C::Curve> {
    assert!(basis.len() >= scalars.len());
    #[cfg(all(feature = "native-memory", not(target_family = "wasm")))]
    if let bases::BasesStorage::Authenticated(basis) = basis {
        // Match the existing benchmark CPU MSM limit.
        let mut points = vec![C::Curve::identity(); scalars.len().min(1 << 16)];
        let mut result = C::Curve::identity();
        if !scalars.is_empty() {
            basis.read_slices(&mut points, scalars.len(), |start, points| {
                result += msm_specific::<C>(&scalars[start..start + points.len()], points);
            })?;
        }
        return Ok(result);
    }
    Ok(msm_specific::<C>(scalars, &basis[..scalars.len()]))
}

#[derive(Clone, Debug)]
/// KZG verifier
pub struct KZGCommitmentScheme<E: Engine> {
    _marker: PhantomData<E>,
}

impl<E: MultiMillerLoop> PolynomialCommitmentScheme<E::Fr> for KZGCommitmentScheme<E>
where
    E::G1: Default + CurveExt<ScalarExt = E::Fr> + ProcessedSerdeObject,
    E::G1Affine: Default + CurveAffine<ScalarExt = E::Fr, CurveExt = E::G1>,
{
    type Parameters = ParamsKZG<E>;
    type VerifierParameters = ParamsVerifierKZG<E>;
    type Commitment = E::G1;
    type VerificationGuard = DualMSM<E>;

    fn gen_params(k: u32) -> Self::Parameters {
        ParamsKZG::unsafe_setup(k, OsRng)
    }

    fn get_verifier_params(params: &Self::Parameters) -> Self::VerifierParameters {
        params.verifier_params()
    }

    fn commit(
        params: &Self::Parameters,
        polynomial: &Polynomial<E::Fr, Coeff>,
    ) -> Self::Commitment {
        Self::try_commit(params, polynomial).expect("KZG commitment storage")
    }

    fn commit_lagrange(
        params: &Self::Parameters,
        poly: &Polynomial<E::Fr, LagrangeCoeff>,
    ) -> E::G1 {
        Self::try_commit_lagrange(params, poly).expect("KZG Lagrange commitment storage")
    }

    fn try_commit(
        params: &Self::Parameters,
        polynomial: &Polynomial<E::Fr, Coeff>,
    ) -> io::Result<Self::Commitment> {
        commit_with_basis::<E::G1Affine>(&polynomial.values, &params.g)
    }

    fn try_commit_lagrange(
        params: &Self::Parameters,
        poly: &Polynomial<E::Fr, LagrangeCoeff>,
    ) -> io::Result<Self::Commitment> {
        commit_with_basis::<E::G1Affine>(&poly.values, params.lagrange_basis())
    }

    fn multi_open<T: Transcript>(
        params: &Self::Parameters,
        prover_query: &[ProverQuery<E::Fr>],
        transcript: &mut T,
    ) -> Result<(), Error>
    where
        E::Fr: Sampleable<T::Hash> + Hash + Ord + Hashable<T::Hash>,
        E::G1: Hashable<T::Hash>,
    {
        Self::try_multi_open(params, prover_query, transcript).map_err(|error| match error {
            MultiOpenError::Proof(error) => error,
            MultiOpenError::Storage(_) => Error::OpeningError,
        })
    }

    fn try_multi_open<T: Transcript>(
        params: &Self::Parameters,
        prover_query: &[ProverQuery<E::Fr>],
        transcript: &mut T,
    ) -> Result<(), MultiOpenError>
    where
        E::Fr: Sampleable<T::Hash> + Hash + Ord + Hashable<T::Hash>,
        E::G1: Hashable<T::Hash>,
    {
        // Refer to the halo2 book for docs:
        // https://zcash.github.io/halo2/design/proving-system/multipoint-opening.html
        let x1: E::Fr = transcript.squeeze_challenge();
        let x2: E::Fr = transcript.squeeze_challenge();

        let (poly_map, point_sets) = construct_intermediate_sets(prover_query)?;

        let mut q_polys = vec![vec![]; point_sets.len()];

        for com_data in poly_map.iter() {
            q_polys[com_data.set_index].push(com_data.commitment.poly);
        }

        let q_polys = q_polys
            .iter()
            .map(|polys| {
                #[cfg(feature = "truncated-challenges")]
                let x1 = truncated_powers(x1);

                #[cfg(not(feature = "truncated-challenges"))]
                let x1 = powers(x1);

                polynomial_inner_product(polys, x1)
            })
            .collect::<Vec<_>>();

        // Sort point sets by ascending cardinality to ensure the first set is the one
        // that contains fixed commitments (which are evaluated at x only). This
        // property is not necessary for the actual proving system, but it is important
        // for in-circuit verification of proofs. (It enables an optimization based on
        // an internal collapse.)
        //
        // The (len, i) key provides a deterministic total order even when two sets
        // share the same cardinality.
        if point_sets.is_empty() {
            #[cfg(feature = "bench-trace-phases")]
            let allow_empty = std::env::var("MIDNIGHT_BENCH_BOUNDED_OPENING").as_deref() == Ok("1");
            #[cfg(not(feature = "bench-trace-phases"))]
            let allow_empty = false;
            assert!(allow_empty, "opening needs at least one query");
        }
        let mut ordered: Vec<_> = point_sets.into_iter().zip(q_polys).enumerate().collect();
        ordered.sort_by_key(|(index, (points, _))| (points.len(), *index));
        let (q_polys, point_sets): (Vec<_>, Vec<_>) =
            ordered.into_iter().map(|(_, (points, poly))| (poly, points)).unzip();

        let mut f_poly = Polynomial {
            values: vec![E::Fr::ZERO; 1 << params.max_k() as usize],
            _marker: PhantomData,
        };
        for ((points, q_poly), weight) in point_sets.iter().zip(&q_polys).zip(powers(x2)) {
            accumulate_opening_quotient(&mut f_poly.values, &q_poly.values, points, weight);
        }

        let f_com = Self::try_commit(params, &f_poly)?;
        transcript.write(&f_com).map_err(|_| Error::OpeningError)?;

        let x3: E::Fr = transcript.squeeze_challenge();
        #[cfg(feature = "truncated-challenges")]
        let x3 = truncate(x3);

        for q_poly in q_polys.iter() {
            transcript
                .write(&eval_polynomial(&q_poly.values, x3))
                .map_err(|_| Error::OpeningError)?;
        }

        let x4: E::Fr = transcript.squeeze_challenge();

        let mut final_poly = {
            #[cfg(feature = "truncated-challenges")]
            let powers = truncated_powers(x4);

            #[cfg(not(feature = "truncated-challenges"))]
            let powers = powers(x4);

            // The transcript already has the evaluations, so each polynomial
            // can be consumed and released as it is folded into the result.
            q_polys
                .into_iter()
                .chain([f_poly])
                .zip(powers)
                .map(|(poly, weight)| poly * weight)
                .reduce(|sum, poly| sum + poly)
                .expect("the final opening combination includes the quotient")
        };
        // Subtracting the evaluation changes only the discarded remainder of
        // division by (X - x3). Reuse the owned polynomial for the witness.
        divide_opening_polynomial(&mut final_poly.values, x3);
        let pi = Self::try_commit(params, &final_poly)?;

        transcript.write(&pi).map_err(|_| MultiOpenError::Proof(Error::OpeningError))
    }

    fn multi_prepare<'com, T: Transcript>(
        verifier_query: &[VerifierQuery<'com, E::Fr, KZGCommitmentScheme<E>>],
        transcript: &mut T,
    ) -> Result<DualMSM<E>, Error>
    where
        E::Fr: Sampleable<T::Hash> + Ord + Hash + Hashable<T::Hash>,
        E::G1: 'com + Hashable<T::Hash> + CurveExt<ScalarExt = E::Fr>,
    {
        // Refer to the halo2 book for docs:
        // https://zcash.github.io/halo2/design/proving-system/multipoint-opening.html
        let x1: E::Fr = transcript.squeeze_challenge();
        let x2: E::Fr = transcript.squeeze_challenge();

        let (commitment_map, point_sets) = construct_intermediate_sets(verifier_query)?;

        let mut q_coms: Vec<_> = vec![vec![]; point_sets.len()];
        let mut q_eval_sets = vec![vec![]; point_sets.len()];

        for com_data in commitment_map.into_iter() {
            let mut msm = MSMKZG::init();
            let eval_point_opt = if com_data.commitment.is_chopped() {
                // When the commitment is in chopped form, we require that it be evaluated
                // in a single point.
                debug_assert!(com_data.point_indices.len() == 1);
                Some(point_sets[com_data.set_index][com_data.point_indices[0]])
            } else {
                None
            };
            for (scalar, commitment) in com_data.commitment.as_terms(eval_point_opt) {
                msm.append_term(scalar, commitment, com_data.commitment_label.clone());
            }
            q_coms[com_data.set_index].push(msm);
            q_eval_sets[com_data.set_index].push(com_data.evals);
        }

        let nb_x1_powers = q_coms.iter().map(|v| v.len()).max().unwrap_or(0);
        assert!(nb_x1_powers >= q_eval_sets.iter().map(|v| v.len()).max().unwrap_or(0));

        #[cfg(feature = "truncated-challenges")]
        let powers_x1 = truncated_powers(x1).take(nb_x1_powers).collect::<Vec<_>>();

        #[cfg(not(feature = "truncated-challenges"))]
        let powers_x1 = powers(x1).take(nb_x1_powers).collect::<Vec<_>>();

        let q_coms = q_coms
            .into_iter()
            .map(|msms| msm_inner_product(msms, &powers_x1))
            .collect::<Vec<_>>();

        let q_eval_sets = q_eval_sets
            .iter()
            .map(|evals| evals_inner_product(evals, &powers_x1))
            .collect::<Vec<_>>();

        // Sort point sets by ascending cardinality to ensure the first set is the one
        // that contains fixed commitments (which are evaluated at x only). This
        // property is not necessary for the actual proving system, but it is important
        // for in-circuit verification of proofs. (It enables an optimization based on
        // an internal collapse.)
        //
        // The (len, i) key provides a deterministic total order even when two sets
        // share the same cardinality.
        let (q_coms, q_eval_sets, point_sets) = {
            let mut order: Vec<usize> = (0..point_sets.len()).collect();
            order.sort_by_key(|&i| (point_sets[i].len(), i));
            let q_coms: Vec<_> = order.iter().map(|&i| q_coms[i].clone()).collect();
            let q_eval_sets: Vec<_> = order.iter().map(|&i| q_eval_sets[i].clone()).collect();
            let point_sets: Vec<_> = order.iter().map(|&i| point_sets[i].clone()).collect();
            (q_coms, q_eval_sets, point_sets)
        };

        let f_com: E::G1 = transcript.read().map_err(|_| Error::SamplingError)?;

        // Sample a challenge x_3 for checking that f(X) was committed to
        // correctly.
        let x3: E::Fr = transcript.squeeze_challenge();
        #[cfg(feature = "truncated-challenges")]
        let x3 = truncate(x3);

        let mut q_evals_on_x3 = Vec::<E::Fr>::with_capacity(q_eval_sets.len());
        for _ in 0..q_eval_sets.len() {
            q_evals_on_x3.push(transcript.read().map_err(|_| Error::SamplingError)?);
        }

        // We can compute the expected msm_eval at x_3 using the u provided
        // by the prover and from x_2
        let f_eval =
            point_sets.iter().zip(q_eval_sets.iter()).zip(q_evals_on_x3.iter()).rev().fold(
                E::Fr::ZERO,
                |acc_eval, ((points, evals), proof_eval)| {
                    let r_poly = lagrange_interpolate(points, evals);
                    let r_eval = eval_polynomial(&r_poly, x3);
                    // eval = (proof_eval - r_eval) / prod_i (x3 - point_i)
                    let den = points.iter().fold(E::Fr::ONE, |acc, point| acc * &(x3 - point));
                    let eval = (*proof_eval - &r_eval) * den.invert().unwrap();
                    acc_eval * &(x2) + &eval
                },
            );

        let x4: E::Fr = transcript.squeeze_challenge();

        let final_com = {
            let size = q_coms.len() + 1;
            let mut coms = q_coms;
            let mut f_com_as_msm = MSMKZG::init();

            f_com_as_msm.append_term(E::Fr::ONE, f_com, CommitmentLabel::NoLabel);

            // Collapse all MSMs before combining with x4 powers, to match the
            // in-circuit verifier. Skip the first one since its x4 power is 1.
            #[cfg(feature = "truncated-challenges")]
            coms.iter_mut().skip(1).for_each(MSMKZG::collapse);
            coms.push(f_com_as_msm);

            #[cfg(feature = "truncated-challenges")]
            let powers = truncated_powers(x4);

            #[cfg(not(feature = "truncated-challenges"))]
            let powers = powers(x4);

            msm_inner_product(coms, &powers.take(size).collect::<Vec<_>>())
        };

        let v = {
            let mut evals = q_evals_on_x3;
            evals.push(f_eval);

            #[cfg(feature = "truncated-challenges")]
            let powers = truncated_powers(x4);

            #[cfg(not(feature = "truncated-challenges"))]
            let powers = powers(x4);

            inner_product(&evals, powers)
        };

        let pi: E::G1 = transcript.read().map_err(|_| Error::SamplingError)?;

        let mut pi_msm = MSMKZG::<E>::init();
        pi_msm.append_term(E::Fr::ONE, pi, CommitmentLabel::Custom("π".into()));

        // Scale zπ - vG
        let scaled_pi = MSMKZG {
            scalars: vec![x3, v],
            bases: vec![pi, -E::G1::generator()],
            labels: vec![
                CommitmentLabel::Custom("π".into()),
                CommitmentLabel::Custom("-G".into()),
            ],
        };

        // (π, C − vG + zπ)
        let mut msm_accumulator = DualMSM {
            left: pi_msm,
            right: final_com,
        };
        msm_accumulator.right.add_msm(&scaled_pi);

        Ok(msm_accumulator)
    }
}

#[cfg(test)]
mod tests {
    use std::hash::Hash;

    use blake2b_simd::State as Blake2bState;
    use ff::{Field, WithSmallOrderMulGroup};
    use midnight_curves::{
        CurveAffine, CurveExt, Fq, pairing::MultiMillerLoop, serde::SerdeObject,
    };
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use sha2::{Digest, Sha256};

    use super::{accumulate_opening_quotient, divide_opening_polynomial};
    use crate::{
        poly::{
            CommitmentLabel, EvaluationDomain,
            commitment::{Guard, PolynomialCommitmentScheme},
            kzg::{
                KZGCommitmentScheme,
                params::{ParamsKZG, ParamsVerifierKZG},
            },
            query::{ProverQuery, VerifierQuery},
        },
        transcript::{CircuitTranscript, Hashable, Sampleable, Transcript},
        utils::arithmetic::{eval_polynomial, kate_division},
    };

    #[test]
    fn test_accumulate_opening_quotient() {
        let roots = [Fq::ZERO, Fq::from(3), Fq::from(3), -Fq::ONE];
        for len in [1, 4, 17] {
            let polynomial: Vec<_> = (0..len as u64).map(|i| Fq::from(i * i + 2)).collect();
            for count in 0..=len.min(roots.len()) {
                let points = &roots[..count];
                let divided = points.iter().fold(polynomial.clone(), |coefficients, &root| {
                    kate_division(&coefficients, root)
                });
                for output_len in [0, 2, 20] {
                    let mut actual = vec![Fq::from(3); output_len];
                    let mut expected = actual.clone();
                    let weight = Fq::from(11);
                    for (coefficient, quotient) in expected.iter_mut().zip(&divided) {
                        *coefficient += *quotient * weight;
                    }
                    accumulate_opening_quotient(&mut actual, &polynomial, points, weight);
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn test_witness_quotient_is_independent_of_remainder() {
        for len in [1, 2, 17] {
            let coefficients: Vec<_> = (0..len).map(|i| Fq::from(i * i + 2)).collect();
            for root in [Fq::ZERO, Fq::ONE, -Fq::from(7)] {
                let mut adjusted = coefficients.clone();
                adjusted[0] -= eval_polynomial(&coefficients, root);
                let expected = kate_division(&adjusted, root);
                let mut actual = coefficients.clone();
                divide_opening_polynomial(&mut actual, root);
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn test_roundtrip_gwc() {
        use midnight_curves::Bls12;

        const K: u32 = 4;

        let params: ParamsKZG<Bls12> = ParamsKZG::unsafe_setup(K, ChaCha20Rng::from_seed([42; 32]));

        let proof = create_proof::<_, CircuitTranscript<Blake2bState>>(&params);
        let proof_sha256 = format!("{:x}", Sha256::digest(&proof));
        // These digests were captured with the clone-based combination.
        #[cfg(not(feature = "truncated-challenges"))]
        let expected = "1590fc42ac6b9c328b816672f45b3238bd908d140f9a91128d8667553003e74a";
        #[cfg(feature = "truncated-challenges")]
        let expected = "1cae49e67876181e2c03bca01856b6da9914d9604769e0aa09bb264c75c46ba8";
        assert_eq!(proof_sha256, expected);
        println!("deterministic_kzg_proof_sha256={proof_sha256}");

        let verifier_params = params.verifier_params();
        verify::<Bls12, CircuitTranscript<Blake2bState>>(&verifier_params, &proof[..], false);

        verify::<Bls12, CircuitTranscript<Blake2bState>>(&verifier_params, &proof[..], true);
    }

    fn verify<E, T>(verifier_params: &ParamsVerifierKZG<E>, proof: &[u8], should_fail: bool)
    where
        E: MultiMillerLoop,
        T: Transcript,
        E::Fr: Hashable<T::Hash> + Sampleable<T::Hash> + Ord + Hash,
        E::G1: Hashable<T::Hash> + CurveExt<ScalarExt = E::Fr, AffineExt = E::G1Affine>,
        E::G1Affine: CurveAffine<ScalarExt = E::Fr, CurveExt = E::G1> + SerdeObject,
    {
        let mut transcript = T::init_from_bytes(proof);

        let a: E::G1 = transcript.read().unwrap();
        let b: E::G1 = transcript.read().unwrap();
        let c: E::G1 = transcript.read().unwrap();

        let x: E::Fr = transcript.squeeze_challenge();
        let y: E::Fr = transcript.squeeze_challenge();

        let avx: E::Fr = transcript.read().unwrap();
        let bvx: E::Fr = transcript.read().unwrap();
        let cvy: E::Fr = transcript.read().unwrap();

        use CommitmentLabel::NoLabel;
        let valid_queries = std::iter::empty()
            .chain(Some(VerifierQuery::new(x, NoLabel, &a, avx)))
            .chain(Some(VerifierQuery::new(x, NoLabel, &b, bvx)))
            .chain(Some(VerifierQuery::new(y, NoLabel, &c, cvy)));

        let invalid_queries = std::iter::empty()
            .chain(Some(VerifierQuery::new(x, NoLabel, &a, avx)))
            .chain(Some(VerifierQuery::new(x, NoLabel, &b, avx)))
            .chain(Some(VerifierQuery::new(y, NoLabel, &c, cvy)));

        let queries = if should_fail {
            invalid_queries
        } else {
            valid_queries
        };

        let result =
            KZGCommitmentScheme::multi_prepare(&queries.collect::<Vec<_>>(), &mut transcript)
                .unwrap();

        if should_fail {
            assert!(result.verify(verifier_params).is_err());
        } else {
            assert!(result.verify(verifier_params).is_ok());
        }
    }

    fn create_proof<E, T>(kzg_params: &ParamsKZG<E>) -> Vec<u8>
    where
        E: MultiMillerLoop,
        T: Transcript,
        E::Fr: WithSmallOrderMulGroup<3> + Hashable<T::Hash> + Hash + Sampleable<T::Hash> + Ord,
        E::G1: Hashable<T::Hash> + CurveExt<ScalarExt = E::Fr, AffineExt = E::G1Affine>,
        E::G1Affine: SerdeObject + CurveAffine<ScalarExt = E::Fr, CurveExt = E::G1>,
    {
        let k = (kzg_params.g.len() - 1).ilog2() + 1;
        let domain = EvaluationDomain::new(1, k);

        let mut ax = domain.empty_coeff();
        for (i, a) in ax.iter_mut().enumerate() {
            *a = <E::Fr>::from(10 + i as u64);
        }

        let mut bx = domain.empty_coeff();
        for (i, a) in bx.iter_mut().enumerate() {
            *a = <E::Fr>::from(100 + i as u64);
        }

        let mut cx = domain.empty_coeff();
        for (i, a) in cx.iter_mut().enumerate() {
            *a = <E::Fr>::from(100 + i as u64);
        }

        let mut transcript = T::init();

        let a = KZGCommitmentScheme::commit(kzg_params, &ax);
        let b = KZGCommitmentScheme::commit(kzg_params, &bx);
        let c = KZGCommitmentScheme::commit(kzg_params, &cx);

        transcript.write(&a).unwrap();
        transcript.write(&b).unwrap();
        transcript.write(&c).unwrap();

        let x: E::Fr = transcript.squeeze_challenge();
        let y = transcript.squeeze_challenge();

        let avx = eval_polynomial(&ax, x);
        let bvx = eval_polynomial(&bx, x);
        let cvy = eval_polynomial(&cx, y);

        transcript.write(&avx).unwrap();
        transcript.write(&bvx).unwrap();
        transcript.write(&cvy).unwrap();

        let queries = [
            ProverQuery::new(x, &ax),
            ProverQuery::new(x, &bx),
            ProverQuery::new(y, &cx),
        ]
        .into_iter();

        KZGCommitmentScheme::multi_open(kzg_params, &queries.collect::<Vec<_>>(), &mut transcript)
            .unwrap();

        transcript.finalize()
    }
}

/// Add a weighted opening quotient while retaining its input for transcript
/// evaluation.
fn accumulate_opening_quotient<F: Field>(
    output: &mut [F],
    polynomial: &[F],
    points: &[F],
    weight: F,
) {
    let mut carries = vec![F::ZERO; points.len()];
    // Each synthetic division drops the constant remainder. Feed the leading
    // coefficients through every division in order, writing only the final terms.
    for (index, &coefficient) in polynomial[points.len()..].iter().enumerate().rev() {
        let mut quotient = coefficient;
        for (&point, carry) in points.iter().zip(&mut carries) {
            quotient += point * *carry;
            *carry = quotient;
        }
        if let Some(coefficient) = output.get_mut(index) {
            *coefficient += quotient * weight;
        }
    }
}

/// Synthetic division in place. Coefficients are stored from low to high
/// degree and the remainder is discarded as in `kate_division`.
fn divide_opening_polynomial<F: Field>(values: &mut Vec<F>, root: F) {
    let mut carry = values.pop().expect("opening polynomial cannot be empty");
    for coefficient in values.iter_mut().rev() {
        let next = *coefficient + carry * root;
        *coefficient = carry;
        carry = next;
    }
}
