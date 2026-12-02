use std::{
    collections::{BTreeSet, HashMap, HashSet},
    hash::Hash,
    iter,
    ops::RangeTo,
};

use ff::{Field, FromUniformBytes, PrimeField, WithSmallOrderMulGroup};
use group::ff::BatchInvert;
use rand_core::{CryptoRng, RngCore};

use super::{
    CosetStoragePolicy, Error, ProveWithPolicyError, ProverContext, ProvingKey,
    circuit::{
        Advice, Any, Assignment, Challenge, Circuit, Column, ConstraintSystem, Fixed, FloorPlanner,
        Instance, Selector,
        sealed::{self},
    },
    cosets::{Cosets, TraceColumn, build_domain_cosets, build_fixed_cosets},
    evaluation::{Numerator, PermutationKeyCosets},
    lookup, permutation, vanishing,
};
#[cfg(feature = "committed-instances")]
use crate::poly::EvaluationDomain;
#[cfg(feature = "bench-internal")]
use crate::poly::ExtendedLagrangeCoeff;
use crate::{
    circuit::Value,
    plonk::{traces::ProverTrace, trash},
    poly::{
        Coeff, LagrangeCoeff, Polynomial, PolynomialRepresentation, ProverQuery,
        batch_invert_rational, commitment::PolynomialCommitmentScheme, polynomial_views,
    },
    transcript::{Hashable, Sampleable, Transcript},
    utils::{arithmetic::eval_polynomial, rational::Rational},
};

#[cfg(feature = "committed-instances")]
/// Commit to a vector of raw instances. This function can be used to prepare
/// the committed instances that the verifier will be provided with when this
/// feature is enabled.
pub fn commit_to_instances<F, CS: PolynomialCommitmentScheme<F>>(
    params: &CS::Parameters,
    domain: &EvaluationDomain<F>,
    instances: &[F],
) -> CS::Commitment
where
    F: WithSmallOrderMulGroup<3> + Ord + FromUniformBytes<64>,
{
    let mut poly = domain.empty_lagrange();
    for (poly_eval, value) in poly.iter_mut().zip(instances.iter()) {
        *poly_eval = *value;
    }
    CS::commit_lagrange(params, &poly)
}

/// This computes a proof trace for the provided `circuits` when given the
/// public parameters `params` and the proving key [`ProvingKey`] that was
/// generated previously for the same circuit. The provided `instances`
/// are zero-padded internally.
///
/// The trace can then be used to finalise proofs, or to fold them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_trace<
    F,
    CS: PolynomialCommitmentScheme<F>,
    T: Transcript,
    ConcreteCircuit: Circuit<F>,
>(
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    circuits: &[ConcreteCircuit],
    // The prover needs to get all instances in non-committed form. However,
    // the first `nb_committed_instances` instance columns are dedicated for
    // instances that the verifier receives in committed form.
    #[cfg(feature = "committed-instances")] nb_committed_instances: usize,
    instances: &[&[&[F]]],
    transcript: &mut T,
    rng: &mut (impl RngCore + CryptoRng),
    ctx: &ProverContext,
) -> Result<ProverTrace<F>, ProveWithPolicyError>
where
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    ctx.checkpoint("trace.start")?;
    #[cfg(not(feature = "committed-instances"))]
    let nb_committed_instances: usize = 0;

    if circuits.len() != instances.len() {
        return Err(Error::InvalidInstances.into());
    }

    for instances in instances.iter() {
        if instances.len() != pk.vk.cs.num_instance_columns
            || instances.len() < nb_committed_instances
        {
            return Err(Error::InvalidInstances.into());
        }
    }

    // Hash verification key into transcript
    pk.vk.hash_into(transcript)?;

    let domain = &pk.vk.domain;

    let instance = compute_instances(params, pk, instances, nb_committed_instances, transcript)?;
    ctx.checkpoint("trace.instances")?;

    let (advice, challenges) = {
        let _phase = ctx.span("trace.advice");
        parse_advices(params, pk, circuits, instances, transcript, rng, ctx)?
    };
    ctx.checkpoint("trace.advice")?;
    let advice_policy = if cfg!(feature = "bench-trace-phases")
        && std::env::var("MIDNIGHT_BENCH_MAP_TRACE_ADVICE").as_deref() == Ok("1")
    {
        ctx.config.coset_policy()
    } else {
        CosetStoragePolicy::Heap
    };
    let advice = {
        let _span = ctx.span("trace.store_advice");
        advice
            .into_iter()
            .map(|row| {
                row.advice_polys
                    .into_iter()
                    .map(|column| TraceColumn::store(column, domain.k(), &advice_policy))
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .collect::<std::io::Result<Vec<_>>>()?
    };
    let fixed_values = pk.fixed_values_views();
    let advice_values: Vec<_> = advice.iter().map(|row| polynomial_views(row)).collect();
    let instance_values: Vec<_> =
        instance.iter().map(|row| polynomial_views(&row.instance_values)).collect();

    // Sample theta challenge for keeping lookup columns linearly independent
    let theta: F = transcript.squeeze_challenge();

    let argument_policy = if cfg!(feature = "bench-trace-phases")
        && std::env::var("MIDNIGHT_BENCH_MAP_TRACE_ARGUMENTS").as_deref() == Ok("1")
    {
        ctx.config.coset_policy()
    } else {
        CosetStoragePolicy::Heap
    };
    let lookup_span = ctx.span("trace.build_lookups");
    let lookups: Vec<Vec<lookup::prover::Permuted<F>>> = instance_values
        .iter()
        .zip(advice_values.iter())
        .map(
            |(instance_values, advice_values)| -> Result<Vec<_>, ProveWithPolicyError> {
                // Construct and commit to permuted values for each lookup
                pk.vk
                    .cs
                    .lookups
                    .iter()
                    .map(|lookup| {
                        let permuted = lookup.commit_permuted(
                            pk,
                            params,
                            domain,
                            theta,
                            advice_values,
                            &fixed_values,
                            instance_values,
                            &challenges,
                            rng,
                            transcript,
                        )?;
                        Ok(permuted.store(domain.k(), &argument_policy)?)
                    })
                    .collect()
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    drop(lookup_span);
    ctx.checkpoint("trace.lookups")?;

    // Sample beta challenge
    let beta: F = transcript.squeeze_challenge();

    // Sample gamma challenge
    let gamma: F = transcript.squeeze_challenge();

    // Commit to permutations.
    let permutation_span = ctx.span("trace.commit_permutations");
    #[cfg(all(
        unix,
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    let limited_reads =
        std::env::var("MIDNIGHT_BENCH_PERMUTATION_LIMIT_READ_AHEAD").as_deref() == Ok("1");
    #[cfg(all(
        unix,
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    if limited_reads {
        advise_permutation_inputs(pk, &advice, memmap2::Advice::Random);
    }
    let permutations: Result<Vec<_>, _> = instance_values
        .iter()
        .zip(advice_values.iter())
        .map(|(instance_values, advice_values)| {
            pk.vk.cs.permutation.commit(
                params,
                pk,
                &pk.permutation,
                advice_values,
                &fixed_values,
                instance_values,
                beta,
                gamma,
                &argument_policy,
                Some(ctx),
                rng,
                transcript,
            )
        })
        .collect();
    #[cfg(all(
        unix,
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    if limited_reads {
        advise_permutation_inputs(pk, &advice, memmap2::Advice::Normal);
    }
    let permutations = permutations?;
    drop(permutation_span);
    ctx.checkpoint("trace.permutations")?;

    let lookup_product_span = ctx.span("trace.commit_lookup_products");
    let lookups: Vec<Vec<lookup::prover::Committed<F>>> = lookups
        .into_iter()
        .map(|lookups| -> Result<Vec<_>, ProveWithPolicyError> {
            // Construct and commit to products for each lookup
            lookups
                .into_iter()
                .map(|lookup| {
                    let committed =
                        lookup.commit_product(pk, params, beta, gamma, rng, transcript)?;
                    Ok(committed.store(domain.k(), &argument_policy)?)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    drop(lookup_product_span);
    ctx.checkpoint("trace.lookup_products")?;

    // Trash argument
    let trash_challenge: F = transcript.squeeze_challenge();
    let retained_trace_policy = if cfg!(feature = "bench-trace-phases")
        && std::env::var("MIDNIGHT_BENCH_MAP_RETAINED_TRACE").as_deref() == Ok("1")
    {
        ctx.config.coset_policy()
    } else {
        CosetStoragePolicy::Heap
    };

    let trashcans: Vec<Vec<trash::prover::Committed<F>>> = instance_values
        .iter()
        .zip(advice_values.iter())
        .map(
            |(instance_values, advice_values)| -> Result<Vec<_>, ProveWithPolicyError> {
                pk.vk
                    .cs
                    .trashcans
                    .iter()
                    .map(|trash| {
                        let committed = trash.commit::<CS, _>(
                            params,
                            domain,
                            trash_challenge,
                            advice_values,
                            &fixed_values,
                            instance_values,
                            &challenges,
                            transcript,
                        )?;
                        Ok(committed.store(domain.k(), &retained_trace_policy)?)
                    })
                    .collect()
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    ctx.checkpoint("trace.trash")?;

    // Commit to the vanishing argument's random polynomial for blinding h(x_3)
    let vanishing = vanishing::Argument::<F, CS>::commit(params, domain, rng, transcript)?
        .store(domain.k(), &retained_trace_policy)?;
    ctx.checkpoint("trace.vanishing")?;

    // Obtain challenge for keeping all separate gates linearly independent
    let y: F = transcript.squeeze_challenge();

    let instance_polys: Vec<_> = {
        let _phase = ctx.span("trace.release_instance_values");
        instance.into_iter().map(|instance| instance.instance_polys).collect()
    };
    let instance_polys = {
        let _phase = ctx.span("trace.store_instance_coefficients");
        instance_polys
            .into_iter()
            .map(|polys| {
                polys
                    .into_iter()
                    .map(|poly| TraceColumn::store(poly, domain.k(), &retained_trace_policy))
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .collect::<std::io::Result<Vec<_>>>()?
    };

    let advice_polys = {
        let _span = ctx.span("trace.transform_advice");
        advice
            .into_iter()
            .map(|columns| {
                columns
                    .into_iter()
                    .map(|column| {
                        let coefficients = domain.lagrange_to_coeff(column.into_owned());
                        TraceColumn::store(coefficients, domain.k(), &advice_policy)
                    })
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .collect::<std::io::Result<Vec<_>>>()?
    };
    ctx.checkpoint("trace.coefficients")?;

    Ok(ProverTrace {
        advice_polys,
        instance_polys,
        vanishing,
        lookups,
        trashcans,
        permutations,
        challenges,
        beta,
        gamma,
        theta,
        trash_challenge,
        y,
    })
}

#[cfg(all(
    unix,
    feature = "bench-trace-phases",
    feature = "disk-spill",
    not(target_family = "wasm")
))]
fn advise_permutation_inputs<F, CS>(
    pk: &ProvingKey<F, CS>,
    advice_columns: &[Vec<TraceColumn<F, LagrangeCoeff>>],
    advice: memmap2::Advice,
) where
    F: WithSmallOrderMulGroup<3>,
    CS: PolynomialCommitmentScheme<F>,
{
    let fixed = pk.fixed_values_mmap.iter().map(|columns| columns.advise_reads(advice));
    let permutation = std::iter::once(pk.permutation.advise_evaluation_reads(advice));
    let trace = advice_columns.iter().flatten().map(|column| column.advise_reads(advice));
    for result in fixed.chain(permutation).chain(trace) {
        if let Err(error) = result {
            tracing::debug!(%error, "permutation input read-ahead hint was declined");
        }
    }
}

/// This takes the computed trace of a set of witnesses and creates a proof
/// for the provided `circuit` when given the public
/// parameters `params` and the proving key [`ProvingKey`] that was
/// generated previously for the same circuit. The provided `instances`
/// are zero-padded internally.
pub(crate) fn finalise_proof<'a, F, CS: PolynomialCommitmentScheme<F>, T: Transcript>(
    params: &'a CS::Parameters,
    pk: &'a ProvingKey<F, CS>,
    // The prover needs to get all instances in non-committed form. However,
    // the first `nb_committed_instances` instance columns are dedicated for
    // instances that the verifier receives in committed form.
    #[cfg(feature = "committed-instances")] nb_committed_instances: usize,
    trace: ProverTrace<F>,
    transcript: &mut T,
    rng: &mut (impl RngCore + CryptoRng),
    ctx: &ProverContext,
) -> Result<(), ProveWithPolicyError>
where
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    ctx.checkpoint("finalise.start")?;
    #[cfg(not(feature = "committed-instances"))]
    let nb_committed_instances: usize = 0;

    let domain = pk.get_vk().get_domain();

    let nu_poly = {
        let _phase = ctx.span("finalise.quotient");
        compute_nu_poly_with_policy(pk, &trace, &ctx.config.coset_policy(), ctx)?
            .into_polynomial(ctx)
    };
    ctx.checkpoint("finalise.nu")?;

    let ProverTrace {
        advice_polys,
        instance_polys,
        lookups,
        trashcans,
        permutations,
        vanishing,
        ..
    } = trace;

    // Construct the vanishing argument's h(X) commitments
    let vanishing = vanishing.construct::<CS, T>(params, domain, nu_poly, transcript, rng, ctx)?;
    ctx.checkpoint("finalise.vanishing")?;

    let x: F = transcript.squeeze_challenge();

    write_evals_to_transcript(
        pk,
        nb_committed_instances,
        &instance_polys,
        &advice_polys,
        x,
        transcript,
    )?;
    ctx.checkpoint("finalise.evaluations")?;

    let vanishing = {
        let _phase = ctx.span("finalise.evaluate_vanishing");
        vanishing.evaluate(x, domain, transcript)?
    };

    // Evaluate common permutation data
    {
        let _phase = ctx.span("finalise.evaluate_permutation_key");
        pk.permutation.evaluate(&pk.permutation_polys_views(), x, transcript)?;
    }

    // Evaluate the permutations, if any, at omega^i x.
    let permutation_eval = ctx.span("finalise.evaluate_permutations");
    let permutations: Vec<permutation::prover::Evaluated<F>> = permutations
        .into_iter()
        .map(|permutation| -> Result<_, _> { permutation.evaluate(pk, x, transcript) })
        .collect::<Result<Vec<_>, _>>()?;
    drop(permutation_eval);

    // Evaluate the lookups, if any, at omega^i x.
    let lookup_eval = ctx.span("finalise.evaluate_lookups");
    let lookups: Vec<Vec<lookup::prover::Evaluated<F>>> = lookups
        .into_iter()
        .map(|lookups| -> Result<Vec<_>, _> {
            lookups
                .into_iter()
                .map(|p| p.evaluate(pk, x, transcript))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    drop(lookup_eval);

    // Evaluate the trashcans, if any, at x.
    let trashcans: Vec<Vec<trash::prover::Evaluated<F>>> = trashcans
        .into_iter()
        .map(|trash| -> Result<Vec<_>, _> {
            trash
                .into_iter()
                .map(|p| p.evaluate(x, transcript))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;

    let queries = compute_queries(
        pk,
        nb_committed_instances,
        &instance_polys,
        &advice_polys,
        &permutations,
        &lookups,
        &trashcans,
        &vanishing,
        x,
    );
    ctx.checkpoint("finalise.queries")?;

    let _phase = ctx.span("finalise.multi_open");
    use crate::poly::commitment::MultiOpenError;
    CS::try_multi_open(params, &queries, transcript).map_err(|error| match error {
        MultiOpenError::Proof(_) => Error::ConstraintSystemFailure.into(),
        MultiOpenError::Storage(error) => ProveWithPolicyError::Storage(error),
    })?;
    Ok(())
}

/// This creates a proof for the provided `circuit` when given the public
/// parameters `params` and the proving key [`ProvingKey`] that was
/// generated previously for the same circuit. The provided `instances`
/// are zero-padded internally.
//
// NOTE: Any change here must be mirrored in src/plonk/bench/prover.rs
// to ensure the benchmarks remain aligned with the real prover.
pub fn create_proof<
    F,
    CS: PolynomialCommitmentScheme<F>,
    T: Transcript,
    ConcreteCircuit: Circuit<F>,
>(
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    circuits: &[ConcreteCircuit],
    #[cfg(feature = "committed-instances")] nb_committed_instances: usize,
    instances: &[&[&[F]]],
    transcript: &mut T,
    rng: impl RngCore + CryptoRng,
) -> Result<(), Error>
where
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    create_proof_with_coset_policy(
        &CosetStoragePolicy::Heap,
        params,
        pk,
        circuits,
        #[cfg(feature = "committed-instances")]
        nb_committed_instances,
        instances,
        transcript,
        rng,
    )
    .map_err(heap_proof_error)
}

pub(super) fn heap_proof_error(error: ProveWithPolicyError) -> Error {
    match error {
        ProveWithPolicyError::Proof(error) => error,
        // The heap policy does not use fallible storage. Preserve the legacy
        // result type even if a future heap implementation adds an I/O path.
        ProveWithPolicyError::Storage(error) => {
            Error::Synthesis(format!("heap prover storage failed: {error}"))
        }
        ProveWithPolicyError::Cancelled { phase } => {
            Error::Synthesis(format!("unexpected legacy proof cancellation at {phase}"))
        }
    }
}

/// Create a proof with an explicit, request-local coset storage choice.
/// A requested native spill fails if the feature or temporary storage is
/// unavailable; it never silently falls back to unbounded heap storage.
#[allow(clippy::too_many_arguments)]
pub fn create_proof_with_coset_policy<
    F,
    CS: PolynomialCommitmentScheme<F>,
    T: Transcript,
    ConcreteCircuit: Circuit<F>,
>(
    policy: &CosetStoragePolicy,
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    circuits: &[ConcreteCircuit],
    #[cfg(feature = "committed-instances")] nb_committed_instances: usize,
    instances: &[&[&[F]]],
    transcript: &mut T,
    rng: impl RngCore + CryptoRng,
) -> Result<(), ProveWithPolicyError>
where
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    create_proof_with_context(
        &ProverContext::new(policy.clone()),
        params,
        pk,
        circuits,
        #[cfg(feature = "committed-instances")]
        nb_committed_instances,
        instances,
        transcript,
        rng,
    )
}

/// Create a proof with request-local coset storage and cancellation controls.
/// Cancellation is checked between prover phases and never affects another
/// request or key generation. Discard the transcript after any error: proving
/// may already have written commitments before cancellation is observed.
#[allow(clippy::too_many_arguments)]
pub fn create_proof_with_context<
    F,
    CS: PolynomialCommitmentScheme<F>,
    T: Transcript,
    ConcreteCircuit: Circuit<F>,
>(
    ctx: &ProverContext,
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    circuits: &[ConcreteCircuit],
    #[cfg(feature = "committed-instances")] nb_committed_instances: usize,
    instances: &[&[&[F]]],
    transcript: &mut T,
    mut rng: impl RngCore + CryptoRng,
) -> Result<(), ProveWithPolicyError>
where
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    ctx.config.ensure_supported()?;
    ctx.checkpoint("proof.start")?;
    let trace = compute_trace(
        params,
        pk,
        circuits,
        #[cfg(feature = "committed-instances")]
        nb_committed_instances,
        instances,
        transcript,
        &mut rng,
        ctx,
    )?;
    finalise_proof(
        params,
        pk,
        #[cfg(feature = "committed-instances")]
        nb_committed_instances,
        trace,
        transcript,
        &mut rng,
        ctx,
    )
}

pub(super) fn compute_instances<F, CS, T>(
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    instances: &[&[&[F]]],
    nb_committed_instances: usize,
    transcript: &mut T,
) -> Result<Vec<InstanceSingle<F>>, ProveWithPolicyError>
where
    T: Transcript,
    CS: PolynomialCommitmentScheme<F>,
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    instances
        .iter()
        .map(
            |instance| -> Result<InstanceSingle<F>, ProveWithPolicyError> {
                let instance_values = instance
                    .iter()
                    .enumerate()
                    .map(|(i, values)| -> Result<_, ProveWithPolicyError> {
                        // Committed instances go first.
                        let is_committed_instance = i < nb_committed_instances;
                        let mut poly = pk.vk.domain.empty_lagrange();
                        assert_eq!(poly.len(), pk.vk.domain.n as usize);
                        if values.len() > (poly.len() - (pk.vk.cs.blinding_factors() + 1)) {
                            return Err(Error::InstanceTooLarge.into());
                        }
                        if !is_committed_instance {
                            transcript
                                .common(&F::from_u128(values.len() as u128))
                                .map_err(Error::from)?;
                        }

                        for (poly_eval, value) in poly.iter_mut().zip(values.iter()) {
                            if !is_committed_instance {
                                transcript.common(value).map_err(Error::from)?;
                            }
                            *poly_eval = *value;
                        }

                        if is_committed_instance {
                            transcript
                                .common(&CS::try_commit_lagrange(params, &poly)?)
                                .map_err(Error::from)?;
                        }

                        Ok(poly)
                    })
                    .collect::<Result<Vec<_>, _>>()?;

                let instance_polys: Vec<_> = instance_values
                    .iter()
                    .map(|poly| {
                        let lagrange_vec = pk.vk.domain.lagrange_from_vec(poly.to_vec());
                        pk.vk.domain.lagrange_to_coeff(lagrange_vec)
                    })
                    .collect();

                Ok(InstanceSingle {
                    instance_values,
                    instance_polys,
                })
            },
        )
        .collect::<Result<Vec<_>, _>>()
}

#[allow(clippy::type_complexity)]
pub(super) fn parse_advices<F, CS, ConcreteCircuit, T>(
    params: &CS::Parameters,
    pk: &ProvingKey<F, CS>,
    circuits: &[ConcreteCircuit],
    instances: &[&[&[F]]],
    transcript: &mut T,
    rng: &mut (impl RngCore + CryptoRng),
    ctx: &ProverContext,
) -> Result<(Vec<AdviceSingle<F, LagrangeCoeff>>, Vec<F>), ProveWithPolicyError>
where
    F: WithSmallOrderMulGroup<3> + Sampleable<T::Hash>,
    CS: PolynomialCommitmentScheme<F>,
    ConcreteCircuit: Circuit<F>,
    T: Transcript,
    CS::Commitment: Hashable<T::Hash>,
    F: WithSmallOrderMulGroup<3>
        + Sampleable<T::Hash>
        + Hashable<T::Hash>
        + Hash
        + Ord
        + FromUniformBytes<64>,
{
    let mut meta = ConstraintSystem::default();
    #[cfg(feature = "circuit-params")]
    let config = ConcreteCircuit::configure_with_params(&mut meta, circuits[0].params());
    #[cfg(not(feature = "circuit-params"))]
    let config = ConcreteCircuit::configure(&mut meta);

    let domain = &pk.vk.domain;
    // Selector optimizations cannot be applied here; use the ConstraintSystem
    // from the verification key.
    let meta = &pk.vk.cs;

    #[cfg(feature = "bench-trace-phases")]
    let packed_advice = std::env::var("MIDNIGHT_BENCH_PACK_ADVICE").as_deref() == Ok("1");
    #[cfg(not(feature = "bench-trace-phases"))]
    let packed_advice = false;
    let empty_advice = if packed_advice {
        Polynomial::init(0)
    } else {
        domain.empty_lagrange()
    };
    let mut advice = vec![
        AdviceSingle::<F, LagrangeCoeff> {
            advice_polys: vec![empty_advice; meta.num_advice_columns],
        };
        instances.len()
    ];
    let mut challenges = HashMap::<usize, F>::with_capacity(meta.num_challenges);

    let unusable_rows_start = domain.n as usize - (meta.blinding_factors() + 1);
    for current_phase in pk.vk.cs.phases() {
        let column_indices = meta
            .advice_column_phase
            .iter()
            .enumerate()
            .filter_map(|(column_index, phase)| {
                if current_phase == *phase {
                    Some(column_index)
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>();

        for ((circuit, advice), instances) in circuits.iter().zip(advice.iter_mut()).zip(instances)
        {
            let mut witness = WitnessCollection {
                k: domain.k(),
                current_phase,
                advice: if packed_advice {
                    WitnessAdvice::Packed(
                        (0..meta.num_advice_columns)
                            .map(|column| PackedAdviceColumn {
                                numerators: if column_indices.contains(&column) {
                                    vec![F::ZERO; domain.n as usize]
                                } else {
                                    Vec::new()
                                },
                                denominators: None,
                            })
                            .collect(),
                    )
                } else {
                    WitnessAdvice::Dense(vec![
                        domain.empty_lagrange_rational();
                        meta.num_advice_columns
                    ])
                },
                unblinded_advice: HashSet::from_iter(meta.unblinded_advice_columns.clone()),
                instances,
                challenges: &challenges,
                // The prover will not be allowed to assign values to advice
                // cells that exist within inactive rows, which include some
                // number of blinding factors and an extra row for use in the
                // permutation argument.
                usable_rows: ..unusable_rows_start,
                _marker: std::marker::PhantomData,
            };

            // Synthesize the circuit to obtain the witness and other information.
            {
                let _phase = ctx.span("trace.synthesize");
                ConcreteCircuit::FloorPlanner::synthesize(
                    &mut witness,
                    circuit,
                    config.clone(),
                    meta.constants.clone(),
                )?;
            }

            let mut advice_values = {
                let _span = ctx.span("trace.resolve_advice");
                match witness.advice {
                    WitnessAdvice::Dense(columns) => batch_invert_rational::<F>(
                        columns
                            .into_iter()
                            .enumerate()
                            .filter_map(|(column, values)| {
                                column_indices.contains(&column).then_some(values)
                            })
                            .collect(),
                    ),
                    WitnessAdvice::Packed(columns) => columns
                        .into_iter()
                        .enumerate()
                        .filter(|(column, _)| column_indices.contains(column))
                        .map(|(_, values)| domain.lagrange_from_vec(values.resolve()))
                        .collect(),
                }
            };

            for (column_index, advice_values) in column_indices.iter().zip(&mut advice_values) {
                if !witness.unblinded_advice.contains(column_index) {
                    for cell in &mut advice_values[unusable_rows_start..] {
                        *cell = F::random(&mut *rng);
                    }
                } else {
                    #[cfg(debug_assertions)]
                    for cell in &advice_values[unusable_rows_start..] {
                        assert_eq!(*cell, F::ZERO);
                    }
                }
            }

            let advice_commitments: Vec<_> = {
                let _phase = ctx.span("trace.advice_commitments");
                advice_values
                    .iter()
                    .map(|poly| CS::try_commit_lagrange(params, poly))
                    .collect::<std::io::Result<_>>()?
            };

            for commitment in &advice_commitments {
                transcript.write(commitment).map_err(Error::from)?;
            }
            for (column_index, advice_values) in column_indices.iter().zip(advice_values) {
                advice.advice_polys[*column_index] = advice_values;
            }
        }

        for (index, phase) in meta.challenge_phase.iter().enumerate() {
            if current_phase == *phase {
                let existing = challenges.insert(index, transcript.squeeze_challenge());
                assert!(existing.is_none());
            }
        }
    }

    assert_eq!(challenges.len(), meta.num_challenges);
    let challenges = (0..meta.num_challenges)
        .map(|index| challenges.remove(&index).unwrap())
        .collect::<Vec<_>>();

    Ok((advice, challenges))
}

#[cfg(feature = "bench-internal")]
pub(super) fn compute_nu_poly<F: WithSmallOrderMulGroup<3>, CS: PolynomialCommitmentScheme<F>>(
    pk: &ProvingKey<F, CS>,
    trace: &ProverTrace<F>,
) -> Polynomial<F, ExtendedLagrangeCoeff> {
    let context = ProverContext::default();
    compute_nu_poly_with_policy(pk, trace, &CosetStoragePolicy::Heap, &context)
        .expect("heap coset construction cannot fail")
        .into_polynomial(&context)
}

fn compute_nu_poly_with_policy<F: WithSmallOrderMulGroup<3>, CS: PolynomialCommitmentScheme<F>>(
    pk: &ProvingKey<F, CS>,
    trace: &ProverTrace<F>,
    policy: &CosetStoragePolicy,
    context: &ProverContext,
) -> std::io::Result<Numerator<F>> {
    let ProverTrace {
        advice_polys,
        instance_polys,
        lookups,
        trashcans,
        permutations,
        challenges,
        beta,
        gamma,
        theta,
        trash_challenge,
        y,
        ..
    } = &trace;
    let k = pk.vk.domain.k();
    let advice_transform = context.span("quotient.advice_cosets");
    let advice_cosets: Vec<Cosets<F>> = advice_polys
        .iter()
        .map(|advice_polys| build_domain_cosets(advice_polys, pk.vk.get_domain(), policy))
        .collect::<std::io::Result<_>>()?;
    drop(advice_transform);
    let instance_transform = context.span("quotient.instance_cosets");
    let instance_cosets: Vec<Cosets<F>> = instance_polys
        .iter()
        .map(|instance_polys| build_domain_cosets(instance_polys, pk.vk.get_domain(), policy))
        .collect::<std::io::Result<_>>()?;
    drop(instance_transform);

    let advice_views: Vec<_> = advice_cosets.iter().map(Cosets::views).collect();
    let instance_views: Vec<_> = instance_cosets.iter().map(Cosets::views).collect();
    let advice_refs: Vec<_> = advice_views.iter().map(Vec::as_slice).collect();
    let instance_refs: Vec<_> = instance_views.iter().map(Vec::as_slice).collect();
    // A mapped key defers these arrays; an explicit spill policy rebuilds
    // even a cached heap array so the evaluator uses file-backed storage.
    let built_fixed_cosets = if policy.should_spill_at(k) || pk.fixed_cosets.is_empty() {
        let _phase = context.span("quotient.fixed_cosets");
        let fixed_polys = pk.fixed_polys_views();
        Some(build_fixed_cosets(
            &fixed_polys,
            pk.vk.get_domain(),
            policy,
            context,
        )?)
    } else {
        None
    };
    let single_spilled_instance = advice_polys.len() == 1 && policy.should_spill_at(k);
    let permutation_key_by_set = single_spilled_instance && context.permutation_key_cosets_by_set();
    let defer_permutation_key = permutation_key_by_set
        || (single_spilled_instance
            && cfg!(feature = "bench-trace-phases")
            && std::env::var("MIDNIGHT_BENCH_DEFER_PERMUTATION_KEY_COSETS").as_deref() == Ok("1"));
    let built_permutation_cosets = if !defer_permutation_key
        && (policy.should_spill_at(k) || pk.permutation.cosets.is_empty())
    {
        let _phase = context.span("quotient.permutation_key_cosets");
        let permutation_polys = pk.permutation_polys_views();
        Some(build_domain_cosets(
            &permutation_polys,
            pk.vk.get_domain(),
            policy,
        )?)
    } else {
        None
    };
    let fixed_views = if let Some(cosets) = &built_fixed_cosets {
        cosets.views()
    } else {
        polynomial_views(&pk.fixed_cosets)
    };
    let permutation_views;
    let permutation_coefficients;
    let permutation_key = if defer_permutation_key {
        permutation_coefficients = pk.permutation_polys_views();
        PermutationKeyCosets::Deferred {
            coefficients: &permutation_coefficients,
            storage: policy,
            by_set: permutation_key_by_set,
        }
    } else {
        permutation_views = if let Some(cosets) = &built_permutation_cosets {
            cosets.views()
        } else {
            polynomial_views(&pk.permutation.cosets)
        };
        PermutationKeyCosets::Ready(&permutation_views)
    };

    // Evaluate the numerator polynomial nu(X) of the quotient polynomial
    // h(X) = nu(X) / (X^n-1): nu(X) is a random linear combination of all
    // independent identities
    let witness_coset_policy = &CosetStoragePolicy::Heap;
    #[cfg(feature = "bench-trace-phases")]
    let witness_coset_policy =
        if std::env::var("MIDNIGHT_BENCH_WITNESS_COSET_MMAP").as_deref() == Ok("1") {
            policy
        } else {
            witness_coset_policy
        };
    let [l0, l_last, l_active_row] = pk.lagrange_masks.views();
    pk.ev.evaluate_numerator(
        &pk.vk.domain,
        &pk.vk.cs,
        &advice_refs,
        &instance_refs,
        &fixed_views,
        challenges,
        *y,
        *beta,
        *gamma,
        *theta,
        *trash_challenge,
        lookups,
        trashcans,
        permutations,
        l0,
        l_last,
        l_active_row,
        permutation_key,
        witness_coset_policy,
        context,
    )
}

pub(super) fn write_evals_to_transcript<F, CS, T>(
    pk: &ProvingKey<F, CS>,
    nb_committed_instances: usize,
    instance_polys: &[Vec<TraceColumn<F, Coeff>>],
    advice_polys: &[Vec<TraceColumn<F, Coeff>>],
    x: F,
    transcript: &mut T,
) -> Result<(), Error>
where
    F: WithSmallOrderMulGroup<3> + Hashable<T::Hash>,
    CS: PolynomialCommitmentScheme<F>,
    T: Transcript,
{
    let domain = &pk.vk.domain;
    let meta = &pk.vk.cs;
    // Compute and hash evals for the polynomials of the committed instances of
    // each circuit
    for instance in instance_polys.iter() {
        // Evaluate polynomials at omega^i x
        for &(column, at) in meta.instance_queries.iter() {
            if column.index() < nb_committed_instances {
                let eval = eval_polynomial(&instance[column.index()], domain.rotate_omega(x, at));
                transcript.write(&eval)?;
            }
        }
    }

    // Compute and hash advice evals for each circuit instance
    for advice in advice_polys.iter() {
        // Evaluate polynomials at omega^i x
        let advice_evals: Vec<_> = meta
            .advice_queries
            .iter()
            .map(|&(column, at)| {
                eval_polynomial(&advice[column.index()].view(), domain.rotate_omega(x, at))
            })
            .collect();

        // Hash each advice column evaluation
        for eval in advice_evals.iter() {
            transcript.write(eval)?;
        }
    }

    // Compute and hash fixed evals (shared across all circuit instances)
    let fixed_polys = pk.fixed_polys_views();
    let fixed_evals: Vec<_> = meta
        .fixed_queries
        .iter()
        .map(|&(column, at)| {
            eval_polynomial(&fixed_polys[column.index()], domain.rotate_omega(x, at))
        })
        .collect();

    // Hash each fixed column evaluation
    for eval in fixed_evals.iter() {
        transcript.write(eval)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_queries<
    'a,
    F: WithSmallOrderMulGroup<3>,
    CS: PolynomialCommitmentScheme<F>,
>(
    pk: &'a ProvingKey<F, CS>,
    nb_committed_instances: usize,
    instance_polys: &'a [Vec<TraceColumn<F, Coeff>>],
    advice_polys: &'a [Vec<TraceColumn<F, Coeff>>],
    permutations: &'a [permutation::prover::Evaluated<F>],
    lookups: &'a [Vec<lookup::prover::Evaluated<F>>],
    trashcans: &'a [Vec<trash::prover::Evaluated<F>>],
    vanishing: &'a vanishing::prover::Evaluated<F>,
    x: F,
) -> Vec<ProverQuery<'a, F>> {
    let domain = pk.vk.get_domain();
    let fixed_polys = pk.fixed_polys_views();
    let permutation_polys = pk.permutation_polys_views();
    instance_polys
        .iter()
        .zip(advice_polys.iter())
        .zip(permutations.iter())
        .zip(lookups.iter())
        .zip(trashcans.iter())
        .flat_map(
            move |((((instance, advice), permutation), lookups), trash)| {
                iter::empty()
                    .chain(pk.vk.cs.advice_queries.iter().map(move |&(column, at)| {
                        ProverQuery::from_view(
                            domain.rotate_omega(x, at),
                            advice[column.index()].view(),
                        )
                    }))
                    .chain(
                        pk.vk.cs.instance_queries.iter().filter_map(move |&(column, at)| {
                            if column.index() < nb_committed_instances {
                                Some(ProverQuery::from_view(
                                    domain.rotate_omega(x, at),
                                    instance[column.index()].view(),
                                ))
                            } else {
                                None
                            }
                        }),
                    )
                    .chain(permutation.open(pk, x))
                    .chain(lookups.iter().flat_map(move |p| p.open(pk, x)))
                    .chain(trash.iter().flat_map(move |p| p.open(x)))
            },
        )
        .chain(pk.vk.cs.fixed_queries.iter().map(move |&(column, at)| {
            ProverQuery::from_view(domain.rotate_omega(x, at), fixed_polys[column.index()])
        }))
        .chain(permutation_polys.into_iter().map(move |poly| ProverQuery::from_view(x, poly)))
        // We query the h(X) polynomial at x
        .chain(vanishing.open(x))
        .collect::<Vec<_>>()
}

#[derive(Clone)]
pub(super) struct InstanceSingle<F: PrimeField> {
    pub instance_values: Vec<Polynomial<F, LagrangeCoeff>>,
    pub instance_polys: Vec<Polynomial<F, Coeff>>,
}

#[derive(Clone)]
pub(super) struct AdviceSingle<F: PrimeField, B: PolynomialRepresentation> {
    pub advice_polys: Vec<Polynomial<F, B>>,
}

/// Keep dense field elements for the common case and allocate denominator
/// storage only in columns that actually receive a nontrivial rational.
struct PackedAdviceColumn<F> {
    numerators: Vec<F>,
    denominators: Option<Vec<F>>,
}

impl<F: Field> PackedAdviceColumn<F> {
    fn assign(&mut self, row: usize, value: Rational<F>) -> Result<(), Error> {
        let rows = self.numerators.len();
        *self.numerators.get_mut(row).ok_or(Error::BoundsFailure)? = value.numerator();
        match value.denominator() {
            Some(denominator) => {
                self.denominators.get_or_insert_with(|| vec![F::ONE; rows])[row] = denominator;
            }
            None => {
                if let Some(values) = self.denominators.as_mut() {
                    values[row] = F::ONE;
                }
            }
        }
        Ok(())
    }

    fn resolve(mut self) -> Vec<F> {
        if let Some(mut denominators) = self.denominators {
            for (numerators, chunk) in
                self.numerators.chunks_mut(1 << 16).zip(denominators.chunks_mut(1 << 16))
            {
                chunk.iter_mut().batch_invert();
                for (numerator, denominator) in numerators.iter_mut().zip(chunk) {
                    *numerator *= *denominator;
                }
            }
        }
        self.numerators
    }
}

enum WitnessAdvice<F> {
    Dense(Vec<Polynomial<Rational<F>, LagrangeCoeff>>),
    Packed(Vec<PackedAdviceColumn<F>>),
}

struct WitnessCollection<'a, F: Field> {
    k: u32,
    current_phase: sealed::Phase,
    advice: WitnessAdvice<F>,
    unblinded_advice: HashSet<usize>,
    challenges: &'a HashMap<usize, F>,
    instances: &'a [&'a [F]],
    usable_rows: RangeTo<usize>,
    _marker: std::marker::PhantomData<F>,
}

impl<F: Field> Assignment<F> for WitnessCollection<'_, F> {
    fn enter_region<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        // Do nothing; we don't care about regions in this context.
    }

    fn exit_region(&mut self) {
        // Do nothing; we don't care about regions in this context.
    }

    fn enable_selector<A, AR>(&mut self, _: A, _: &Selector, _: usize) -> Result<(), Error>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        // We only care about advice columns here

        Ok(())
    }

    fn annotate_column<A, AR>(&mut self, _annotation: A, _column: Column<Any>)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        // Do nothing
    }

    fn query_instance(&self, column: Column<Instance>, row: usize) -> Result<Value<F>, Error> {
        if !self.usable_rows.contains(&row) {
            return Err(Error::not_enough_rows_available(self.k));
        }

        self.instances
            .get(column.index())
            .and_then(|column| column.get(row))
            .map(|v| Value::known(*v))
            .ok_or(Error::BoundsFailure)
    }

    fn assign_advice<V, VR, A, AR>(
        &mut self,
        _: A,
        column: Column<Advice>,
        row: usize,
        to: V,
    ) -> Result<(), Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        // Ignore assignment of advice column in different phase than current one.
        if self.current_phase != column.column_type().phase {
            return Ok(());
        }

        if !self.usable_rows.contains(&row) {
            return Err(Error::not_enough_rows_available(self.k));
        }

        match &mut self.advice {
            WitnessAdvice::Dense(columns) => {
                *columns
                    .get_mut(column.index())
                    .and_then(|values| values.get_mut(row))
                    .ok_or(Error::BoundsFailure)? = to().into_field().assign()?;
                Ok(())
            }
            WitnessAdvice::Packed(columns) => columns
                .get_mut(column.index())
                .ok_or(Error::BoundsFailure)?
                .assign(row, to().into_field().assign()?),
        }
    }

    fn assign_fixed<V, VR, A, AR>(
        &mut self,
        _: A,
        _: Column<Fixed>,
        _: usize,
        _: V,
    ) -> Result<(), Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        // We only care about advice columns here

        Ok(())
    }

    fn copy(&mut self, _: Column<Any>, _: usize, _: Column<Any>, _: usize) -> Result<(), Error> {
        // We only care about advice columns here

        Ok(())
    }

    fn fill_from_row(
        &mut self,
        _: Column<Fixed>,
        _: usize,
        _: Value<Rational<F>>,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn get_challenge(&self, challenge: Challenge) -> Value<F> {
        self.challenges
            .get(&challenge.index())
            .cloned()
            .map(Value::known)
            .unwrap_or_else(Value::unknown)
    }

    fn push_namespace<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        // Do nothing; we don't care about namespaces in this context.
    }

    fn pop_namespace(&mut self, _: Option<String>) {
        // Do nothing; we don't care about namespaces in this context.
    }
}

#[test]
#[cfg(feature = "dev-curves")]
fn test_create_proof() {
    use midnight_curves::bn256::{Bn256, Fr};
    use rand_core::OsRng;

    use crate::{
        circuit::SimpleFloorPlanner,
        plonk::{keygen_pk, keygen_vk_with_k},
        poly::kzg::{KZGCommitmentScheme, params::ParamsKZG},
        transcript::CircuitTranscript,
    };

    #[derive(Clone, Copy)]
    struct MyCircuit;

    impl<F: Field> Circuit<F> for MyCircuit {
        type Config = ();
        type FloorPlanner = SimpleFloorPlanner;
        #[cfg(feature = "circuit-params")]
        type Params = ();

        fn without_witnesses(&self) -> Self {
            *self
        }

        fn configure(_meta: &mut ConstraintSystem<F>) -> Self::Config {}

        fn synthesize(
            &self,
            _config: Self::Config,
            _layouter: impl crate::circuit::Layouter<F>,
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    const K: u32 = 4;
    let params: ParamsKZG<Bn256> = ParamsKZG::unsafe_setup(K, OsRng);
    let vk = keygen_vk_with_k::<Fr, KZGCommitmentScheme<Bn256>, _>(&params, &MyCircuit, K)
        .expect("keygen_vk should not fail");
    let pk = keygen_pk(vk, &MyCircuit).expect("keygen_pk should not fail");
    let mut transcript = CircuitTranscript::<_>::init();

    // Create proof with wrong number of instances
    let proof = create_proof(
        &params,
        &pk,
        &[MyCircuit, MyCircuit],
        #[cfg(feature = "committed-instances")]
        0,
        &[],
        &mut transcript,
        OsRng,
    );
    assert!(matches!(proof.unwrap_err(), Error::InvalidInstances));

    // Create proof with correct number of instances
    create_proof(
        &params,
        &pk,
        &[MyCircuit, MyCircuit],
        #[cfg(feature = "committed-instances")]
        0,
        &[&[], &[]],
        &mut transcript,
        OsRng,
    )
    .expect("proof generation should not fail");
}

/// Run one isolated prover operation over deterministic field elements.
///
/// The output digest is for comparing reference and bounded implementations.
#[cfg(feature = "bench-trace-phases")]
pub fn benchmark_memory_probe(k: u8, operation: &str, bounded: bool) -> Result<String, Error> {
    use midnight_curves::Fq;

    if !(1..=22).contains(&k) {
        return Err(Error::Synthesis("unsupported memory probe size".into()));
    }
    let rows = 1usize << k;
    let started = std::time::Instant::now();
    let result = match operation {
        "product" => {
            let mut ratios =
                (0..rows).map(|row| Fq::from(1 + (row % 101) as u64)).collect::<Vec<_>>();
            eprintln!(
                "midnight_profile {} begin micro.product",
                started.elapsed().as_nanos()
            );
            let products = if bounded {
                permutation::prefix_products_in_place(&mut ratios, Fq::ONE);
                ratios
            } else {
                permutation::prefix_products(&ratios, Fq::ONE)
            };
            eprintln!(
                "midnight_profile {} end micro.product",
                started.elapsed().as_nanos()
            );
            products
        }
        "advice-trivial" | "advice-fractional" => {
            let mixed = operation == "advice-fractional";
            let witness = |row: usize| {
                let numerator = Fq::from((row % 101) as u64);
                if mixed && row % 1024 == 0 {
                    Rational::Rational(numerator, Fq::from((row % 17) as u64))
                } else {
                    Rational::Trivial(numerator)
                }
            };
            eprintln!(
                "midnight_profile {} begin micro.advice",
                started.elapsed().as_nanos()
            );
            let values = if bounded {
                let mut column = PackedAdviceColumn {
                    numerators: vec![Fq::ZERO; rows],
                    denominators: None,
                };
                for row in 0..rows {
                    column.assign(row, witness(row))?;
                }
                column.resolve()
            } else {
                let column = Polynomial {
                    values: (0..rows).map(witness).collect(),
                    _marker: std::marker::PhantomData,
                };
                batch_invert_rational(vec![column]).pop().unwrap().values
            };
            eprintln!(
                "midnight_profile {} end micro.advice",
                started.elapsed().as_nanos()
            );
            values
        }
        _ => {
            return Err(Error::Synthesis(
                "unsupported memory probe operation".into(),
            ));
        }
    };
    let mut digest = blake2b_simd::Params::new().hash_length(32).to_state();
    for value in result {
        digest.update(value.to_repr().as_ref());
    }
    Ok(digest.finalize().to_hex().to_string())
}
