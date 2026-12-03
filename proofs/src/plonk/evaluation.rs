use ff::{PrimeField, WithSmallOrderMulGroup};
use group::ff::Field;

#[cfg(all(
    feature = "bench-trace-phases",
    feature = "disk-spill",
    not(target_family = "wasm")
))]
use super::mmap_pk::MappedScratch;
use super::{ConstraintSystem, Expression, ProverContext};
use crate::{
    plonk::{
        cosets::{build_domain_cosets, CosetStoragePolicy},
        lookup, permutation, trash, Any, Column,
    },
    poly::{
        Coeff, EvaluationDomain, ExtendedLagrangeCoeff, Polynomial, PolynomialRepresentation,
        PolynomialView, Rotation,
    },
    utils::arithmetic::parallelize,
};

pub(super) enum PermutationKeyCosets<'a, F> {
    Ready(&'a [PolynomialView<'a, F, ExtendedLagrangeCoeff>]),
    Deferred {
        coefficients: &'a [PolynomialView<'a, F, Coeff>],
        storage: &'a CosetStoragePolicy,
        by_set: bool,
    },
}

pub(super) enum Numerator<F> {
    Heap(Polynomial<F, ExtendedLagrangeCoeff>),
    #[cfg(all(
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    Mapped(MappedScratch<F>),
}

impl<F: WithSmallOrderMulGroup<3>> Numerator<F> {
    fn zeroed(
        domain: &EvaluationDomain<F>,
        storage: &CosetStoragePolicy,
        tiled: bool,
    ) -> std::io::Result<Self> {
        #[cfg(all(
            feature = "bench-trace-phases",
            feature = "disk-spill",
            not(target_family = "wasm")
        ))]
        if let (Ok("1"), Some(dir)) = (
            std::env::var("MIDNIGHT_BENCH_MAP_QUOTIENT_NUMERATOR").as_deref(),
            storage.spill_dir_at(domain.k()),
        ) {
            let mut scratch = MappedScratch::new(dir, domain.extended_len(), F::ZERO)?;
            #[cfg(unix)]
            if tiled {
                scratch.reclaim_written_window(0, domain.extended_len())?;
            }
            return Ok(Self::Mapped(scratch));
        }
        #[cfg(not(all(
            feature = "bench-trace-phases",
            feature = "disk-spill",
            not(target_family = "wasm")
        )))]
        let _ = (storage, tiled);
        Ok(Self::Heap(domain.empty_extended()))
    }

    fn values_mut(&mut self) -> &mut [F] {
        match self {
            Self::Heap(poly) => &mut poly.values,
            #[cfg(all(
                feature = "bench-trace-phases",
                feature = "disk-spill",
                not(target_family = "wasm")
            ))]
            Self::Mapped(mapped) => mapped.values_mut(),
        }
    }

    fn accumulate(
        &mut self,
        tiled: bool,
        operation: impl Fn(&mut [F], usize) + Send + Sync + Clone,
    ) -> std::io::Result<()> {
        #[cfg(all(
            unix,
            feature = "bench-trace-phases",
            feature = "disk-spill",
            not(target_family = "wasm")
        ))]
        if let Self::Mapped(mapped) = self {
            if tiled {
                let len = mapped.values_mut().len();
                let tile_rows = 1 << 18;
                for start in (0..len).step_by(tile_rows) {
                    let end = (start + tile_rows).min(len);
                    parallelize(&mut mapped.values_mut()[start..end], |values, offset| {
                        operation(values, start + offset);
                    });
                    mapped.reclaim_written_window(start, end)?;
                }
                return Ok(());
            }
        }
        let _ = tiled;
        parallelize(self.values_mut(), operation);
        Ok(())
    }

    pub(super) fn into_polynomial(
        self,
        context: &ProverContext,
    ) -> Polynomial<F, ExtendedLagrangeCoeff> {
        #[cfg(not(all(
            feature = "bench-trace-phases",
            feature = "disk-spill",
            not(target_family = "wasm")
        )))]
        let _ = context;
        match self {
            Self::Heap(poly) => poly,
            #[cfg(all(
                feature = "bench-trace-phases",
                feature = "disk-spill",
                not(target_family = "wasm")
            ))]
            Self::Mapped(mut mapped) => {
                let _phase = context.span("quotient.materialise_numerator");
                Polynomial {
                    values: mapped.values_mut().to_vec(),
                    _marker: Default::default(),
                }
            }
        }
    }
}

/// Return the index in the polynomial of size `isize` after rotation `rot`.
pub(crate) fn get_rotation_idx(idx: usize, rot: i32, rot_scale: i32, isize: i32) -> usize {
    (((idx as i32) + (rot * rot_scale)).rem_euclid(isize)) as usize
}

/// Value used in a calculation
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd)]
pub enum ValueSource {
    /// This is a constant value
    Constant(usize),
    /// This is an intermediate value
    Intermediate(usize),
    /// This is a fixed column
    Fixed(usize, usize),
    /// This is an advice (witness) column
    Advice(usize, usize),
    /// This is an instance (external) column
    Instance(usize, usize),
    /// This is a challenge
    Challenge(usize),
    /// beta
    Beta(),
    /// gamma
    Gamma(),
    /// theta
    Theta(),
    /// trash challenge
    TrashChallenge(),
    /// y
    Y(),
    /// Previous value
    PreviousValue(),
}

impl Default for ValueSource {
    fn default() -> Self {
        ValueSource::Constant(0)
    }
}

impl ValueSource {
    /// Get the value for this source
    #[allow(clippy::too_many_arguments)]
    pub fn get<F: Field, B: PolynomialRepresentation>(
        &self,
        rotations: &[usize],
        constants: &[F],
        intermediates: &[F],
        fixed_values: &[PolynomialView<'_, F, B>],
        advice_values: &[PolynomialView<'_, F, B>],
        instance_values: &[PolynomialView<'_, F, B>],
        challenges: &[F],
        beta: &F,
        gamma: &F,
        theta: &F,
        trash_challenge: &F,
        y: &F,
        previous_value: &F,
    ) -> F {
        match self {
            ValueSource::Constant(idx) => constants[*idx],
            ValueSource::Intermediate(idx) => intermediates[*idx],
            ValueSource::Fixed(column_index, rotation) => {
                fixed_values[*column_index][rotations[*rotation]]
            }
            ValueSource::Advice(column_index, rotation) => {
                advice_values[*column_index][rotations[*rotation]]
            }
            ValueSource::Instance(column_index, rotation) => {
                instance_values[*column_index][rotations[*rotation]]
            }
            ValueSource::Challenge(index) => challenges[*index],
            ValueSource::Beta() => *beta,
            ValueSource::Gamma() => *gamma,
            ValueSource::Theta() => *theta,
            ValueSource::TrashChallenge() => *trash_challenge,
            ValueSource::Y() => *y,
            ValueSource::PreviousValue() => *previous_value,
        }
    }
}

/// Calculation
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Calculation {
    /// This is an addition
    Add(ValueSource, ValueSource),
    /// This is a subtraction
    Sub(ValueSource, ValueSource),
    /// This is a product
    Mul(ValueSource, ValueSource),
    /// This is a square
    Square(ValueSource),
    /// This is a double
    Double(ValueSource),
    /// This is a negation
    Negate(ValueSource),
    /// This is Horner's rule: `val = a; val = val * c + b[]`
    Horner(ValueSource, Vec<ValueSource>, ValueSource),
    /// This is a simple assignment
    Store(ValueSource),
}

impl Calculation {
    /// Get the resulting value of this calculation
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate<F: Field, B: PolynomialRepresentation>(
        &self,
        rotations: &[usize],
        constants: &[F],
        intermediates: &[F],
        fixed_values: &[PolynomialView<'_, F, B>],
        advice_values: &[PolynomialView<'_, F, B>],
        instance_values: &[PolynomialView<'_, F, B>],
        challenges: &[F],
        beta: &F,
        gamma: &F,
        theta: &F,
        trash_challenge: &F,
        y: &F,
        previous_value: &F,
    ) -> F {
        let get_value = |value: &ValueSource| {
            value.get(
                rotations,
                constants,
                intermediates,
                fixed_values,
                advice_values,
                instance_values,
                challenges,
                beta,
                gamma,
                theta,
                trash_challenge,
                y,
                previous_value,
            )
        };
        match self {
            Calculation::Add(a, b) => get_value(a) + get_value(b),
            Calculation::Sub(a, b) => get_value(a) - get_value(b),
            Calculation::Mul(a, b) => get_value(a) * get_value(b),
            Calculation::Square(v) => get_value(v).square(),
            Calculation::Double(v) => get_value(v).double(),
            Calculation::Negate(v) => -get_value(v),
            Calculation::Horner(start_value, parts, factor) => {
                let factor = get_value(factor);
                let mut value = get_value(start_value);
                for part in parts.iter() {
                    value = value * factor + get_value(part);
                }
                value
            }
            Calculation::Store(v) => get_value(v),
        }
    }
}

/// Evaluator
#[derive(Clone, Default, Debug)]
pub struct Evaluator<F: PrimeField> {
    ///  Custom gates evalution
    pub custom_gates: GraphEvaluator<F>,
    ///  Lookups evalution
    pub lookups: Vec<GraphEvaluator<F>>,
    ///  Trashcans evalution
    pub trashcans: Vec<GraphEvaluator<F>>,
}

/// GraphEvaluator
#[derive(Clone, Debug)]
pub struct GraphEvaluator<F: PrimeField> {
    /// Constants
    pub constants: Vec<F>,
    /// Rotations
    pub rotations: Vec<i32>,
    /// Calculations
    pub calculations: Vec<CalculationInfo>,
    /// Number of intermediates
    pub num_intermediates: usize,
}

/// EvaluationData
#[derive(Default, Debug)]
pub struct EvaluationData<F: PrimeField> {
    /// Intermediates
    pub intermediates: Vec<F>,
    /// Rotations
    pub rotations: Vec<usize>,
}

/// CaluclationInfo
#[derive(Clone, Debug)]
pub struct CalculationInfo {
    /// Calculation
    pub calculation: Calculation,
    /// Target
    pub target: usize,
}

impl<F: WithSmallOrderMulGroup<3>> Evaluator<F> {
    /// Creates a new evaluation structure
    pub fn new(cs: &ConstraintSystem<F>) -> Self {
        let mut ev = Evaluator::default();

        // Custom gates
        let mut parts = Vec::new();
        for gate in cs.gates.iter() {
            parts
                .extend(gate.polynomials().iter().map(|poly| ev.custom_gates.add_expression(poly)));
        }
        ev.custom_gates.add_calculation(Calculation::Horner(
            ValueSource::PreviousValue(),
            parts,
            ValueSource::Y(),
        ));

        // Lookups
        for lookup in cs.lookups.iter() {
            let mut graph = GraphEvaluator::default();

            let mut evaluate_lc = |expressions: &Vec<Expression<_>>| {
                let parts = expressions.iter().map(|expr| graph.add_expression(expr)).collect();
                graph.add_calculation(Calculation::Horner(
                    ValueSource::Constant(0),
                    parts,
                    ValueSource::Theta(),
                ))
            };

            // Input coset
            let compressed_input_coset = evaluate_lc(&lookup.input_expressions);
            // table coset
            let compressed_table_coset = evaluate_lc(&lookup.table_expressions);
            // z(\omega X) (a'(X) + \beta) (s'(X) + \gamma)
            let right_gamma = graph.add_calculation(Calculation::Add(
                compressed_table_coset,
                ValueSource::Gamma(),
            ));
            let lc = graph.add_calculation(Calculation::Add(
                compressed_input_coset,
                ValueSource::Beta(),
            ));
            graph.add_calculation(Calculation::Mul(lc, right_gamma));

            ev.lookups.push(graph);
        }

        // Trashcans
        for trash in cs.trashcans.iter() {
            let mut graph = GraphEvaluator::default();

            let parts = trash
                .constraint_expressions()
                .iter()
                .map(|expr| graph.add_expression(expr))
                .collect();

            graph.add_calculation(Calculation::Horner(
                ValueSource::Constant(0),
                parts,
                ValueSource::TrashChallenge(),
            ));

            ev.trashcans.push(graph);
        }

        ev
    }

    /// Evaluate numerator polynomial `nu(X)` of the quotient polynomial
    /// `h(X) = nu(X) / (X^n-1)`
    #[allow(clippy::too_many_arguments)]
    pub(super) fn evaluate_numerator(
        &self,
        domain: &EvaluationDomain<F>,
        cs: &ConstraintSystem<F>,
        advice: &[&[PolynomialView<'_, F, ExtendedLagrangeCoeff>]],
        instance: &[&[PolynomialView<'_, F, ExtendedLagrangeCoeff>]],
        fixed: &[PolynomialView<'_, F, ExtendedLagrangeCoeff>],
        challenges: &[F],
        y: F,
        beta: F,
        gamma: F,
        theta: F,
        trash_challenge: F,
        lookups: &[Vec<lookup::prover::Committed<F>>],
        trashcans: &[Vec<trash::prover::Committed<F>>],
        permutations: &[permutation::prover::Committed<F>],
        l0: PolynomialView<'_, F, ExtendedLagrangeCoeff>,
        l_last: PolynomialView<'_, F, ExtendedLagrangeCoeff>,
        l_active_row: PolynomialView<'_, F, ExtendedLagrangeCoeff>,
        permutation_key: PermutationKeyCosets<'_, F>,
        witness_coset_policy: &CosetStoragePolicy,
        context: &ProverContext,
    ) -> std::io::Result<Numerator<F>> {
        type B = ExtendedLagrangeCoeff;
        let size = B::len(domain);
        let rot_scale = 1 << (B::k(domain) - domain.k());
        let omega = B::omega(domain);
        let isize = size as i32;
        let one = F::ONE;

        let p = &cs.permutation;

        let tiled = cfg!(all(unix, feature = "bench-trace-phases"))
            && std::env::var("MIDNIGHT_BENCH_TILE_QUOTIENT_NUMERATOR").as_deref() == Ok("1");
        let mut numerator = {
            let _phase = context.span("quotient.allocate_numerator");
            Numerator::zeroed(domain, witness_coset_policy, tiled)?
        };

        // Core expression evaluations
        for ((((advice, instance), lookups), trashcans), permutation) in advice
            .iter()
            .zip(instance.iter())
            .zip(lookups.iter())
            .zip(trashcans.iter())
            .zip(permutations.iter())
        {
            // Custom gates
            let gates = context.span("quotient.custom_gates");
            numerator.accumulate(tiled, |values, start| {
                let mut eval_data = self.custom_gates.instance();
                for (i, value) in values.iter_mut().enumerate() {
                    let idx = start + i;
                    *value = self.custom_gates.evaluate::<B>(
                        &mut eval_data,
                        fixed,
                        advice,
                        instance,
                        challenges,
                        &beta,
                        &gamma,
                        &theta,
                        &trash_challenge,
                        &y,
                        value,
                        idx,
                        rot_scale,
                        isize,
                    );
                }
            })?;
            drop(gates);

            // Permutations
            let sets = &permutation.sets;
            if !sets.is_empty() {
                let built_permutation_key;
                let deferred_views;
                let permutation_pk_cosets = match &permutation_key {
                    PermutationKeyCosets::Ready(views) => Some(*views),
                    PermutationKeyCosets::Deferred { by_set: true, .. } => None,
                    PermutationKeyCosets::Deferred {
                        coefficients,
                        storage,
                        by_set: false,
                    } => {
                        let _phase = context.span("quotient.permutation_key_cosets");
                        built_permutation_key = build_domain_cosets(coefficients, domain, storage)?;
                        deferred_views = built_permutation_key.views();
                        Some(deferred_views.as_slice())
                    }
                };
                let blinding_factors = cs.blinding_factors();
                let last_rotation = Rotation(-((blinding_factors + 1) as i32));
                let chunk_len = cs.degree() - 2;
                let delta_start = beta * &B::g_coset(domain);

                let inputs: Vec<_> =
                    sets.iter().map(|set| set.permutation_product_poly.view()).collect();
                let storage = {
                    let _phase = context.span("quotient.permutation_cosets");
                    build_domain_cosets(&inputs, domain, witness_coset_policy)?
                };
                let permutation_product_cosets = storage.views();

                let first_set_permutation_product_coset =
                    permutation_product_cosets.first().unwrap();
                let last_set_permutation_product_coset = permutation_product_cosets.last().unwrap();

                let add_boundaries = |value: &mut F, idx| {
                    let r_last = get_rotation_idx(idx, last_rotation.0, rot_scale, isize);

                    // First and last constraints, followed by links between
                    // sets.
                    *value =
                        *value * y + ((one - first_set_permutation_product_coset[idx]) * l0[idx]);
                    *value = *value * y
                        + ((last_set_permutation_product_coset[idx]
                            * last_set_permutation_product_coset[idx]
                            - last_set_permutation_product_coset[idx])
                            * l_last[idx]);
                    for pair in permutation_product_cosets.windows(2) {
                        *value = *value * y + ((pair[1][idx] - pair[0][r_last]) * l0[idx]);
                    }
                };
                let column_view = |column: Column<Any>| match column.column_type() {
                    Any::Advice(_) => &advice[column.index()],
                    Any::Fixed => &fixed[column.index()],
                    Any::Instance => &instance[column.index()],
                };
                let add_set = |value: &mut F,
                               idx,
                               r_next,
                               product: &PolynomialView<'_, F, B>,
                               columns: &[Column<Any>],
                               cosets: &[PolynomialView<'_, F, B>],
                               current_delta: &mut F| {
                    let mut left = product[r_next];
                    for (values, permutation) in
                        columns.iter().copied().map(column_view).zip(cosets)
                    {
                        left *= values[idx] + beta * permutation[idx] + gamma;
                    }

                    let mut right = product[idx];
                    for values in columns.iter().copied().map(column_view) {
                        right *= values[idx] + *current_delta + gamma;
                        *current_delta *= &F::DELTA;
                    }

                    *value = *value * y + ((left - right) * l_active_row[idx]);
                };

                if let Some(permutation_pk_cosets) = permutation_pk_cosets {
                    let _phase = context.span("quotient.permutation_constraints");
                    numerator.accumulate(tiled, |values, start| {
                        let mut beta_term = omega.pow_vartime([start as u64, 0, 0, 0]);
                        for (i, value) in values.iter_mut().enumerate() {
                            let idx = start + i;
                            let r_next = get_rotation_idx(idx, 1, rot_scale, isize);
                            add_boundaries(value, idx);
                            let mut current_delta = delta_start * beta_term;
                            for ((product, columns), cosets) in permutation_product_cosets
                                .iter()
                                .zip(p.columns.chunks(chunk_len))
                                .zip(permutation_pk_cosets.chunks(chunk_len))
                            {
                                add_set(
                                    value,
                                    idx,
                                    r_next,
                                    product,
                                    columns,
                                    cosets,
                                    &mut current_delta,
                                );
                            }
                            beta_term *= &omega;
                        }
                    })?;
                } else if let PermutationKeyCosets::Deferred {
                    coefficients,
                    storage,
                    by_set: true,
                } = &permutation_key
                {
                    {
                        let _phase = context.span("quotient.permutation_constraints");
                        numerator.accumulate(tiled, |values, start| {
                            for (i, value) in values.iter_mut().enumerate() {
                                add_boundaries(value, start + i);
                            }
                        })?;
                    }

                    // Each pass appends one term to the same Horner fold.
                    // DELTA advances by one exponent per preceding column.
                    let mut set_delta = delta_start;
                    for ((product, columns), coefficients) in permutation_product_cosets
                        .iter()
                        .zip(p.columns.chunks(chunk_len))
                        .zip(coefficients.chunks(chunk_len))
                    {
                        let cosets = {
                            let _phase = context.span("quotient.permutation_key_cosets");
                            build_domain_cosets(coefficients, domain, storage)?
                        };
                        let views = cosets.views();
                        let _phase = context.span("quotient.permutation_constraints");
                        numerator.accumulate(tiled, |values, start| {
                            let mut beta_term = omega.pow_vartime([start as u64, 0, 0, 0]);
                            for (i, value) in values.iter_mut().enumerate() {
                                let idx = start + i;
                                let r_next = get_rotation_idx(idx, 1, rot_scale, isize);
                                let mut current_delta = set_delta * beta_term;
                                add_set(
                                    value,
                                    idx,
                                    r_next,
                                    product,
                                    columns,
                                    &views,
                                    &mut current_delta,
                                );
                                beta_term *= &omega;
                            }
                        })?;
                        for _ in columns {
                            set_delta *= &F::DELTA;
                        }
                    }
                }
            }

            // Lookups
            for (n, lookup) in lookups.iter().enumerate() {
                // Polynomials required for this lookup.
                // Calculated here so these only have to be kept in memory for the short time
                // they are actually needed.
                let inputs = [
                    lookup.product_poly.view(),
                    lookup.permuted_input_poly.view(),
                    lookup.permuted_table_poly.view(),
                ];
                let storage = {
                    let _phase = context.span("quotient.lookup_cosets");
                    build_domain_cosets(&inputs, domain, witness_coset_policy)?
                };
                let views = storage.views();
                let product_coset = &views[0];
                let permuted_input_coset = &views[1];
                let permuted_table_coset = &views[2];

                // Lookup constraints
                let _phase = context.span("quotient.lookup_constraints");
                numerator.accumulate(tiled, |values, start| {
                    let lookup_evaluator = &self.lookups[n];
                    let mut eval_data = lookup_evaluator.instance();
                    for (i, value) in values.iter_mut().enumerate() {
                        let idx = start + i;

                        let table_value = lookup_evaluator.evaluate(
                            &mut eval_data,
                            fixed,
                            advice,
                            instance,
                            challenges,
                            &beta,
                            &gamma,
                            &theta,
                            &trash_challenge,
                            &y,
                            &F::ZERO,
                            idx,
                            rot_scale,
                            isize,
                        );

                        let r_next = get_rotation_idx(idx, 1, rot_scale, isize);
                        let r_prev = get_rotation_idx(idx, -1, rot_scale, isize);

                        let a_minus_s = permuted_input_coset[idx] - permuted_table_coset[idx];
                        // l_0(X) * (1 - z(X)) = 0
                        *value = *value * y + ((one - product_coset[idx]) * l0[idx]);
                        // l_last(X) * (z(X)^2 - z(X)) = 0
                        *value = *value * y
                            + ((product_coset[idx] * product_coset[idx] - product_coset[idx])
                                * l_last[idx]);
                        // (1 - (l_last(X) + l_blind(X))) * (
                        //   z(\omega X) (a'(X) + \beta) (s'(X) + \gamma)
                        //   - z(X) (\theta^{m-1} a_0(X) + ... + a_{m-1}(X) + \beta) (\theta^{m-1}
                        //     s_0(X) + ... + s_{m-1}(X) + \gamma)
                        // ) = 0
                        *value = *value * y
                            + ((product_coset[r_next]
                                * (permuted_input_coset[idx] + beta)
                                * (permuted_table_coset[idx] + gamma)
                                - product_coset[idx] * table_value)
                                * l_active_row[idx]);
                        // Check that the first values in the permuted input expression and permuted
                        // fixed expression are the same.
                        // l_0(X) * (a'(X) - s'(X)) = 0
                        *value = *value * y + (a_minus_s * l0[idx]);
                        // Check that each value in the permuted lookup input expression is either
                        // equal to the value above it, or the value at the same index in the
                        // permuted table expression.
                        // (1 - (l_last + l_blind)) * (a′(X) − s′(X))⋅(a′(X) − a′(\omega^{-1} X)) =
                        // 0
                        *value = *value * y
                            + (a_minus_s
                                * (permuted_input_coset[idx] - permuted_input_coset[r_prev])
                                * l_active_row[idx]);
                    }
                })?;
            }

            // Trashcans
            for (n, trash) in trashcans.iter().enumerate() {
                // Polynomials required for this trash argument.
                // Calculated here so these only have to be kept in memory for the short time
                // they are actually needed.
                let input = [trash.trash_poly.view()];
                let storage = {
                    let _phase = context.span("quotient.trash_cosets");
                    build_domain_cosets(&input, domain, witness_coset_policy)?
                };
                let views = storage.views();
                let trash_poly = &views[0];

                // Trash argument constraints.
                let _phase = context.span("quotient.trash_constraints");
                numerator.accumulate(tiled, |values, start| {
                    let trash_evaluator = &self.trashcans[n];
                    let argument = &cs.trashcans[n];
                    let mut eval_data = trash_evaluator.instance();
                    for (i, value) in values.iter_mut().enumerate() {
                        let idx = start + i;

                        let compressed_expression = trash_evaluator.evaluate(
                            &mut eval_data,
                            fixed,
                            advice,
                            instance,
                            challenges,
                            &beta,
                            &gamma,
                            &theta,
                            &trash_challenge,
                            &y,
                            &F::ZERO,
                            idx,
                            rot_scale,
                            isize,
                        );

                        let q = match argument.selector() {
                            Expression::Fixed(query) => fixed[query.column_index()][idx],
                            _ => unreachable!(),
                        };

                        // compressed_expressions - (1 - q) * trash
                        *value = *value * y + (compressed_expression - (one - q) * trash_poly[idx]);
                    }
                })?;
            }
        }
        Ok(numerator)
    }
}

impl<F: PrimeField> Default for GraphEvaluator<F> {
    fn default() -> Self {
        Self {
            // Fixed positions to allow easy access
            constants: vec![F::ZERO, F::ONE, F::from(2u64)],
            rotations: Vec::new(),
            calculations: Vec::new(),
            num_intermediates: 0,
        }
    }
}

impl<F: PrimeField> GraphEvaluator<F> {
    /// Adds a rotation
    fn add_rotation(&mut self, rotation: &Rotation) -> usize {
        let position = self.rotations.iter().position(|&c| c == rotation.0);
        match position {
            Some(pos) => pos,
            None => {
                self.rotations.push(rotation.0);
                self.rotations.len() - 1
            }
        }
    }

    /// Adds a constant
    fn add_constant(&mut self, constant: &F) -> ValueSource {
        let position = self.constants.iter().position(|&c| c == *constant);
        ValueSource::Constant(match position {
            Some(pos) => pos,
            None => {
                self.constants.push(*constant);
                self.constants.len() - 1
            }
        })
    }

    /// Adds a calculation.
    /// Currently does the simplest thing possible: just stores the
    /// resulting value so the result can be reused  when that calculation
    /// is done multiple times.
    fn add_calculation(&mut self, calculation: Calculation) -> ValueSource {
        let existing_calculation = self.calculations.iter().find(|c| c.calculation == calculation);
        match existing_calculation {
            Some(existing_calculation) => ValueSource::Intermediate(existing_calculation.target),
            None => {
                let target = self.num_intermediates;
                self.calculations.push(CalculationInfo {
                    calculation,
                    target,
                });
                self.num_intermediates += 1;
                ValueSource::Intermediate(target)
            }
        }
    }

    /// Generates an optimized evaluation for the expression
    fn add_expression(&mut self, expr: &Expression<F>) -> ValueSource {
        match expr {
            Expression::Constant(scalar) => self.add_constant(scalar),
            Expression::Selector(_selector) => unreachable!(),
            Expression::Fixed(query) => {
                let rot_idx = self.add_rotation(&query.rotation);
                self.add_calculation(Calculation::Store(ValueSource::Fixed(
                    query.column_index,
                    rot_idx,
                )))
            }
            Expression::Advice(query) => {
                let rot_idx = self.add_rotation(&query.rotation);
                self.add_calculation(Calculation::Store(ValueSource::Advice(
                    query.column_index,
                    rot_idx,
                )))
            }
            Expression::Instance(query) => {
                let rot_idx = self.add_rotation(&query.rotation);
                self.add_calculation(Calculation::Store(ValueSource::Instance(
                    query.column_index,
                    rot_idx,
                )))
            }
            Expression::Challenge(challenge) => self.add_calculation(Calculation::Store(
                ValueSource::Challenge(challenge.index()),
            )),
            Expression::Negated(a) => match **a {
                Expression::Constant(scalar) => self.add_constant(&-scalar),
                _ => {
                    let result_a = self.add_expression(a);
                    match result_a {
                        ValueSource::Constant(0) => result_a,
                        _ => self.add_calculation(Calculation::Negate(result_a)),
                    }
                }
            },
            Expression::Sum(a, b) => {
                // Undo subtraction stored as a + (-b) in expressions
                match &**b {
                    Expression::Negated(b_int) => {
                        let result_a = self.add_expression(a);
                        let result_b = self.add_expression(b_int);
                        if result_a == ValueSource::Constant(0) {
                            self.add_calculation(Calculation::Negate(result_b))
                        } else if result_b == ValueSource::Constant(0) {
                            result_a
                        } else {
                            self.add_calculation(Calculation::Sub(result_a, result_b))
                        }
                    }
                    _ => {
                        let result_a = self.add_expression(a);
                        let result_b = self.add_expression(b);
                        if result_a == ValueSource::Constant(0) {
                            result_b
                        } else if result_b == ValueSource::Constant(0) {
                            result_a
                        } else if result_a <= result_b {
                            self.add_calculation(Calculation::Add(result_a, result_b))
                        } else {
                            self.add_calculation(Calculation::Add(result_b, result_a))
                        }
                    }
                }
            }
            Expression::Product(a, b) => {
                let result_a = self.add_expression(a);
                let result_b = self.add_expression(b);
                if result_a == ValueSource::Constant(0) || result_b == ValueSource::Constant(0) {
                    ValueSource::Constant(0)
                } else if result_a == ValueSource::Constant(1) {
                    result_b
                } else if result_b == ValueSource::Constant(1) {
                    result_a
                } else if result_a == ValueSource::Constant(2) {
                    self.add_calculation(Calculation::Double(result_b))
                } else if result_b == ValueSource::Constant(2) {
                    self.add_calculation(Calculation::Double(result_a))
                } else if result_a == result_b {
                    self.add_calculation(Calculation::Square(result_a))
                } else if result_a <= result_b {
                    self.add_calculation(Calculation::Mul(result_a, result_b))
                } else {
                    self.add_calculation(Calculation::Mul(result_b, result_a))
                }
            }
            Expression::Scaled(a, f) => {
                if *f == F::ZERO {
                    ValueSource::Constant(0)
                } else if *f == F::ONE {
                    self.add_expression(a)
                } else {
                    let cst = self.add_constant(f);
                    let result_a = self.add_expression(a);
                    self.add_calculation(Calculation::Mul(result_a, cst))
                }
            }
        }
    }

    /// Creates a new evaluation structure
    pub fn instance(&self) -> EvaluationData<F> {
        EvaluationData {
            intermediates: vec![F::ZERO; self.num_intermediates],
            rotations: vec![0usize; self.rotations.len()],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate<B: PolynomialRepresentation>(
        &self,
        data: &mut EvaluationData<F>,
        fixed: &[PolynomialView<'_, F, B>],
        advice: &[PolynomialView<'_, F, B>],
        instance: &[PolynomialView<'_, F, B>],
        challenges: &[F],
        beta: &F,
        gamma: &F,
        theta: &F,
        trash_challenge: &F,
        y: &F,
        previous_value: &F,
        idx: usize,
        rot_scale: i32,
        isize: i32,
    ) -> F {
        // All rotation index values
        for (rot_idx, rot) in self.rotations.iter().enumerate() {
            data.rotations[rot_idx] = get_rotation_idx(idx, *rot, rot_scale, isize);
        }

        // All calculations, with cached intermediate results
        for calc in self.calculations.iter() {
            data.intermediates[calc.target] = calc.calculation.evaluate(
                &data.rotations,
                &self.constants,
                &data.intermediates,
                fixed,
                advice,
                instance,
                challenges,
                beta,
                gamma,
                theta,
                trash_challenge,
                y,
                previous_value,
            );
        }

        // Return the result of the last calculation (if any)
        if let Some(calc) = self.calculations.last() {
            data.intermediates[calc.target]
        } else {
            F::ZERO
        }
    }
}

/// Simple evaluation of an expression
pub fn evaluate<F: Field, B: PolynomialRepresentation>(
    expression: &Expression<F>,
    size: usize,
    rot_scale: i32,
    fixed: &[PolynomialView<'_, F, B>],
    advice: &[PolynomialView<'_, F, B>],
    instance: &[PolynomialView<'_, F, B>],
    challenges: &[F],
) -> Vec<F> {
    let mut values = vec![F::ZERO; size];
    let isize = size as i32;
    parallelize(&mut values, |values, start| {
        for (i, value) in values.iter_mut().enumerate() {
            let idx = start + i;
            *value = expression.evaluate(
                &|scalar| scalar,
                &|_| panic!("virtual selectors are removed during optimization"),
                &|query| {
                    fixed[query.column_index]
                        [get_rotation_idx(idx, query.rotation.0, rot_scale, isize)]
                },
                &|query| {
                    advice[query.column_index]
                        [get_rotation_idx(idx, query.rotation.0, rot_scale, isize)]
                },
                &|query| {
                    instance[query.column_index]
                        [get_rotation_idx(idx, query.rotation.0, rot_scale, isize)]
                },
                &|challenge| challenges[challenge.index()],
                &|a| -a,
                &|a, b| a + &b,
                &|a, b| a * b,
                &|a, scalar| a * scalar,
            );
        }
    });
    values
}
