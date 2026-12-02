#![allow(clippy::many_single_char_names)]
#![allow(clippy::op_ref)]

use std::{
    hash::Hash,
    io,
    marker::PhantomData,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use assert_matches::assert_matches;
use blake2b_simd::State;
use ff::{FromUniformBytes, WithSmallOrderMulGroup};
use midnight_curves::serde::SerdeObject;
#[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
use midnight_proofs::plonk::create_proof_with_coset_policy as create_plonk_proof_with_coset_policy;
use midnight_proofs::{
    circuit::{Cell, Layouter, SimpleFloorPlanner, Value},
    dev::MockProver,
    plonk::{
        create_proof as create_plonk_proof, create_proof_with_context, keygen_pk, keygen_vk,
        keygen_vk_with_k, prepare as prepare_plonk_proof, Advice, CancelToken, Circuit, Column,
        ConstraintSystem, Constraints, CosetStoragePolicy, Error, Fixed, ProveWithPolicyError,
        ProverContext, ProverPhase, ProverProfiler, ProvingKey, TableColumn, VerifyingKey,
    },
    poly::{
        commitment::{Guard, PolynomialCommitmentScheme},
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
        Rotation,
    },
    transcript::{CircuitTranscript, Hashable, Sampleable, Transcript},
    utils::{arithmetic::Field, rational::Rational},
};
use rand_core::{CryptoRng, OsRng, RngCore};

#[derive(Clone)]
struct FailingTranscript {
    inner: CircuitTranscript<State>,
    fail_next: Arc<AtomicBool>,
    fail_at: usize,
    writes: usize,
}

impl Transcript for FailingTranscript {
    type Hash = <CircuitTranscript<State> as Transcript>::Hash;

    fn init() -> Self {
        Self {
            inner: CircuitTranscript::init(),
            fail_next: Arc::new(AtomicBool::new(false)),
            fail_at: usize::MAX,
            writes: 0,
        }
    }

    fn init_from_bytes(bytes: &[u8]) -> Self {
        Self {
            inner: CircuitTranscript::init_from_bytes(bytes),
            ..Self::init()
        }
    }

    fn squeeze_challenge<T: Sampleable<Self::Hash>>(&mut self) -> T {
        self.inner.squeeze_challenge()
    }

    fn common<T: Hashable<Self::Hash>>(&mut self, input: &T) -> io::Result<()> {
        self.inner.common(input)
    }

    fn read<T: Hashable<Self::Hash>>(&mut self) -> io::Result<T> {
        self.inner.read()
    }

    fn write<T: Hashable<Self::Hash>>(&mut self, input: &T) -> io::Result<()> {
        self.writes += 1;
        if self.fail_next.load(Ordering::Relaxed) || self.writes == self.fail_at {
            return Err(io::Error::other("permutation transcript write failed"));
        }
        self.inner.write(input)
    }

    fn finalize(self) -> Vec<u8> {
        self.inner.finalize()
    }

    fn assert_empty(&mut self) -> io::Result<()> {
        self.inner.assert_empty()
    }
}

#[test]
fn plonk_api() {
    const K: u32 = 5;

    #[derive(Clone)]
    struct PlonkConfig {
        a: Column<Advice>,
        b: Column<Advice>,
        c: Column<Advice>,
        d: Column<Advice>,
        e: Column<Advice>,

        sa: Column<Fixed>,
        sb: Column<Fixed>,
        sc: Column<Fixed>,
        sm: Column<Fixed>,
        sp: Column<Fixed>,
        sl: TableColumn,
    }

    #[allow(clippy::type_complexity)]
    trait StandardCs<FF: Field> {
        fn raw_multiply<F>(
            &self,
            layouter: &mut impl Layouter<FF>,
            f: F,
        ) -> Result<(Cell, Cell, Cell), Error>
        where
            F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>;
        fn raw_add<F>(
            &self,
            layouter: &mut impl Layouter<FF>,
            f: F,
        ) -> Result<(Cell, Cell, Cell), Error>
        where
            F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>;
        fn copy(&self, layouter: &mut impl Layouter<FF>, a: Cell, b: Cell) -> Result<(), Error>;
        fn public_input<F>(&self, layouter: &mut impl Layouter<FF>, f: F) -> Result<Cell, Error>
        where
            F: FnMut() -> Value<FF>;
        fn lookup_table(
            &self,
            layouter: &mut impl Layouter<FF>,
            values: &[FF],
        ) -> Result<(), Error>;
    }

    #[derive(Clone)]
    struct MyCircuit<F: Field> {
        a: Value<F>,
        lookup_table: Vec<F>,
        cancel_during_synthesis: Option<CancelToken>,
    }

    struct StandardPlonk<F: Field> {
        config: PlonkConfig,
        _marker: PhantomData<F>,
    }

    impl<FF: Field> StandardPlonk<FF> {
        fn new(config: PlonkConfig) -> Self {
            StandardPlonk {
                config,
                _marker: PhantomData,
            }
        }
    }

    impl<FF: Field> StandardCs<FF> for StandardPlonk<FF> {
        fn raw_multiply<F>(
            &self,
            layouter: &mut impl Layouter<FF>,
            mut f: F,
        ) -> Result<(Cell, Cell, Cell), Error>
        where
            F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>,
        {
            layouter.assign_region(
                || "raw_multiply",
                |mut region| {
                    let mut value = None;
                    let lhs = region.assign_advice(
                        || "lhs",
                        self.config.a,
                        0,
                        || {
                            value = Some(f());
                            value.unwrap().map(|v| v.0)
                        },
                    )?;
                    region.assign_advice(
                        || "lhs^4",
                        self.config.d,
                        0,
                        || value.unwrap().map(|v| v.0).square().square(),
                    )?;
                    let rhs = region.assign_advice(
                        || "rhs",
                        self.config.b,
                        0,
                        || value.unwrap().map(|v| v.1),
                    )?;
                    region.assign_advice(
                        || "rhs^4",
                        self.config.e,
                        0,
                        || value.unwrap().map(|v| v.1).square().square(),
                    )?;
                    let out = region.assign_advice(
                        || "out",
                        self.config.c,
                        0,
                        || value.unwrap().map(|v| v.2),
                    )?;

                    region.assign_fixed(|| "a", self.config.sa, 0, || Value::known(FF::ZERO))?;
                    region.assign_fixed(|| "b", self.config.sb, 0, || Value::known(FF::ZERO))?;
                    region.assign_fixed(|| "c", self.config.sc, 0, || Value::known(FF::ONE))?;
                    region.assign_fixed(|| "a * b", self.config.sm, 0, || Value::known(FF::ONE))?;
                    Ok((lhs.cell(), rhs.cell(), out.cell()))
                },
            )
        }
        fn raw_add<F>(
            &self,
            layouter: &mut impl Layouter<FF>,
            mut f: F,
        ) -> Result<(Cell, Cell, Cell), Error>
        where
            F: FnMut() -> Value<(Rational<FF>, Rational<FF>, Rational<FF>)>,
        {
            layouter.assign_region(
                || "raw_add",
                |mut region| {
                    let mut value = None;
                    let lhs = region.assign_advice(
                        || "lhs",
                        self.config.a,
                        0,
                        || {
                            value = Some(f());
                            value.unwrap().map(|v| v.0)
                        },
                    )?;
                    region.assign_advice(
                        || "lhs^4",
                        self.config.d,
                        0,
                        || value.unwrap().map(|v| v.0).square().square(),
                    )?;
                    let rhs = region.assign_advice(
                        || "rhs",
                        self.config.b,
                        0,
                        || value.unwrap().map(|v| v.1),
                    )?;
                    region.assign_advice(
                        || "rhs^4",
                        self.config.e,
                        0,
                        || value.unwrap().map(|v| v.1).square().square(),
                    )?;
                    let out = region.assign_advice(
                        || "out",
                        self.config.c,
                        0,
                        || value.unwrap().map(|v| v.2),
                    )?;

                    region.assign_fixed(|| "a", self.config.sa, 0, || Value::known(FF::ONE))?;
                    region.assign_fixed(|| "b", self.config.sb, 0, || Value::known(FF::ONE))?;
                    region.assign_fixed(|| "c", self.config.sc, 0, || Value::known(FF::ONE))?;
                    region.assign_fixed(
                        || "a * b",
                        self.config.sm,
                        0,
                        || Value::known(FF::ZERO),
                    )?;
                    Ok((lhs.cell(), rhs.cell(), out.cell()))
                },
            )
        }
        fn copy(
            &self,
            layouter: &mut impl Layouter<FF>,
            left: Cell,
            right: Cell,
        ) -> Result<(), Error> {
            layouter.assign_region(
                || "copy",
                |mut region| {
                    region.constrain_equal(left, right)?;
                    region.constrain_equal(left, right)
                },
            )
        }
        fn public_input<F>(&self, layouter: &mut impl Layouter<FF>, mut f: F) -> Result<Cell, Error>
        where
            F: FnMut() -> Value<FF>,
        {
            layouter.assign_region(
                || "public_input",
                |mut region| {
                    let value = region.assign_advice(|| "value", self.config.a, 0, &mut f)?;
                    region.assign_fixed(
                        || "public",
                        self.config.sp,
                        0,
                        || Value::known(FF::ONE),
                    )?;

                    Ok(value.cell())
                },
            )
        }
        fn lookup_table(
            &self,
            layouter: &mut impl Layouter<FF>,
            values: &[FF],
        ) -> Result<(), Error> {
            layouter.assign_table(
                || "",
                |mut table| {
                    for (index, &value) in values.iter().enumerate() {
                        table.assign_cell(
                            || "table col",
                            self.config.sl,
                            index,
                            || Value::known(value),
                        )?;
                    }
                    Ok(())
                },
            )?;
            Ok(())
        }
    }

    impl<F: Field> Circuit<F> for MyCircuit<F> {
        type Config = PlonkConfig;
        type FloorPlanner = SimpleFloorPlanner;
        #[cfg(feature = "circuit-params")]
        type Params = ();

        fn without_witnesses(&self) -> Self {
            Self {
                a: Value::unknown(),
                lookup_table: self.lookup_table.clone(),
                cancel_during_synthesis: None,
            }
        }

        fn configure(meta: &mut ConstraintSystem<F>) -> PlonkConfig {
            let e = meta.advice_column();
            let a = meta.advice_column();
            let b = meta.advice_column();
            let sf = meta.fixed_column();
            let c = meta.advice_column();
            let d = meta.advice_column();
            let p = meta.instance_column();

            meta.enable_equality(a);
            meta.enable_equality(b);
            meta.enable_equality(c);

            let sm = meta.fixed_column();
            let sa = meta.fixed_column();
            let sb = meta.fixed_column();
            let sc = meta.fixed_column();
            let sp = meta.fixed_column();
            let sl = meta.lookup_table_column();

            /*
             *   A         B      ...  sl
             * [
             *   instance  0      ...  0
             *   a         a      ...  0
             *   a         a^2    ...  0
             *   a         a      ...  0
             *   a         a^2    ...  0
             *   ...       ...    ...  ...
             *   ...       ...    ...  instance
             *   ...       ...    ...  a
             *   ...       ...    ...  a
             *   ...       ...    ...  0
             * ]
             */

            meta.lookup("lookup", |meta| {
                let a_ = meta.query_any(a, Rotation::cur());
                vec![(a_, sl)]
            });

            meta.create_gate("Combined add-mult", |meta| {
                let d = meta.query_advice(d, Rotation::next());
                let a = meta.query_advice(a, Rotation::cur());
                let sf = meta.query_fixed(sf, Rotation::cur());
                let e = meta.query_advice(e, Rotation::prev());
                let b = meta.query_advice(b, Rotation::cur());
                let c = meta.query_advice(c, Rotation::cur());

                let sa = meta.query_fixed(sa, Rotation::cur());
                let sb = meta.query_fixed(sb, Rotation::cur());
                let sc = meta.query_fixed(sc, Rotation::cur());
                let sm = meta.query_fixed(sm, Rotation::cur());
                Constraints::without_selector(vec![
                    &a * sa + &b * sb + a * b * sm - (c * sc) + sf * (d * e),
                ])
            });

            meta.create_gate("Public input", |meta| {
                let a = meta.query_advice(a, Rotation::cur());
                let p = meta.query_instance(p, Rotation::cur());
                let sp = meta.query_fixed(sp, Rotation::cur());

                Constraints::without_selector(vec![sp * (a - p)])
            });

            meta.enable_equality(sf);
            meta.enable_equality(e);
            meta.enable_equality(d);
            meta.enable_equality(p);
            meta.enable_equality(sm);
            meta.enable_equality(sa);
            meta.enable_equality(sb);
            meta.enable_equality(sc);
            meta.enable_equality(sp);

            PlonkConfig {
                a,
                b,
                c,
                d,
                e,
                sa,
                sb,
                sc,
                sm,
                sp,
                sl,
            }
        }

        fn synthesize(
            &self,
            config: PlonkConfig,
            mut layouter: impl Layouter<F>,
        ) -> Result<(), Error> {
            let cs = StandardPlonk::new(config);

            let _ = cs.public_input(&mut layouter, || Value::known(F::ONE + F::ONE))?;

            for _ in 0..10 {
                let a: Value<Rational<_>> = self.a.into();
                let mut a_squared = Value::unknown();
                let (a0, _, c0) = cs.raw_multiply(&mut layouter, || {
                    a_squared = a.square();
                    a.zip(a_squared).map(|(a, a_squared)| (a, a, a_squared))
                })?;
                let (a1, b1, _) = cs.raw_add(&mut layouter, || {
                    let fin = a_squared + a;
                    a.zip(a_squared).zip(fin).map(|((a, a_squared), fin)| (a, a_squared, fin))
                })?;
                cs.copy(&mut layouter, a0, a1)?;
                cs.copy(&mut layouter, b1, c0)?;
            }

            cs.lookup_table(&mut layouter, &self.lookup_table)?;

            if let Some(token) = &self.cancel_during_synthesis {
                token.cancel();
            }

            Ok(())
        }
    }

    macro_rules! common {
        ($field:ident) => {{
            let a = $field::from(2834758237) * $field::ZETA;
            let instance = $field::ONE + $field::ONE;
            let lookup_table = vec![instance, a, a, $field::ZERO];
            (a, instance, lookup_table)
        }};
    }

    macro_rules! bad_keys {
        ($field: ident, $scheme:ident) => {{
            let (_, _, lookup_table) = common!($field);
            let empty_circuit: MyCircuit<$field> = MyCircuit {
                a: Value::unknown(),
                lookup_table: lookup_table.clone(),
                cancel_during_synthesis: None,
            };

            // Check that we get an error if we try to initialize the proving key with a value of
            // k that is too small for the minimum required number of rows.
            let much_too_small_params= <$scheme as PolynomialCommitmentScheme<$field>>::gen_params(1);
            assert_matches!(
                keygen_vk_with_k::<_, $scheme, _>(&much_too_small_params, &empty_circuit, 1),
                Err(Error::NotEnoughRowsAvailable {
                    current_k: 1,
                })
            );

            // Check that we get an error if we try to initialize the proving key with a value of
            // k that is too small for the number of rows the circuit uses.
            let slightly_too_small_params = <$scheme as PolynomialCommitmentScheme<$field>>::gen_params(K-1);
            assert_matches!(
                keygen_vk_with_k::<_, $scheme, _>(&slightly_too_small_params, &empty_circuit, K - 1),
                Err(Error::NotEnoughRowsAvailable {
                    current_k,
                }) if current_k == K - 1
            );
        }};
    }

    fn keygen<F, Scheme: PolynomialCommitmentScheme<F>>(
        params: &mut Scheme::Parameters,
    ) -> ProvingKey<F, Scheme>
    where
        F: FromUniformBytes<64> + WithSmallOrderMulGroup<3> + Ord,
    {
        let (_, _, lookup_table) = common!(F);
        let empty_circuit: MyCircuit<F> = MyCircuit {
            a: Value::unknown(),
            lookup_table,
            cancel_during_synthesis: None,
        };

        // Initialize the proving key
        let vk = keygen_vk(params, &empty_circuit).expect("keygen_vk should not fail");

        keygen_pk(vk, &empty_circuit).expect("keygen_pk should not fail")
    }

    fn create_proof<
        F,
        Scheme: PolynomialCommitmentScheme<F>,
        T: Transcript,
        R: RngCore + CryptoRng,
    >(
        rng: R,
        params: &Scheme::Parameters,
        pk: &ProvingKey<F, Scheme>,
    ) -> Vec<u8>
    where
        F: Ord
            + WithSmallOrderMulGroup<3>
            + FromUniformBytes<64>
            + Sampleable<T::Hash>
            + Hashable<T::Hash>
            + Hash
            + SerdeObject,
        Scheme::Commitment: Hashable<T::Hash>,
    {
        let (a, instance, lookup_table) = common!(F);

        let circuit: MyCircuit<F> = MyCircuit {
            a: Value::known(a),
            lookup_table,
            cancel_during_synthesis: None,
        };

        let mut transcript = T::init();

        create_plonk_proof::<F, Scheme, _, _>(
            params,
            pk,
            &[circuit.clone(), circuit.clone()],
            #[cfg(feature = "committed-instances")]
            0,
            &[&[&[instance]], &[&[instance]]],
            &mut transcript,
            rng,
        )
        .expect("proof generation should not fail");

        // Check this circuit is satisfied.
        let prover = match MockProver::run(&circuit, vec![vec![instance]]) {
            Ok(prover) => prover,
            Err(e) => panic!("{e:?}"),
        };
        assert_eq!(prover.verify(), Ok(()));

        transcript.finalize()
    }

    fn verify_proof<F, Scheme: PolynomialCommitmentScheme<F>, T: Transcript>(
        params_verifier: &Scheme::VerifierParameters,
        vk: &VerifyingKey<F, Scheme>,
        proof: &[u8],
    ) where
        F: Ord
            + WithSmallOrderMulGroup<3>
            + FromUniformBytes<64>
            + Sampleable<T::Hash>
            + Hashable<T::Hash>
            + Hash
            + SerdeObject,
        Scheme::Commitment: Hashable<T::Hash>,
    {
        let (_, instance, _) = common!(F);
        let pubinputs = [instance];

        let mut transcript = T::init_from_bytes(proof);

        let verifier = prepare_plonk_proof(
            vk,
            #[cfg(feature = "committed-instances")]
            &[&[], &[]],
            &[&[&pubinputs[..]], &[&pubinputs[..]]],
            &mut transcript,
        )
        .unwrap();

        assert!(verifier.verify(params_verifier).is_ok());
    }

    use midnight_curves::{Bls12, Fq as Scalar};

    type Scheme = KZGCommitmentScheme<Bls12>;
    bad_keys!(Scalar, Scheme);

    let rng = OsRng;
    let mut params = ParamsKZG::<Bls12>::unsafe_setup(K, rng);

    let pk = keygen::<Scalar, Scheme>(&mut params);

    let proof = create_proof::<Scalar, Scheme, CircuitTranscript<State>, _>(rng, &params, &pk);

    verify_proof::<_, _, CircuitTranscript<State>>(
        &params.verifier_params(),
        pk.get_vk(),
        &proof[..],
    );

    let cancelled = CancelToken::new();
    let active = CancelToken::new();
    let cancelled_context =
        ProverContext::new(CosetStoragePolicy::Heap).with_cancel(cancelled.clone());
    let active_context = ProverContext::new(CosetStoragePolicy::Heap).with_cancel(active);
    cancelled.cancel();
    let (a, instance, lookup_table) = common!(Scalar);
    let circuit = MyCircuit {
        a: Value::known(a),
        lookup_table,
        cancel_during_synthesis: None,
    };
    let mut cancelled_transcript = CircuitTranscript::<State>::init();
    let error = create_proof_with_context::<Scalar, Scheme, _, _>(
        &cancelled_context,
        &params,
        &pk,
        std::slice::from_ref(&circuit),
        #[cfg(feature = "committed-instances")]
        0,
        &[&[&[instance]]],
        &mut cancelled_transcript,
        rng,
    )
    .expect_err("cancelled request must stop before proving");
    assert!(matches!(
        error,
        ProveWithPolicyError::Cancelled {
            phase: "proof.start"
        }
    ));
    let mut active_transcript = CircuitTranscript::<State>::init();
    create_proof_with_context::<Scalar, Scheme, _, _>(
        &active_context,
        &params,
        &pk,
        std::slice::from_ref(&circuit),
        #[cfg(feature = "committed-instances")]
        0,
        &[&[&[instance]]],
        &mut active_transcript,
        rng,
    )
    .expect("another request remains active");
    let mut active_verify =
        CircuitTranscript::<State>::init_from_bytes(&active_transcript.finalize());
    let mut failing = FailingTranscript::init();
    let fail_next = Arc::clone(&failing.fail_next);
    let context = ProverContext::default().with_profiler(ProverProfiler::new(move |phase| {
        if phase == ProverPhase::End("permutation.ifft") {
            fail_next.store(true, Ordering::Relaxed);
        }
    }));
    let error = create_proof_with_context::<Scalar, Scheme, _, _>(
        &context,
        &params,
        &pk,
        std::slice::from_ref(&circuit),
        #[cfg(feature = "committed-instances")]
        0,
        &[&[&[instance]]],
        &mut failing,
        rng,
    )
    .expect_err("the permutation commitment's transcript write must fail");
    assert!(matches!(
        error,
        ProveWithPolicyError::Proof(Error::Transcript(_))
    ));

    let mut legacy_failing = FailingTranscript {
        fail_at: failing.writes,
        ..FailingTranscript::init()
    };
    let error = create_plonk_proof::<Scalar, Scheme, _, _>(
        &params,
        &pk,
        std::slice::from_ref(&circuit),
        #[cfg(feature = "committed-instances")]
        0,
        &[&[&[instance]]],
        &mut legacy_failing,
        rng,
    )
    .expect_err("the legacy proof API must report the same transcript error");
    assert!(matches!(error, Error::Transcript(_)));

    let verifier = prepare_plonk_proof(
        pk.get_vk(),
        #[cfg(feature = "committed-instances")]
        &[&[]],
        &[&[&[instance]]],
        &mut active_verify,
    )
    .expect("prepare active proof");
    verifier.verify(&params.verifier_params()).expect("active proof verifies");

    let midflight = CancelToken::new();
    let mut midflight_circuit = circuit.clone();
    midflight_circuit.cancel_during_synthesis = Some(midflight.clone());
    let mut midflight_transcript = CircuitTranscript::<State>::init();
    let error = create_proof_with_context::<Scalar, Scheme, _, _>(
        &ProverContext::default().with_cancel(midflight),
        &params,
        &pk,
        &[midflight_circuit],
        #[cfg(feature = "committed-instances")]
        0,
        &[&[&[instance]]],
        &mut midflight_transcript,
        rng,
    )
    .expect_err("a request cancelled during synthesis must stop after advice");
    assert!(matches!(
        error,
        ProveWithPolicyError::Cancelled {
            phase: "trace.advice"
        }
    ));

    use midnight_proofs::utils::SerdeFormat;
    for format in [SerdeFormat::RawBytes, SerdeFormat::Processed] {
        assert_eq!(pk.bytes_length(format), pk.to_bytes(format).len());
    }

    #[cfg(not(all(feature = "disk-spill", not(target_family = "wasm"))))]
    {
        let key_bytes = pk.to_bytes(SerdeFormat::RawBytes);
        let mut input = key_bytes.as_slice();
        let original_len = input.len();
        let error = ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
            &mut input,
            SerdeFormat::RawBytes,
            #[cfg(feature = "circuit-params")]
            (),
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(input.len(), original_len);
    }

    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    {
        let key_bytes = pk.to_bytes(SerdeFormat::RawBytes);
        let private_dir = tempfile::tempdir().expect("private mapped-key test directory");
        let storage_error = ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
            &mut key_bytes.as_slice(),
            SerdeFormat::RawBytes,
            #[cfg(feature = "circuit-params")]
            (),
            Some(&private_dir.path().join("missing")),
        )
        .expect_err("unavailable mapped-key directory must fail");
        assert!(storage_error
            .get_ref()
            .is_some_and(|cause| cause.is::<midnight_proofs::plonk::MappedKeyStorageFailure>()));
        let fixed_count_offset = pk.get_vk().bytes_length(SerdeFormat::RawBytes);
        let first_fixed = fixed_count_offset + 4;
        let fixed_count =
            u32::from_be_bytes(key_bytes[fixed_count_offset..first_fixed].try_into().unwrap());
        assert!(fixed_count > 0);
        let polynomial_bytes = 4 + (1 << K) * std::mem::size_of::<Scalar>();
        let first_permutation = first_fixed + fixed_count as usize * polynomial_bytes + 4;
        for len in [1, first_fixed + 5, first_permutation + 5] {
            let malformed_error =
                ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
                    &mut &key_bytes[..len],
                    SerdeFormat::RawBytes,
                    #[cfg(feature = "circuit-params")]
                    (),
                    Some(private_dir.path()),
                )
                .expect_err("truncated supplied key must fail decoding");
            assert_eq!(malformed_error.kind(), io::ErrorKind::UnexpectedEof);
            assert!(!malformed_error.get_ref().is_some_and(|cause| {
                cause.is::<midnight_proofs::plonk::MappedKeyStorageFailure>()
            }));
        }
        assert_eq!(pk.bytes_length(SerdeFormat::RawBytes), key_bytes.len());
        let mapped = ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
            &mut key_bytes.as_slice(),
            SerdeFormat::RawBytes,
            #[cfg(feature = "circuit-params")]
            (),
            None,
        )
        .expect("native mapped key load");
        assert_eq!(mapped.to_bytes(SerdeFormat::RawBytes), key_bytes);
        assert_eq!(mapped.bytes_length(SerdeFormat::RawBytes), key_bytes.len());
        let processed_bytes = pk.to_bytes(SerdeFormat::Processed);
        assert_eq!(mapped.to_bytes(SerdeFormat::Processed), processed_bytes);
        assert_eq!(
            mapped.bytes_length(SerdeFormat::Processed),
            processed_bytes.len()
        );

        let mapped_proof =
            create_proof::<Scalar, Scheme, CircuitTranscript<State>, _>(rng, &params, &mapped);
        verify_proof::<_, _, CircuitTranscript<State>>(
            &params.verifier_params(),
            mapped.get_vk(),
            &mapped_proof,
        );

        let (a, instance, lookup_table) = common!(Scalar);
        let circuit = MyCircuit {
            a: Value::known(a),
            lookup_table,
            cancel_during_synthesis: None,
        };
        let spill_policy = CosetStoragePolicy::Spill {
            min_k: 0,
            dir: None,
        };
        let mut transcript = CircuitTranscript::<State>::init();
        create_plonk_proof_with_coset_policy::<Scalar, Scheme, _, _>(
            &spill_policy,
            &params,
            &mapped,
            &[circuit.clone(), circuit.clone()],
            #[cfg(feature = "committed-instances")]
            0,
            &[&[&[instance]], &[&[instance]]],
            &mut transcript,
            rng,
        )
        .expect("spilled proof generation");
        let spilled_proof = transcript.finalize();
        verify_proof::<_, _, CircuitTranscript<State>>(
            &params.verifier_params(),
            mapped.get_vk(),
            &spilled_proof,
        );

        {
            use std::sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            };

            use midnight_proofs::plonk::{ProverPhase, ProverProfiler};
            use rand_core::SeedableRng;

            // Leave only the default table value after consuming one entry
            // per distinct lookup input. Otherwise the lookup prover's
            // HashMap iteration can change seeded proof bytes.
            let parity_circuit = MyCircuit {
                lookup_table: vec![instance, a, Scalar::ZERO],
                ..circuit.clone()
            };
            let empty = parity_circuit.without_witnesses();
            let parity_vk =
                keygen_vk::<_, Scheme, _>(&params, &empty).expect("parity verifying key");
            let parity_key = keygen_pk(parity_vk, &empty).expect("parity proving key");
            let parity_key = ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
                &mut parity_key.to_bytes(SerdeFormat::RawBytes).as_slice(),
                SerdeFormat::RawBytes,
                #[cfg(feature = "circuit-params")]
                (),
                None,
            )
            .expect("parity mapped key");

            let prove_single = |proof_params: &ParamsKZG<Bls12>,
                                by_set: bool,
                                min_k,
                                request_vulkan: bool|
             -> Result<_, ProveWithPolicyError> {
                let storage = tempfile::tempdir().unwrap();
                let batches = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&batches);
                let profiler = ProverProfiler::new(move |phase| {
                    if let ProverPhase::Begin("quotient.permutation_key_cosets") = phase {
                        observed.fetch_add(1, Ordering::Relaxed);
                    }
                });
                #[cfg(all(unix, feature = "bench-trace-phases"))]
                let coset_batches = Arc::new(std::sync::Mutex::new(Vec::new()));
                #[cfg(all(unix, feature = "bench-trace-phases"))]
                let profiler = profiler.with_fixed_coset_ntt_observer({
                    let coset_batches = Arc::clone(&coset_batches);
                    move |batch| coset_batches.lock().unwrap().push(batch)
                });
                let mut context = ProverContext::new(CosetStoragePolicy::Spill {
                    min_k,
                    dir: Some(storage.path().to_owned()),
                })
                .with_profiler(profiler);
                #[cfg(all(unix, feature = "bench-trace-phases"))]
                {
                    use midnight_proofs::config::{
                        FixedCosetBackend, FixedCosetPolicy, FixedCosetResidueStorage,
                    };
                    context = context.with_fixed_coset_policy(FixedCosetPolicy {
                        backend: if request_vulkan {
                            FixedCosetBackend::Vulkan256
                        } else {
                            FixedCosetBackend::Cpu
                        },
                        residue_storage: if by_set {
                            FixedCosetResidueStorage::Spill
                        } else {
                            FixedCosetResidueStorage::Heap
                        },
                        fold_k23: false,
                    });
                }
                #[cfg(not(all(unix, feature = "bench-trace-phases")))]
                let _ = request_vulkan;
                if by_set {
                    context = context.with_permutation_key_cosets_by_set();
                }
                let mut transcript = CircuitTranscript::<State>::init();
                create_proof_with_context::<Scalar, Scheme, _, _>(
                    &context,
                    proof_params,
                    &parity_key,
                    std::slice::from_ref(&parity_circuit),
                    #[cfg(feature = "committed-instances")]
                    0,
                    &[&[&[instance]]],
                    &mut transcript,
                    rand_chacha::ChaCha20Rng::seed_from_u64(123),
                )?;
                let bytes = transcript.finalize();
                let mut verifier_transcript = CircuitTranscript::<State>::init_from_bytes(&bytes);
                let guard = prepare_plonk_proof(
                    parity_key.get_vk(),
                    #[cfg(feature = "committed-instances")]
                    &[&[]],
                    &[&[&[instance][..]]],
                    &mut verifier_transcript,
                )
                .expect("decode deterministic single-circuit proof");
                guard.verify(&params.verifier_params()).expect("verify deterministic proof");
                assert!(storage.path().read_dir().unwrap().next().is_none());
                #[cfg(all(unix, feature = "bench-trace-phases"))]
                {
                    let reports = coset_batches.lock().unwrap();
                    let segmented = min_k <= K;
                    assert_eq!(reports.len(), usize::from(segmented));
                    if let Some(report) = reports.first() {
                        assert_eq!(report.residue_k, K);
                        assert!(report.cpu_transforms > 0);
                        assert_eq!(
                            report.vulkan_unsupported_transforms,
                            if request_vulkan {
                                report.cpu_transforms
                            } else {
                                0
                            }
                        );
                        assert_eq!(
                            report.vulkan_128_transforms + report.vulkan_256_transforms,
                            0
                        );
                    }
                }
                Ok((bytes, batches.load(Ordering::Relaxed)))
            };

            let (all_sets, all_batches) = prove_single(&params, false, 0, false)
                .expect("deterministic single-circuit spill proof");
            let (by_set, individual_batches) = prove_single(&params, true, 0, false)
                .expect("deterministic single-circuit spill proof");
            let (below_floor, below_floor_batches) = prove_single(&params, true, K + 1, false)
                .expect("deterministic single-circuit spill proof");
            let (below_floor_default, default_floor_batches) =
                prove_single(&params, false, K + 1, false)
                    .expect("deterministic single-circuit spill proof");
            let (ordinary_again, ordinary_batches) = prove_single(&params, false, 0, false)
                .expect("deterministic single-circuit spill proof");
            #[cfg(all(unix, feature = "bench-trace-phases"))]
            {
                let (fallback, _) = prove_single(&params, false, 0, true)
                    .expect("deterministic proof using CPU fallback");
                assert!(
                    all_sets == fallback,
                    "CPU fallback must preserve proof bytes"
                );
            }
            assert_eq!(all_batches, 1);
            assert!(individual_batches > 1);
            assert_eq!(below_floor_batches, default_floor_batches);
            assert!(below_floor_batches <= 1);
            assert_eq!(ordinary_batches, 1);
            assert!(
                all_sets == by_set,
                "per-set spill must preserve proof bytes"
            );
            assert!(
                below_floor == below_floor_default,
                "below-floor opt-in must be inert"
            );
            assert!(
                all_sets == ordinary_again,
                "opt-in must be scoped to its request"
            );

            #[cfg(feature = "native-memory")]
            {
                use std::io::Write as _;

                use midnight_proofs::poly::kzg::authenticated_srs::AuthenticatedSrsReader;
                let digest = |bytes: &[u8]| blake2b_simd::Params::new().hash_length(32).hash(bytes);
                let mut bytes = Vec::new();
                params.write_mmap_companion(&mut bytes).unwrap();
                // This small synthetic fixture fits in one 4 MiB manifest chunk.
                assert!(bytes.len() < 4 * 1024 * 1024);
                let mut companion = tempfile::NamedTempFile::new().unwrap();
                companion.write_all(&bytes).unwrap();
                let mut manifest = b"MNSRSH01".to_vec();
                manifest.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                manifest.extend_from_slice(digest(&bytes).as_bytes());
                let mut manifest_file = tempfile::NamedTempFile::new().unwrap();
                manifest_file.write_all(&manifest).unwrap();
                let reader = AuthenticatedSrsReader::open_staged(
                    companion.reopen().unwrap(),
                    manifest_file.reopen().unwrap(),
                    bytes.len() as u64,
                    digest(&manifest).as_bytes().try_into().unwrap(),
                )
                .unwrap();
                let authenticated = ParamsKZG::<Bls12>::read_authenticated_companion(reader, K)
                    .expect("authenticated companion");
                let (auth_proof, auth_batches) = prove_single(&authenticated, true, 0, false)
                    .expect("deterministic single-circuit spill proof");
                assert_eq!(auth_batches, individual_batches);
                assert!(
                    auth_proof == by_set,
                    "authenticated SRS preserves the verified proof bytes"
                );

                // Move both G2 records to the second manifest chunk, so
                // opening the companion releases the G1 snapshot before a
                // foreign writer can change the file.
                use std::io::{Seek, SeekFrom};
                const CHUNK_BYTES: usize = 4 * 1024 * 1024;
                let g2_offset = u64::from_le_bytes(bytes[64..72].try_into().unwrap()) as usize;
                let s_g2_offset = u64::from_le_bytes(bytes[80..88].try_into().unwrap()) as usize;
                let g2_records = bytes[g2_offset..].to_vec();
                bytes.truncate(g2_offset);
                bytes.resize(CHUNK_BYTES, 0);
                bytes.extend_from_slice(&g2_records);
                bytes[64..72].copy_from_slice(&(CHUNK_BYTES as u64).to_le_bytes());
                let new_s_g2_offset = CHUNK_BYTES + s_g2_offset - g2_offset;
                bytes[80..88].copy_from_slice(&(new_s_g2_offset as u64).to_le_bytes());
                let mut companion = tempfile::NamedTempFile::new().unwrap();
                companion.write_all(&bytes).unwrap();
                let mut manifest = b"MNSRSH01".to_vec();
                manifest.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                for chunk in bytes.chunks(CHUNK_BYTES) {
                    manifest.extend_from_slice(digest(chunk).as_bytes());
                }
                let mut manifest_file = tempfile::NamedTempFile::new().unwrap();
                manifest_file.write_all(&manifest).unwrap();
                let reader = AuthenticatedSrsReader::open_staged(
                    companion.reopen().unwrap(),
                    manifest_file.reopen().unwrap(),
                    bytes.len() as u64,
                    digest(&manifest).as_bytes().try_into().unwrap(),
                )
                .unwrap();
                let authenticated = ParamsKZG::<Bls12>::read_authenticated_companion(reader, K)
                    .expect("authenticated companion");
                let lagrange_offset = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
                companion.seek(SeekFrom::Start(lagrange_offset)).unwrap();
                companion.write_all(&[bytes[lagrange_offset as usize] ^ 1]).unwrap();
                let result = prove_single(&authenticated, true, 0, false);
                assert!(matches!(result, Err(ProveWithPolicyError::Storage(error))
                    if error.kind() == std::io::ErrorKind::InvalidData));
            }
        }

        let missing_spill_dir = tempfile::tempdir().unwrap().path().join("missing-spill");
        let mut failed_transcript = CircuitTranscript::<State>::init();
        let error = create_plonk_proof_with_coset_policy::<Scalar, Scheme, _, _>(
            &CosetStoragePolicy::Spill {
                min_k: 0,
                dir: Some(missing_spill_dir),
            },
            &params,
            &mapped,
            &[circuit.clone(), circuit],
            #[cfg(feature = "committed-instances")]
            0,
            &[&[&[instance]], &[&[instance]]],
            &mut failed_transcript,
            rng,
        )
        .expect_err("requested spill must fail explicitly");
        assert!(matches!(error, ProveWithPolicyError::Storage(_)));

        let missing_dir = tempfile::tempdir().unwrap().path().join("missing");
        assert!(
            ProvingKey::<Scalar, Scheme>::read_mapped::<_, MyCircuit<Scalar>>(
                &mut key_bytes.as_slice(),
                SerdeFormat::RawBytes,
                #[cfg(feature = "circuit-params")]
                (),
                Some(&missing_dir),
            )
            .is_err()
        );
    }
}
