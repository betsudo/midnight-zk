// This file is part of midnight-zk.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: MIT OR Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Per-proof extended-coset storage. The default preserves heap behavior;
//! native callers can explicitly request bounded, mapped spill storage.

use std::{io, path::PathBuf};

use ff::WithSmallOrderMulGroup;

#[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
use super::mmap_pk::{spill_with_transform, MmappedPolys};
use crate::poly::{
    polynomial_views, Coeff, EvaluationDomain, ExtendedLagrangeCoeff, Polynomial, PolynomialRead,
    PolynomialView,
};

/// How one proof stores its extended-domain cosets.
///
/// Spilling is opt-in and must be supported by the native `disk-spill` feature.
/// A failed spill returns an error rather than silently using unbounded heap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CosetStoragePolicy {
    /// Retain the released heap construction path.
    #[default]
    Heap,
    /// Spill each batch at or above `min_k` into an anonymous mapped file.
    Spill {
        /// Minimum circuit size for the spill; smaller proofs use the heap.
        min_k: u32,
        /// Optional spill volume; `None` uses the OS temporary directory.
        dir: Option<PathBuf>,
    },
}

impl CosetStoragePolicy {
    pub(crate) fn should_spill_at(&self, k: u32) -> bool {
        matches!(self, Self::Spill { min_k, .. } if k >= *min_k)
    }

    pub(crate) fn ensure_supported(&self) -> io::Result<()> {
        if matches!(self, Self::Spill { .. })
            && !cfg!(all(feature = "disk-spill", not(target_family = "wasm")))
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "coset spilling requires native disk-spill support",
            ));
        }
        Ok(())
    }

    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    pub(super) fn spill_dir_at(&self, k: u32) -> Option<Option<&std::path::Path>> {
        match self {
            Self::Spill { min_k, dir } if k >= *min_k => Some(dir.as_deref()),
            _ => None,
        }
    }
}

/// A full-domain prover column that can borrow anonymous spill storage.
#[derive(Clone, Debug)]
pub(crate) enum TraceColumn<F, B> {
    Heap(Polynomial<F, B>),
    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    Mapped(std::sync::Arc<MmappedPolys<F, B>>),
}

impl<F, B> PolynomialRead<F> for TraceColumn<F, B> {
    type Basis = B;

    fn values(&self) -> &[F] {
        match self {
            Self::Heap(poly) => poly.values(),
            #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
            Self::Mapped(mapped) => mapped.column(0),
        }
    }
}

impl<F, B> std::ops::Deref for TraceColumn<F, B> {
    type Target = [F];

    fn deref(&self) -> &[F] {
        self.values()
    }
}

#[cfg(all(
    unix,
    feature = "bench-trace-phases",
    feature = "disk-spill",
    not(target_family = "wasm")
))]
impl<F, B> TraceColumn<F, B> {
    pub(super) fn advise_reads(&self, advice: memmap2::Advice) -> io::Result<()> {
        match self {
            Self::Heap(_) => Ok(()),
            Self::Mapped(mapped) => mapped.advise_reads(advice),
        }
    }
}

impl<F: Copy, B> TraceColumn<F, B> {
    pub(crate) fn store_if_owned(self, k: u32, policy: &CosetStoragePolicy) -> io::Result<Self> {
        match self {
            Self::Heap(column) => Self::store(column, k, policy),
            #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
            mapped => Ok(mapped),
        }
    }

    pub(crate) fn store(
        column: Polynomial<F, B>,
        k: u32,
        policy: &CosetStoragePolicy,
    ) -> io::Result<Self> {
        #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
        if let Some(directory) = policy.spill_dir_at(k) {
            let width = column.values().len();
            let mapped =
                super::mmap_pk::spill_iter_to_disk(directory, std::iter::once(column), 1, width)?;
            return Ok(Self::Mapped(std::sync::Arc::new(mapped)));
        }
        #[cfg(not(all(feature = "disk-spill", not(target_family = "wasm"))))]
        let _ = (k, policy);
        Ok(Self::Heap(column))
    }

    pub(crate) fn view(&self) -> PolynomialView<'_, F, B> {
        PolynomialView::new(self.values())
    }

    pub(crate) fn into_owned(self) -> Polynomial<F, B> {
        match self {
            Self::Heap(poly) => poly,
            #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
            Self::Mapped(mapped) => PolynomialView::new(mapped.column(0)).materialise(),
        }
    }
}

/// Holds the backing until evaluation finishes and borrows it as typed views.
pub(crate) enum Cosets<F> {
    Heap(Vec<Polynomial<F, ExtendedLagrangeCoeff>>),
    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    Spilled(MmappedPolys<F, ExtendedLagrangeCoeff>),
}

impl<F> Cosets<F> {
    pub(crate) fn views(&self) -> Vec<PolynomialView<'_, F, ExtendedLagrangeCoeff>> {
        match self {
            Self::Heap(polys) => polynomial_views(polys),
            #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
            Self::Spilled(polys) => polys.views(),
        }
    }

    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    fn from_spill(spilled: MmappedPolys<F, ExtendedLagrangeCoeff>) -> Self {
        #[cfg(all(unix, feature = "bench-trace-phases"))]
        if std::env::var("MIDNIGHT_BENCH_LIMIT_COSET_READ_AHEAD").as_deref() == Ok("1") {
            if let Err(error) = spilled.limit_read_ahead() {
                tracing::debug!(%error, "coset read-ahead hint was declined");
            }
        }
        Self::Spilled(spilled)
    }
}

pub(super) fn build_fixed_cosets<F, P>(
    polys: &[P],
    domain: &EvaluationDomain<F>,
    policy: &CosetStoragePolicy,
    _context: &super::ProverContext,
) -> io::Result<Cosets<F>>
where
    F: WithSmallOrderMulGroup<3>,
    P: PolynomialRead<F, Basis = Coeff>,
{
    #[cfg(all(
        unix,
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    if let Some(dir) = policy.spill_dir_at(domain.k()) {
        if let Some(selection) = _context.fixed_coset_policy().or_else(legacy_fixed_coset_policy) {
            if domain.extended_len() > (1 << domain.k()) {
                let residue_k = if domain.k() == 23 && selection.fold_k23 {
                    22
                } else {
                    domain.k()
                };
                let (result, report) = {
                    let mut transforms =
                        crate::poly::FixedCosetTransforms::new(residue_k, selection.backend);
                    let result = super::mmap_pk::spill_segmented_cosets(
                        dir,
                        polys,
                        domain,
                        selection.residue_storage,
                        &mut transforms,
                    );
                    (result, transforms.report)
                };
                _context.observe_fixed_coset_ntt(report);
                return result.map(Cosets::from_spill);
            }
        }
    }
    build_domain_cosets(polys, domain, policy)
}

#[cfg(all(
    unix,
    feature = "bench-trace-phases",
    feature = "disk-spill",
    not(target_family = "wasm")
))]
fn legacy_fixed_coset_policy() -> Option<crate::config::FixedCosetPolicy> {
    use crate::config::{FixedCosetPolicy, FixedCosetResidueStorage};

    let residue_storage = match std::env::var("MIDNIGHT_BENCH_SEGMENTED_FIXED_COSETS").as_deref() {
        Ok("1") => FixedCosetResidueStorage::Spill,
        Ok("heap-residues") => FixedCosetResidueStorage::Heap,
        _ => return None,
    };
    #[cfg(all(target_os = "android", feature = "vulkan-fixed-ntt-experiment"))]
    let (backend, fold_k23) = (
        crate::poly::vulkan_fixed::legacy_backend(),
        std::env::var("MIDNIGHT_BENCH_VULKAN_FOLD_K23").as_deref() == Ok("1"),
    );
    #[cfg(not(all(target_os = "android", feature = "vulkan-fixed-ntt-experiment")))]
    let (backend, fold_k23) = (crate::config::FixedCosetBackend::Cpu, false);

    Some(FixedCosetPolicy {
        backend,
        residue_storage,
        fold_k23,
    })
}

pub(super) fn build_domain_cosets<F, P>(
    polys: &[P],
    domain: &EvaluationDomain<F>,
    policy: &CosetStoragePolicy,
) -> io::Result<Cosets<F>>
where
    F: WithSmallOrderMulGroup<3>,
    P: PolynomialRead<F, Basis = Coeff>,
{
    #[cfg(all(
        feature = "bench-trace-phases",
        feature = "disk-spill",
        not(target_family = "wasm")
    ))]
    if let (Ok("1"), Some(dir)) = (
        std::env::var("MIDNIGHT_BENCH_DIRECT_COSET_NTT").as_deref(),
        policy.spill_dir_at(domain.k()),
    ) {
        let mapped = super::mmap_pk::spill_transform_into(
            dir,
            polys,
            1 << domain.k(),
            domain.extended_len(),
            F::ZERO,
            |values| domain.transform_padded_coefficients(values),
        )?;
        return Ok(Cosets::from_spill(mapped));
    }
    build_cosets(polys, domain.k(), policy, |poly| {
        domain.coeff_to_extended(poly.materialise())
    })
}

pub(crate) fn build_cosets<F, P, T>(
    polys: &[P],
    k: u32,
    policy: &CosetStoragePolicy,
    to_extended: T,
) -> io::Result<Cosets<F>>
where
    F: Copy,
    P: PolynomialRead<F, Basis = Coeff>,
    T: for<'a> Fn(PolynomialView<'a, F, Coeff>) -> Polynomial<F, ExtendedLagrangeCoeff>,
{
    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    if let Some(dir) = policy.spill_dir_at(k) {
        if !polys.is_empty() {
            return spill_with_transform(dir, polys, to_extended).map(Cosets::from_spill);
        }
    }
    #[cfg(not(all(feature = "disk-spill", not(target_family = "wasm"))))]
    let _ = (k, policy);

    Ok(Cosets::Heap(
        polys
            .iter()
            .map(|poly| to_extended(PolynomialView::new(poly.values())))
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(all(feature = "disk-spill", not(target_family = "wasm"))))]
    fn unsupported_spill_policy_is_rejected() {
        let policy = CosetStoragePolicy::Spill {
            min_k: 0,
            dir: None,
        };
        assert_eq!(
            policy.ensure_supported().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    #[cfg(all(feature = "disk-spill", not(target_family = "wasm")))]
    fn spill_and_heap_values_agree_and_failure_is_explicit() {
        use midnight_curves::Fq;

        let source: Vec<Polynomial<Fq, Coeff>> = (0..3)
            .map(|i| Polynomial {
                values: (0..8).map(|j| Fq::from((i * 8 + j) as u64)).collect(),
                _marker: std::marker::PhantomData,
            })
            .collect();
        let transform = |view: PolynomialView<'_, Fq, Coeff>| {
            let Polynomial { values, .. } = view.materialise();
            Polynomial::<Fq, ExtendedLagrangeCoeff> {
                values,
                _marker: std::marker::PhantomData,
            }
        };

        let heap = build_cosets(&source, 5, &CosetStoragePolicy::Heap, transform).unwrap();
        let spilled = build_cosets(
            &source,
            5,
            &CosetStoragePolicy::Spill {
                min_k: 0,
                dir: None,
            },
            transform,
        )
        .unwrap();
        for (a, b) in heap.views().iter().zip(spilled.views()) {
            assert_eq!(&a[..], &b[..]);
        }

        let missing = tempfile::tempdir().unwrap().path().join("missing");
        let below_floor = build_cosets(
            &source,
            5,
            &CosetStoragePolicy::Spill {
                min_k: 6,
                dir: Some(missing.clone()),
            },
            transform,
        )
        .unwrap();
        assert!(matches!(below_floor, Cosets::Heap(_)));
        let error = build_cosets(
            &source,
            5,
            &CosetStoragePolicy::Spill {
                min_k: 0,
                dir: Some(missing),
            },
            transform,
        );
        assert!(error.is_err());
    }
}
