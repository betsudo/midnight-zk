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

//! Request-local execution controls for the opt-in prover API.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use super::ProveWithPolicyError;
use crate::config::ProverConfig;

/// A cancellation handle shared only with its clones.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Construct an independent, initially active handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stop proofs that use this token at their next phase boundary.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Return whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// One event from the request-local prover profiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverPhase {
    /// The phase has started.
    Begin(&'static str),
    /// The phase has ended, including when a step returns an error.
    End(&'static str),
    /// The prover reached this phase boundary.
    Checkpoint(&'static str),
}

/// Observed execution of one segmented fixed-coset batch.
#[cfg(feature = "bench-trace-phases")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FixedCosetNtt {
    /// Logarithm of the residue transform size, after any domain folding.
    pub residue_k: u32,
    /// Number of completed CPU residue transforms.
    pub cpu_transforms: usize,
    /// Number of completed Vulkan transforms with 128-thread workgroups.
    pub vulkan_128_transforms: usize,
    /// Number of completed Vulkan transforms with 256-thread workgroups.
    pub vulkan_256_transforms: usize,
    /// 256-thread context initializations that fell back to the 128-thread
    /// configuration.
    pub vulkan_workgroup_fallbacks: usize,
    /// Failed 128-thread context initializations.
    pub vulkan_initialization_failures: usize,
    /// Failed Vulkan submissions or executions.
    pub vulkan_execution_failures: usize,
    /// Residues the requested Vulkan route could not accept.
    pub vulkan_unsupported_transforms: usize,
}

/// Optional observer for phase and benchmark events. No witness data is sent.
#[derive(Clone)]
pub struct ProverProfiler {
    phase: Arc<dyn Fn(ProverPhase) + Send + Sync>,
    #[cfg(feature = "bench-trace-phases")]
    fixed_coset_ntt: Option<Arc<dyn Fn(FixedCosetNtt) + Send + Sync>>,
}

impl std::fmt::Debug for ProverProfiler {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("ProverProfiler")
    }
}

impl ProverProfiler {
    /// Create an observer that can be shared by one request and its parameter
    /// loader.
    pub fn new(observe: impl Fn(ProverPhase) + Send + Sync + 'static) -> Self {
        Self {
            phase: Arc::new(observe),
            #[cfg(feature = "bench-trace-phases")]
            fixed_coset_ntt: None,
        }
    }

    /// Observe actual fixed-coset backend use without parsing stderr.
    ///
    /// The callback receives one report per segmented batch, with any
    /// completed transforms included if writing the spill returns an error.
    #[cfg(feature = "bench-trace-phases")]
    pub fn with_fixed_coset_ntt_observer(
        mut self,
        observe: impl Fn(FixedCosetNtt) + Send + Sync + 'static,
    ) -> Self {
        self.fixed_coset_ntt = Some(Arc::new(observe));
        self
    }

    /// Enter a phase and end it when the returned guard is dropped.
    pub fn span(&self, phase: &'static str) -> ProverPhaseGuard<'_> {
        (self.phase)(ProverPhase::Begin(phase));
        ProverPhaseGuard {
            profiler: Some(self),
            phase,
        }
    }
}

/// A request phase whose end event is emitted on drop.
#[must_use]
#[derive(Debug)]
pub struct ProverPhaseGuard<'a> {
    profiler: Option<&'a ProverProfiler>,
    phase: &'static str,
}

impl Drop for ProverPhaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(profiler) = self.profiler {
            (profiler.phase)(ProverPhase::End(self.phase));
        }
    }
}

/// Per-proof storage and cancellation controls. The default is the released
/// heap behavior with no cancellation token.
#[derive(Clone, Debug, Default)]
pub struct ProverContext {
    /// Storage policy for this request.
    pub config: ProverConfig,
    pub(crate) cancel: Option<CancelToken>,
    profiler: Option<ProverProfiler>,
    permutation_key_cosets_by_set: bool,
    #[cfg(feature = "bench-trace-phases")]
    fixed_coset_policy: Option<crate::config::FixedCosetPolicy>,
}

impl ProverContext {
    /// Select a storage policy for this proof.
    pub fn new(config: impl Into<ProverConfig>) -> Self {
        Self {
            config: config.into(),
            cancel: None,
            profiler: None,
            permutation_key_cosets_by_set: false,
            #[cfg(feature = "bench-trace-phases")]
            fixed_coset_policy: None,
        }
    }

    /// Attach a request-scoped cancellation handle.
    pub fn with_cancel(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Profile only requests using this context.
    pub fn with_profiler(mut self, profiler: ProverProfiler) -> Self {
        self.profiler = Some(profiler);
        self
    }

    /// Spill permutation-key cosets one set at a time for a single-instance
    /// proof when the storage policy enables spilling at the circuit's k.
    /// This limits how much extended key backing is live at once.
    pub fn with_permutation_key_cosets_by_set(mut self) -> Self {
        self.permutation_key_cosets_by_set = true;
        self
    }

    pub(crate) fn permutation_key_cosets_by_set(&self) -> bool {
        self.permutation_key_cosets_by_set
    }

    /// Select how this proof builds segmented fixed cosets when its storage
    /// policy enables disk spill and the domain has more than one residue.
    ///
    /// An explicit policy takes precedence over legacy benchmark environment
    /// settings, including when it requests CPU execution.
    #[cfg(feature = "bench-trace-phases")]
    pub fn with_fixed_coset_policy(mut self, policy: crate::config::FixedCosetPolicy) -> Self {
        self.fixed_coset_policy = Some(policy);
        self
    }

    #[cfg(all(unix, feature = "bench-trace-phases", feature = "disk-spill"))]
    pub(crate) fn fixed_coset_policy(&self) -> Option<crate::config::FixedCosetPolicy> {
        self.fixed_coset_policy
    }

    /// Enter a phase when this request has profiling enabled.
    pub fn span(&self, phase: &'static str) -> ProverPhaseGuard<'_> {
        match &self.profiler {
            Some(profiler) => profiler.span(phase),
            None => ProverPhaseGuard {
                profiler: None,
                phase,
            },
        }
    }

    /// Whether cancellation was requested for this proof.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(CancelToken::is_cancelled)
    }

    #[cfg(all(unix, feature = "bench-trace-phases", feature = "disk-spill"))]
    pub(crate) fn observe_fixed_coset_ntt(&self, report: FixedCosetNtt) {
        if let Some(observe) =
            self.profiler.as_ref().and_then(|profiler| profiler.fixed_coset_ntt.as_ref())
        {
            observe(report);
        }
    }

    pub(crate) fn checkpoint(&self, phase: &'static str) -> Result<(), ProveWithPolicyError> {
        if let Some(profiler) = &self.profiler {
            (profiler.phase)(ProverPhase::Checkpoint(phase));
        }
        if self.is_cancelled() {
            return Err(ProveWithPolicyError::Cancelled { phase });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(unix, feature = "bench-trace-phases", feature = "disk-spill"))]
    #[test]
    fn fixed_coset_reports_are_scoped_to_the_request() {
        use std::sync::Mutex;

        let reports = Arc::new(Mutex::new(Vec::new()));
        let profiler = ProverProfiler::new(|_| {}).with_fixed_coset_ntt_observer({
            let reports = Arc::clone(&reports);
            move |report| reports.lock().unwrap().push(report)
        });
        let observed = ProverContext::default().with_profiler(profiler);
        let unrelated = ProverContext::default();
        let report = FixedCosetNtt {
            residue_k: 22,
            vulkan_128_transforms: 1,
            cpu_transforms: 2,
            vulkan_workgroup_fallbacks: 1,
            vulkan_execution_failures: 1,
            ..Default::default()
        };
        unrelated.observe_fixed_coset_ntt(report);
        assert!(reports.lock().unwrap().is_empty());
        observed.observe_fixed_coset_ntt(report);
        assert_eq!(&*reports.lock().unwrap(), &[report]);
    }

    #[test]
    fn cloned_token_is_isolated_from_another_request() {
        let first = CancelToken::new();
        let second = CancelToken::new();
        let first_proof = ProverContext::default().with_cancel(first.clone());
        let second_proof = ProverContext::default().with_cancel(second);

        first.cancel();
        assert!(matches!(
            first_proof.checkpoint("trace"),
            Err(ProveWithPolicyError::Cancelled { phase: "trace" })
        ));
        assert!(second_proof.checkpoint("trace").is_ok());
        assert!(ProverContext::default().checkpoint("trace").is_ok());
    }
}
