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

/// Optional observer for phase names. No circuit or witness data is sent.
#[derive(Clone)]
pub struct ProverProfiler(Arc<dyn Fn(ProverPhase) + Send + Sync>);

impl std::fmt::Debug for ProverProfiler {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("ProverProfiler")
    }
}

impl ProverProfiler {
    /// Create an observer that can be shared by one request and its parameter loader.
    pub fn new(observe: impl Fn(ProverPhase) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observe))
    }

    /// Enter a phase and end it when the returned guard is dropped.
    pub fn span(&self, phase: &'static str) -> ProverPhaseGuard<'_> {
        (self.0)(ProverPhase::Begin(phase));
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
            (profiler.0)(ProverPhase::End(self.phase));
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
}

impl ProverContext {
    /// Select a storage policy for this proof.
    pub fn new(config: impl Into<ProverConfig>) -> Self {
        Self {
            config: config.into(),
            cancel: None,
            profiler: None,
            permutation_key_cosets_by_set: false,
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

    pub(crate) fn checkpoint(&self, phase: &'static str) -> Result<(), ProveWithPolicyError> {
        if let Some(profiler) = &self.profiler {
            (profiler.0)(ProverPhase::Checkpoint(phase));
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
