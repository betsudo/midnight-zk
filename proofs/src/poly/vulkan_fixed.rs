// This file is part of midnight-zk.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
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

//! Fixed-coset route for the Android Vulkan benchmark.
#![allow(unsafe_code)]

use std::{any::TypeId, sync::OnceLock, time::Instant};

use ff::{Field, PrimeField};
use midnight_curves::Fq;
use midnight_vulkan_ntt::Context;

use crate::config::{FixedCosetBackend, FixedCosetNtt};

const MAX_LOG: u32 = 22;
const HIGH_LOG: u32 = 11;
const TABLE_LEN: usize = 1 << HIGH_LOG;
type Tables = [[u64; 4]; TABLE_LEN * 2];

enum Workgroup {
    Default,
    Tuned,
}

struct ActiveContext {
    context: Context,
    workgroup: Workgroup,
}

#[derive(Default)]
pub(crate) struct Batch {
    // None until initialization is attempted. Some(None) keeps a failed
    // batch on CPU for its remaining residues.
    active: Option<Option<ActiveContext>>,
}

pub(crate) fn legacy_backend() -> FixedCosetBackend {
    if std::env::var("MIDNIGHT_EXPERIMENTAL_VULKAN_FIXED").as_deref() != Ok("1") {
        FixedCosetBackend::Cpu
    } else if std::env::var("MIDNIGHT_EXPERIMENTAL_VULKAN_WORKGROUP").as_deref() == Ok("256") {
        FixedCosetBackend::Vulkan256
    } else {
        FixedCosetBackend::Vulkan128
    }
}

fn root(k: u32) -> Fq {
    (k..Fq::S).fold(Fq::ROOT_OF_UNITY, |w, _| w.square())
}

fn limbs(value: Fq) -> [u64; 4] {
    // SAFETY: Fq is repr(transparent) over blst_fr, whose storage is [u64; 4].
    const {
        assert!(size_of::<Fq>() == size_of::<[u64; 4]>());
        assert!(align_of::<Fq>() == align_of::<[u64; 4]>());
    }
    unsafe { (&raw const value).cast::<[u64; 4]>().read() }
}

fn twiddles() -> &'static Tables {
    static TABLES: OnceLock<Box<Tables>> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut table = Vec::with_capacity(TABLE_LEN * 2);
        for omega in [root(HIGH_LOG), root(MAX_LOG)] {
            let mut power = Fq::ONE;
            for _ in 0..TABLE_LEN {
                table.push(limbs(power));
                power *= omega;
            }
        }
        table.into_boxed_slice().try_into().expect("twiddle table size")
    })
}

impl Batch {
    pub(crate) fn try_forward<F: Field>(
        &mut self,
        values: &mut [F],
        omega: F,
        backend: FixedCosetBackend,
        ntt: &mut FixedCosetNtt,
    ) -> bool {
        if backend == FixedCosetBackend::Cpu {
            return false;
        }
        let log_n = ntt.residue_k;
        if TypeId::of::<F>() != TypeId::of::<Fq>()
            || !(12..=MAX_LOG).contains(&log_n)
            || values.len() != 1usize << log_n
        {
            ntt.vulkan_unsupported_transforms += 1;
            return false;
        }
        // SAFETY: the TypeId check establishes F = Fq. These exclusively
        // borrowed values have the same reduced Montgomery representation as
        // the shader. Neither a context refusal nor a failed submit mutates them.
        let standard_root = unsafe { (&raw const omega).cast::<Fq>().read() } == root(log_n);
        if !standard_root {
            ntt.vulkan_unsupported_transforms += 1;
            return false;
        }
        let values = unsafe {
            std::slice::from_raw_parts_mut(values.as_mut_ptr().cast::<[u64; 4]>(), values.len())
        };
        let Some(active) = self.active.get_or_insert_with(|| {
            if backend == FixedCosetBackend::Vulkan256 {
                if let Some(context) = Context::new_with_local_size(log_n, twiddles(), 256) {
                    return Some(ActiveContext {
                        context,
                        workgroup: Workgroup::Tuned,
                    });
                }
                ntt.vulkan_workgroup_fallbacks += 1;
                eprintln!("midnight_bench_vulkan_fixed_fallback k={log_n} reason=workgroup");
            }
            let context = Context::new(log_n, twiddles());
            if context.is_none() {
                ntt.vulkan_initialization_failures += 1;
                eprintln!("midnight_bench_vulkan_fixed_fallback k={log_n} reason=initialization");
            }
            context.map(|context| ActiveContext {
                context,
                workgroup: Workgroup::Default,
            })
        }) else {
            return false;
        };
        let start = Instant::now();
        if active.context.forward(values) {
            match active.workgroup {
                Workgroup::Default => ntt.vulkan_128_transforms += 1,
                Workgroup::Tuned => ntt.vulkan_256_transforms += 1,
            }
            eprintln!(
                "midnight_bench_vulkan_fixed_ntt k={log_n} wallUs={}",
                start.elapsed().as_micros()
            );
            true
        } else {
            ntt.vulkan_execution_failures += 1;
            eprintln!("midnight_bench_vulkan_fixed_fallback k={log_n} reason=execution");
            self.active = Some(None);
            false
        }
    }
}

#[cfg(feature = "bench-trace-phases")]
pub(crate) fn parity_probe(log_n: u32) -> bool {
    let omega = root(log_n);
    let mut input: Vec<_> = (0..1u64 << log_n)
        .map(|i| {
            if i % 17 == 0 {
                Fq::ZERO
            } else {
                Fq::from(i * i + 17) - Fq::from(3)
            }
        })
        .collect();
    let mut cpu = input.clone();
    let cpu_start = Instant::now();
    if log_n >= 20 && std::env::var("MIDNIGHT_BENCH_FACTORED_TWIDDLES").as_deref() == Ok("1") {
        midnight_curves::fft::fft_with_factored_twiddles(&mut cpu, omega, log_n);
    } else {
        midnight_curves::fft::best_fft(&mut cpu, omega, log_n);
    }
    let cpu_time = cpu_start.elapsed();
    let gpu_start = Instant::now();
    let mut ntt = FixedCosetNtt {
        residue_k: log_n,
        ..Default::default()
    };
    if !Batch::default().try_forward(&mut input, omega, legacy_backend(), &mut ntt) {
        return false;
    }
    eprintln!(
        "midnight_bench_vulkan_parity k={log_n} cpuUs={} gpuColdUs={}",
        cpu_time.as_micros(),
        gpu_start.elapsed().as_micros()
    );
    if let Some(i) = input.iter().zip(&cpu).position(|(gpu, cpu)| gpu != cpu) {
        eprintln!(
            "Vulkan FFT first mismatch at {i}: gpu={:?} cpu={:?}",
            input[i], cpu[i]
        );
        return false;
    }
    true
}
