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

//! Experimental Android forward NTT with bounded, reusable Vulkan buffers.
#![cfg(target_os = "android")]

use std::{ffi::c_void, ptr::NonNull};

unsafe extern "C" {
    fn midnight_vk_open(log_n: u32, twiddles: *const c_void, local_size: u32) -> *mut c_void;
    fn midnight_vk_forward(context: *mut c_void, values: *mut c_void, count: usize) -> bool;
    fn midnight_vk_close(context: *mut c_void);
}

/// Owns one Android device, queue and the fixed-size transform allocations.
pub struct Context {
    raw: NonNull<c_void>,
    log_n: u32,
}
impl Context {
    /// Initialize one shape. The two forward twiddle tables must have 2048
    /// entries each.
    pub fn new(log_n: u32, twiddles: &[[u64; 4]; 4096]) -> Option<Self> {
        Self::new_with_local_size(log_n, twiddles, 128)
    }

    /// Initialize a supported fixed-size compute workgroup.
    pub fn new_with_local_size(
        log_n: u32,
        twiddles: &[[u64; 4]; 4096],
        local_size: u32,
    ) -> Option<Self> {
        // SAFETY: the native initializer copies exactly 4096 32-byte values.
        let raw = unsafe { midnight_vk_open(log_n, twiddles.as_ptr().cast(), local_size) };
        Some(Self {
            raw: NonNull::new(raw)?,
            log_n,
        })
    }

    /// Transform one reduced BLS12-381 scalar vector in natural order.
    /// A refused transform leaves the vector unchanged.
    pub fn forward(&mut self, values: &mut [[u64; 4]]) -> bool {
        if values.len() != 1 << self.log_n {
            return false;
        }
        // SAFETY: the context is exclusive, the slice contains exactly count
        // values, and the native call completes before the borrow ends.
        unsafe { midnight_vk_forward(self.raw.as_ptr(), values.as_mut_ptr().cast(), values.len()) }
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: this object solely owns the native context.
        unsafe { midnight_vk_close(self.raw.as_ptr()) }
    }
}
