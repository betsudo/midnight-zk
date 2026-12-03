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

use std::{env, fmt::Write, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/ntt.comp");
    println!("cargo:rerun-if-changed=src/ntt.c");
    println!("cargo:rerun-if-env-changed=ANDROID_GLSLC");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        return;
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let compiler = env::var_os("ANDROID_GLSLC").unwrap_or_else(|| "glslc".into());
    let mut header = String::new();
    for local_size in [128, 256] {
        let shader = output.join(format!("ntt-{local_size}.spv"));
        let status = Command::new(&compiler)
            .args(["--target-env=vulkan1.1", "-O"])
            .arg(format!("-DNTT_LOCAL_SIZE={local_size}"))
            .args(["src/ntt.comp", "-o"])
            .arg(&shader)
            .status()
            .expect("run Android glslc");
        assert!(
            status.success(),
            "compile Vulkan NTT shader for {local_size}"
        );
        let bytes = fs::read(shader).expect("read SPIR-V");
        assert!(!bytes.is_empty() && bytes.len() % 4 == 0);
        writeln!(
            header,
            "static const uint32_t NTT_SHADER_{local_size}[] = {{"
        )
        .unwrap();
        for word in bytes.chunks_exact(4) {
            writeln!(
                header,
                "0x{:08x}u,",
                u32::from_le_bytes(word.try_into().unwrap())
            )
            .unwrap();
        }
        header.push_str("};\n");
    }
    fs::write(output.join("shader.h"), header).expect("write shader header");
    cc::Build::new()
        .file("src/ntt.c")
        .include(output)
        .flag("-std=c11")
        .flag("-Wall")
        .flag("-Wextra")
        .compile("midnight_vulkan_ntt");
    println!("cargo:rustc-link-lib=vulkan");
}
