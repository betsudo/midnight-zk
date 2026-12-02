// SPDX-License-Identifier: Apache-2.0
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
