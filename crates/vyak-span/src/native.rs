//! Shared host linker settings for Cranelift and LLVM.

use std::process::Output;

pub fn c_driver() -> String {
    let default = if cfg!(target_env = "msvc") {
        "clang"
    } else {
        "cc"
    };
    std::env::var("CC").unwrap_or_else(|_| default.to_owned())
}

/// Use the platform libraries required by the pinned Rust static runtime.
/// Check changes with cargo rustc -p vyak-runtime --lib -- --print native-static-libs.
pub fn runtime_link_args() -> &'static [&'static str] {
    if cfg!(target_env = "msvc") {
        // Clang otherwise supplies libcmt even when Rust uses the dynamic CRT.
        const CRT: &str = if cfg!(target_feature = "crt-static") {
            "-llibcmt"
        } else {
            "-lmsvcrt"
        };
        &[
            "-nostartfiles",
            CRT,
            "-loldnames",
            "-lkernel32",
            "-lntdll",
            "-luserenv",
            "-lws2_32",
            "-ldbghelp",
        ]
    } else {
        &["-lpthread", "-ldl", "-lm"]
    }
}

/// MSVC link.exe writes its detailed diagnostics to stdout.
pub fn link_error(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stdout.trim().is_empty() {
        stderr.into_owned()
    } else {
        format!("{}\n{stderr}", stdout.trim_end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_arguments_follow_the_runtime_abi() {
        let args = runtime_link_args();
        if cfg!(target_env = "msvc") {
            assert!(args.contains(&"-lws2_32"));
            assert!(!args.contains(&"-lpthread"));
            assert!(!args.contains(&"-ldl"));
            assert!(!args.contains(&"-lm"));
        } else {
            assert_eq!(args, ["-lpthread", "-ldl", "-lm"]);
        }
    }
}
