#![forbid(unsafe_code)]

fn main() {
    let target = std::env::var("TARGET").expect("Cargo target triple");
    println!("cargo:rustc-env=VYAK_TARGET_TRIPLE={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
