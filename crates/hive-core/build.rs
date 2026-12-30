use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(hive_blood_ffi)");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let blood_target_dir = manifest_dir
        .join("..")
        .join("..")
        .join("blood")
        .join("hive-blood-engine")
        .join("target");
    let staticlib = blood_target_dir.join("libhive_blood_engine.a");
    println!("cargo:rerun-if-changed={}", staticlib.display());
    println!("cargo:rerun-if-env-changed=HIVE_DISABLE_BLOOD_FFI_LINK");

    if std::env::var("HIVE_DISABLE_BLOOD_FFI_LINK")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return;
    }

    if staticlib.is_file() {
        let abs_dir = blood_target_dir
            .canonicalize()
            .unwrap_or(blood_target_dir);
        println!("cargo:rustc-cfg=hive_blood_ffi");
        println!("cargo:rustc-link-search=native={}", abs_dir.display());
        println!("cargo:rustc-link-lib=static=hive_blood_engine");
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
            println!("cargo:rustc-link-lib=pthread");
            println!("cargo:rustc-link-lib=dl");
            println!("cargo:rustc-link-lib=m");
        }
    }
}
