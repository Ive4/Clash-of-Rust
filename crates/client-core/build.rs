mod build_version;

#[path = "../../translations/compile_catalog.rs"]
mod compile_catalog;

fn main() {
    println!(
        "cargo:rustc-env=CLASH_OF_RUST_BUILD_VERSION={}",
        build_version::resolve()
    );
    println!(
        "cargo:rustc-env=CLASH_OF_RUST_MEOW_VERSION={}",
        build_version::resolve_meow()
    );
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    compile_catalog::compile(
        std::path::Path::new("../../translations"),
        "shared",
        &output.join("messages.rs"),
    );
}
