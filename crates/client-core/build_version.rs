pub fn resolve() -> String {
    println!("cargo:rerun-if-env-changed=CLASH_OF_RUST_BUILD_VERSION");
    println!("cargo:rerun-if-changed=../../crates/client-core/fork-revision.txt");
    if let Ok(version) = std::env::var("CLASH_OF_RUST_BUILD_VERSION") {
        return version;
    }

    let revision = include_str!("fork-revision.txt").trim();
    assert!(
        revision == "0"
            || (!revision.is_empty()
                && !revision.starts_with('0')
                && revision.bytes().all(|byte| byte.is_ascii_digit())),
        "fork-revision.txt must contain a non-negative decimal revision without leading zeros"
    );
    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    assert!(
        !base.contains(['-', '+']),
        "Cargo workspace version must be a bare base version"
    );
    format!("{base}-f{revision}")
}
