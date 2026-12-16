fn main() {
    println!("cargo:rerun-if-env-changed=WALDO_RELEASE_BUILD");
    println!("cargo:rerun-if-changed=packaging/windows/waldo.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    #[cfg(windows)]
    if std::env::var_os("CARGO_FEATURE_GUI").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
    {
        embed_resource::compile("packaging/windows/waldo.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("failed to embed Windows application icon resource");
    }
}
