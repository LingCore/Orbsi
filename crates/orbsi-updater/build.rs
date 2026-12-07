fn main() {
    // The portable updater only writes to the user's application directory.
    // Declare its execution level so Windows does not classify it as an installer.
    if std::env::var("TARGET").is_ok_and(|target| target.ends_with("-windows-msvc")) {
        println!("cargo:rustc-link-arg-bin=orbsi-updater=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=orbsi-updater=/MANIFESTUAC:level='asInvoker' uiAccess='false'");
    }
}
