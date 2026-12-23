use std::{env, fs, path::PathBuf, process::Command};

// Concord reads MRS but ignores Mihomo's path-in-bundle. Only the repository
// snapshot is unpacked, at build time. Runtime paths never come from a profile.
fn main() {
    let archive = "../orbsi-core/rules/BundleMRS.7z";
    println!("cargo:rerun-if-changed={archive}");
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let tar = if cfg!(windows) { "tar" } else { "bsdtar" };
    let list = Command::new(tar).args(["-tf", archive]).output().unwrap();
    assert!(list.status.success());
    let mut code = String::from("static SNAPSHOT: &[(&str, &[u8])] = &[\n");
    for (i, name) in String::from_utf8(list.stdout).unwrap().lines().enumerate() {
        assert!(name.ends_with(".mrs") && !name.starts_with('-'));
        let bytes = Command::new(tar)
            .args(["-xOf", archive, name])
            .output()
            .unwrap();
        assert!(bytes.status.success() && !bytes.stdout.is_empty());
        let file = format!("rule-{i}.mrs");
        fs::write(dir.join(&file), bytes.stdout).unwrap();
        code.push_str(&format!("({name:?},include_bytes!({file:?})),\n"));
    }
    fs::write(dir.join("snapshot.rs"), code + "];").unwrap();
}
