use std::path::PathBuf;

fn main() {
    // Ship recovery template next to the binary (runtime load path: exe_dir/templates/)
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    // cargo puts exe in target/{profile}/; OUT_DIR is target/{profile}/build/{pkg}/out
    // Copy into target/{profile}/templates via relative walk from OUT_DIR
    let profile_dir = out_dir
        .ancestors()
        .nth(3)
        .expect("OUT_DIR depth")
        .to_path_buf();
    let dest = profile_dir.join("templates");
    std::fs::create_dir_all(&dest).ok();
    let _ = std::fs::copy(
        manifest.join("templates/RestoreYourFilesAndRegistry.ps1"),
        dest.join("RestoreYourFilesAndRegistry.ps1"),
    );
    println!("cargo:rerun-if-changed=templates/RestoreYourFilesAndRegistry.ps1");
}
