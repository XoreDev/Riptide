use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    // WinDivert needs admin, so ask for it at launch (bins only, not tests).
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("splitvpn").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("embed manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
