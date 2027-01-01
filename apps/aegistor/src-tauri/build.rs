fn main() {
    // Register the app's own commands with the ACL so they are denied by
    // default and only the exact `allow-*` permissions listed in
    // capabilities/default.json can invoke them from the webview.
    // Keep this list in sync with `generate_handler!` in src/main.rs.
    let attributes =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "app_status",
            "parse_bridges",
            "export_bridges",
            "wipe_cache",
            "qr_encode",
            "qr_decode",
        ]));
    if let Err(e) = tauri_build::try_build(attributes) {
        eprintln!("tauri-build failed: {e:#}");
        std::process::exit(1);
    }
}
