fn main() {
    let profile = std::env::var("PROFILE").unwrap_or_default();
    let windows = if profile.eq_ignore_ascii_case("release") {
        tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows-app-manifest.xml"))
    } else {
        tauri_build::WindowsAttributes::new()
    };
    let attributes = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attributes).expect("failed to run tauri build script");
}
