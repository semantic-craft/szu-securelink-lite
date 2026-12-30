fn main() {
    println!("cargo:rerun-if-changed=include/securelink_client.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/WorkbenchViewController.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/WorkbenchViewController.mm");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/DiagnosticsViewController.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/DiagnosticsViewController.mm");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/SettingsViewController.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/SettingsViewController.mm");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/SettingsLayout.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/VersionPageView.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/WindowPresentation.h");
    println!("cargo:rerun-if-changed=../../platforms/macos/src/SecureLinkNativeApp.mm");

    #[cfg(target_os = "macos")]
    {
        cc::Build::new()
            .cpp(true)
            .file("../../platforms/macos/src/SecureLinkNativeApp.mm")
            .file("../../platforms/macos/src/WorkbenchViewController.mm")
            .file("../../platforms/macos/src/DiagnosticsViewController.mm")
            .file("../../platforms/macos/src/SettingsViewController.mm")
            .flag("-std=c++17")
            .flag("-fobjc-arc")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Wno-deprecated-declarations")
            .include("include")
            .include("../../platforms/macos/src")
            .compile("securelink_macos_native_ui");

        println!("cargo:rustc-link-lib=framework=Cocoa");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=ServiceManagement");
    }
}
