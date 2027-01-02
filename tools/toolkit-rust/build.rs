fn main() {
    #[cfg(feature = "gui")]
    {
        use std::{env,fs,path::PathBuf};
        println!("cargo:rerun-if-env-changed=TOOLKIT_LICENSE_FILE");
        let out=PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("third-party-licenses.txt");
        match env::var_os("TOOLKIT_LICENSE_FILE") {
            Some(source)=>{
                println!("cargo:rerun-if-changed={}",PathBuf::from(&source).display());
                fs::copy(source,&out).expect("copy build-specific third-party notices");
            }
            None=>{
                assert!(env::var("PROFILE").as_deref()!=Ok("release"),"Release build requires generated third-party notices (TOOLKIT_LICENSE_FILE)");
                fs::write(&out,"開發版：尚未產生本次正式建置的授權清單。\n").expect("write preview notice");
            }
        }
        println!("cargo:rerun-if-changed=windows-app.manifest");
        let attributes=tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "initial_state",
                "check_update",
                "install_update",
                "save_auto_check_update",
                "save_auto_update_scheduler",
                "install_update_pair",
                "begin_output_setup",
                "save_initial_output",
                "mrs_summary_history",
                "mrs_takeover",
                "save_mrs",
                "build_mrs",
                "schedule_install",
                "schedule_remove",
                "schedule_status",
                "generate_provider",
                "save_provider",
                "account_status",
                "edit_account",
                "forget_account",
                "export_settings",
                "import_settings",
                "protect_source",
                "export_sources",
                "import_sources",
                "pick_path",
                "controller_settings",
                "save_controller",
                "doh_preview",
                "doh_generate",
                "doh_trust",
                "uwp_backup",
                "uwp_cache_status",
                "uwp_refresh",
                "uwp_preview",
                "uwp_restore",
                "uwp_compare",
                "uwp_remove_cache",
                "uwp_remove_current",
                "log_layout",
                "apply_theme",
                "save_theme",
                "reveal_window",
                "license_notices",
                "credential_ready",
                "credential_submit",
                "credential_cancel",
            ])
        ).windows_attributes(
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows-app.manifest"))
        );
        tauri_build::try_build(attributes).expect("build Tauri application");
    }
}
