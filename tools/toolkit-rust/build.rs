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
        let attributes=tauri_build::Attributes::new().windows_attributes(
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows-app.manifest"))
        );
        tauri_build::try_build(attributes).expect("build Tauri application");
    }
}
