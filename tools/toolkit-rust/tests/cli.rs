use std::process::Command;
#[test]
fn headless_help_and_invalid_arguments(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit-Rust");
    assert!(Command::new(exe).arg("--help").status().unwrap().success());
    for args in [vec![],vec!["--mrs","--warp"],vec!["--mrs","--out-dir","test"],vec!["--mrs","--timeout","15"],vec!["--mrs","--log-file","test.log"],vec!["--warp","--timeout","NaN"],vec!["--warp","--timeout","-1"]]{
        assert_eq!(Command::new(exe).args(&args).status().unwrap().code(),Some(2),"{args:?}");
    }
}
#[test]
fn invalid_log_path_exits_before_network(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit-Rust");
    let dir=tempfile::tempdir().unwrap();
    assert_eq!(Command::new(exe).arg("--warp").arg("--log-file").arg(dir.path()).status().unwrap().code(),Some(2));
}
#[test]
fn mrs_rejects_invalid_profile_before_network(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit-Rust");
    let dir=tempfile::tempdir().unwrap();
    let profile=dir.path().join("reg-chen/VPN-Network-Toolkit");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("local-mrs.json"),b"{}").unwrap();
    assert_eq!(Command::new(exe).arg("--mrs").env("APPDATA",dir.path()).env("LOCALAPPDATA",dir.path()).status().unwrap().code(),Some(1));
}
