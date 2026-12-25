use std::process::Command;
#[test]
fn headless_help_and_invalid_arguments(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit");
    assert!(Command::new(exe).arg("--help").status().unwrap().success());
    #[cfg(not(feature="gui"))]
    assert_eq!(Command::new(exe).status().unwrap().code(),Some(2));
    for args in [vec!["--mrs","--warp"],vec!["--warp-network"],vec!["--mrs","--warp-network"],vec!["--mrs","--timeout","15"],vec!["--mrs","--log-file","test.log"],vec!["--warp","--timeout","NaN"],vec!["--warp","--timeout","-1"]]{
        assert_eq!(Command::new(exe).args(&args).status().unwrap().code(),Some(2),"{args:?}");
    }
}
#[test]
fn invalid_log_path_exits_before_network(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit");
    let dir=tempfile::tempdir().unwrap();
    assert_eq!(Command::new(exe).arg("--warp").arg("--log-file").arg(dir.path()).status().unwrap().code(),Some(2));
}
#[test]
fn mrs_rejects_invalid_profile_before_network(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit");
    let dir=tempfile::tempdir().unwrap();
    let profile=dir.path().join("reg-chen/VPN-Network-Toolkit");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("local-mrs.json"),b"{}").unwrap();
    assert_eq!(Command::new(exe).arg("--mrs").env("APPDATA",dir.path()).env("LOCALAPPDATA",dir.path()).status().unwrap().code(),Some(1));
}

#[test]
fn mrs_output_override_reaches_validation_without_persisting(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit");
    let dir=tempfile::tempdir().unwrap();
    let profile=dir.path().join("reg-chen/VPN-Network-Toolkit");
    std::fs::create_dir_all(&profile).unwrap();
    let configured=dir.path().join("configured");
    let target=dir.path().join("override");
    let existing=target.join("rules/security/mrs/combined.mrs");
    std::fs::create_dir_all(existing.parent().unwrap()).unwrap();
    std::fs::write(&existing,b"existing").unwrap();
    let settings=serde_json::to_vec(&serde_json::json!({
        "directory":configured,"sources":["security-threat","security-ip-hagezi","privacy-native-apple","ads-popup"],
        "hours":2,"notify_controller":false
    })).unwrap();
    let profile_file=profile.join("local-mrs.json");
    std::fs::write(&profile_file,&settings).unwrap();
    let status=Command::new(exe).arg("--mrs").arg("--out-dir").arg(&target)
        .env("APPDATA",dir.path()).env("LOCALAPPDATA",dir.path()).status().unwrap();
    assert_eq!(status.code(),Some(1));
    let log=std::fs::read_to_string(profile.join("logs/local-mrs.log")).unwrap();
    assert!(log.contains("須先切換為 file provider 並確認接管"),"{log}");
    assert_eq!(std::fs::read(&profile_file).unwrap(),settings);
    assert_eq!(std::fs::read(&existing).unwrap(),b"existing");
}

#[test]
fn warp_without_configured_output_fails_before_network(){
    let exe=env!("CARGO_BIN_EXE_VPN-Network-Toolkit");
    let dir=tempfile::tempdir().unwrap();
    let log=dir.path().join("warp.log");
    let status=Command::new(exe).arg("--warp").arg("--log-file").arg(&log)
        .env("APPDATA",dir.path()).env("LOCALAPPDATA",dir.path()).status().unwrap();
    assert_eq!(status.code(),Some(2));
    let message=std::fs::read_to_string(log).unwrap();
    for expected in ["[ERROR]","WARP","--set-warp-dir","--set-dir","--out-dir"]{
        assert!(message.contains(expected),"Missing {expected} in {message}");
    }
    assert!(!dir.path().join("reg-chen/VPN-Network-Toolkit/settings.json").exists());
}
