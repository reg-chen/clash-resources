use std::process::Command;

#[test]
fn headless_help_and_invalid_arguments() {
    let exe = env!("CARGO_BIN_EXE_VPN-Network-Toolkit-Rust");
    assert!(Command::new(exe).arg("--help").status().unwrap().success());
    for args in [vec![], vec!["--mrs"], vec!["--warp", "--timeout", "NaN"], vec!["--warp", "--timeout", "-1"]] {
        assert_eq!(Command::new(exe).args(args).status().unwrap().code(), Some(2));
    }
}

#[test]
fn invalid_log_path_exits_before_network() {
    let exe = env!("CARGO_BIN_EXE_VPN-Network-Toolkit-Rust");
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Command::new(exe).arg("--warp").arg("--log-file").arg(dir.path()).status().unwrap().code(), Some(2));
}
