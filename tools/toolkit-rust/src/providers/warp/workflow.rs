//! Execution semantics shared by CLI and the future GUI adapter.
use anyhow::Result;
use chrono::Local;
use std::{path::{Path, PathBuf}, time::Duration};
use crate::{controller::{self, Kind}, logging::{Capture, LogKind, Sink}, settings};
use super::generator;

pub enum WarpOutcome {
    Complete(PathBuf),
    Pending(PathBuf, Vec<String>),
}

pub fn generate_warp(out_dir: &Path, timeout: Duration, sink: &mut impl Sink) -> Result<WarpOutcome> {
    let target = generator::generate(out_dir, timeout, sink)?;
    sink.emit(&format!("[OK] {}", target.display()))?;
    let pending = match settings::profile_path().and_then(|p| settings::load_profile(&p)) {
        Ok(profile) => controller::refresh(&profile, Kind::Proxies, &["warp-local"], settings::notify_warp(&profile), sink),
        Err(_) => {
            let _ = sink.emit("[WARN] Controller: 無法讀取設定");
            vec!["warp-local".to_owned()]
        }
    };
    if pending.is_empty() {
        Ok(WarpOutcome::Complete(target))
    } else {
        let _ = sink.emit(&format!("[WARN] WARP 已生成；Controller 通知待重試：{}", pending.join(", ")));
        Ok(WarpOutcome::Pending(target, pending))
    }
}

pub fn run_warp_cli(out_dir: &Path, timeout: Duration, log_file: Option<&Path>) -> i32 {
    let mut log = match Capture::open(LogKind::Warp, log_file, true, |_| {}) {
        Ok(log) => log,
        Err(_) => return 2,
    };
    if log.emit(&format!("\n===== WARP scheduled run {} =====", Local::now().format("%Y-%m-%dT%H:%M:%S%:z"))).is_err() {
        return 2;
    }
    match generate_warp(out_dir, timeout, &mut log) {
        Ok(WarpOutcome::Complete(_)) => 0,
        Ok(WarpOutcome::Pending(_, _)) => 3,
        Err(e) => {
            let _ = log.emit(&format!("[ERROR] WARP generation failed: {e}"));
            1
        }
    }
}
