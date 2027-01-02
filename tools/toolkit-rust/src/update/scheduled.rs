//! Opportunistic update of the single shared scheduled executable. Ordinary
//! CLI invocations never use this path, and no extra task is registered.
use anyhow::Result;
use serde::Serialize;

#[cfg(any(windows, test))]
mod gate {
    use super::*;
    use fs2::FileExt;
    use serde_json::json;
    use std::{
        fs::{self, File, OpenOptions},
        path::Path,
    };

    const INTERVAL_SECONDS: i64 = 3600;

    fn due(last: Option<i64>, now: i64) -> bool {
        // A future value can occur after the system clock is corrected.
        last.is_none_or(|last| now < last || now.saturating_sub(last) >= INTERVAL_SECONDS)
    }

    pub(super) struct CheckGate {
        _lock: File,
    }

    impl CheckGate {
        /// Claim the interval before accessing the network. Failed requests
        /// count as checks too, so concurrent tasks cannot hammer GitHub.
        pub(super) fn claim(root: &Path, now: i64, force: bool) -> Result<Option<Self>> {
            fs::create_dir_all(root)?;
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(root.join("scheduled-update-check.lock"))?;
            match FileExt::try_lock_exclusive(&lock) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                    return Ok(None)
                }
                Err(e) => return Err(e.into()),
            }
            let stamp = root.join("scheduled-update-check.json");
            let last = match fs::read(&stamp) {
                // It is only a throttle cache, not user settings. Recover
                // atomically if an older or corrupt timestamp was left behind.
                Ok(raw) => serde_json::from_slice::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("last_check_unix")
                            .and_then(serde_json::Value::as_i64)
                    }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            if !force && !due(last, now) {
                return Ok(None);
            }
            crate::settings::write_json(
                &stamp,
                json!({"last_check_unix":now}).as_object().unwrap(),
            )?;
            Ok(Some(Self { _lock: lock }))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn exact_hour_shared_across_tasks_and_restarts() -> Result<()> {
            let root = tempfile::tempdir()?;
            let first = CheckGate::claim(root.path(), 10000, false)?.unwrap();
            assert!(CheckGate::claim(root.path(), 13600, false)?.is_none());
            assert!(CheckGate::claim(root.path(), 13600, true)?.is_none());
            drop(first);
            assert!(CheckGate::claim(root.path(), 13599, false)?.is_none());
            drop(CheckGate::claim(root.path(), 13600, false)?.unwrap());
            assert!(CheckGate::claim(root.path(), 13601, false)?.is_none());
            // Clock correction does not lock out future checks indefinitely.
            drop(CheckGate::claim(root.path(), 9000, false)?.unwrap());
            // Explicit check can bypass time interval, not the process lock.
            drop(CheckGate::claim(root.path(), 9001, true)?.unwrap());
            assert!(CheckGate::claim(root.path(), 12600, false)?.is_none());
            assert!(CheckGate::claim(root.path(), 12601, false)?.is_some());
            fs::write(root.path().join("scheduled-update-check.json"), b"invalid")?;
            assert!(CheckGate::claim(root.path(), 12602, false)?.is_some());
            Ok(())
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PairUpdateResult {
    pub restart: bool,
    pub scheduler_updated: bool,
    pub scheduler_installed: bool,
    pub message: String,
}

#[cfg(windows)]
fn attempt() -> Result<Option<String>> {
    use super::*;
    let target = dunce::canonicalize(std::env::current_exe()?)?;
    let scheduler = crate::scheduler::scheduler_executable()?;
    // Existing MRS, WARP and WARP-network tasks already all run this path.
    // No flag migration or task registration is necessary.
    if !dunce::canonicalize(scheduler).is_ok_and(|path| path == target) {
        return Ok(None);
    }
    if !auto_update(&crate::settings::load_settings()?) {
        return Ok(None);
    }
    let Some(_gate) = gate::CheckGate::claim(
        &crate::paths::local_root()?,
        chrono::Utc::now().timestamp(),
        false,
    )?
    else {
        return Ok(None);
    };
    // The existing WARP network task has a five-minute execution limit.
    // Keep opportunistic requests bounded; slow downloads retry next hour.
    let client = client_with_timeout(std::time::Duration::from_secs(30))?;
    let probe = latest_checksum(&client)?;
    if sha256_file(&target)? == probe.hash {
        return Ok(Some("排程 EXE 已是最新版本".into()));
    }
    let latest = checked_release(&client, &probe)?;
    let selected = info(&latest, &target)?;
    crate::windows::update::stage(&target, &selected, false, |path| {
        download_executable(&client, &latest, path)
    })?;
    Ok(Some("排程更新已驗證，將於本次工作結束後替換 EXE".into()))
}

pub fn auto_update(config: &serde_json::Map<String, serde_json::Value>) -> bool {
    config
        .get("auto_update_scheduler")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scheduled_update_is_opt_in_and_distinct_from_gui_check() {
        let mut config = serde_json::Map::new();
        assert!(!auto_update(&config));
        config.insert("auto_check_update".into(), serde_json::json!(true));
        assert!(!auto_update(&config));
        config.insert("auto_update_scheduler".into(), serde_json::json!(true));
        assert!(auto_update(&config));
        config.insert("auto_update_scheduler".into(), serde_json::json!(false));
        assert!(!auto_update(&config));
    }
}
pub fn save_auto_update(value: bool) -> Result<()> {
    let mut config = crate::settings::load_settings()?;
    config.insert("auto_update_scheduler".into(), serde_json::json!(value));
    crate::settings::save_settings(&config)
}

/// Called only after the original headless work finishes. Its exit status is
/// unaffected by update success/failure; the updater has its own log.
pub fn after_scheduled_task() {
    #[cfg(windows)]
    {
        use crate::logging::{Capture, LogKind, Sink};
        let message = match attempt() {
            Ok(Some(message)) => message,
            Ok(None) => return,
            Err(e) => format!("排程 EXE 更新失敗（原排程結果不受影響）：{e:#}"),
        };
        if let Ok(mut log) = Capture::open(LogKind::Update, None, true, |_| {}) {
            let _ = log.emit(&format!("{} {message}", chrono::Local::now().to_rfc3339()));
        }
    }
}

/// Explicit GUI operation: use one checksum check and one verified download
/// for both copies. The task definitions and their enabled states are retained.
pub fn install_pair() -> Result<PairUpdateResult> {
    #[cfg(windows)]
    {
        use super::*;
        crate::windows::update::require_normal_token()?;
        let root = crate::paths::local_root()?;
        let _gate = gate::CheckGate::claim(&root, chrono::Utc::now().timestamp(), true)?
            .context("另一個排程更新正在檢查，請稍後再試")?;
        let target = dunce::canonicalize(std::env::current_exe()?)?;
        let scheduler = crate::scheduler::scheduler_executable()?;
        let tasks = crate::scheduler::status()?;
        let expected_path = scheduler
            .to_str()
            .context("Invalid scheduler executable path")?;
        for task in tasks.iter().filter(|task| task.installed) {
            anyhow::ensure!(
                task.action_path
                    .as_deref()
                    .is_some_and(|path| path.eq_ignore_ascii_case(expected_path)),
                "排程 EXE 路徑不符，請重新安裝該排程：{}",
                task.name
            );
        }
        let installed = tasks.iter().any(|task| task.installed);
        let client = client()?;
        let probe = latest_checksum(&client)?;
        let main_needs = sha256_file(&target)? != probe.hash;
        let same = dunce::canonicalize(&scheduler).is_ok_and(|path| path == target);
        let scheduler_needs =
            installed && !same && !sha256_file(&scheduler).is_ok_and(|hash| hash == probe.hash);
        if !main_needs && !scheduler_needs {
            return Ok(PairUpdateResult {
                restart: false,
                scheduler_updated: false,
                scheduler_installed: installed,
                message: if installed {
                    "主程式與排程 EXE 均為最新版本"
                } else {
                    "主程式已是最新版本；尚未安裝排程"
                }
                .into(),
            });
        }
        let latest = checked_release(&client, &probe)?;
        let dir = tempfile::Builder::new()
            .prefix("pair-update-")
            .tempdir_in(&root)?;
        let candidate = dir.path().join("candidate.exe");
        download_executable(&client, &latest, &candidate)?;
        let scheduler_updated = if scheduler_needs {
            crate::scheduler::update_verified_executable(&candidate, &probe.hash)?
        } else {
            false
        };
        let restart = if main_needs {
            let selected = info(&latest, &target)?;
            // The main executable may have been independently replaced.
            if selected.available {
                crate::windows::update::stage(&target, &selected, true, |path| {
                    std::fs::copy(&candidate, path)?;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(path)?
                        .sync_all()?;
                    Ok(())
                })
                .with_context(|| {
                    if scheduler_updated {
                        "排程 EXE 已更新；主程式更新失敗"
                    } else {
                        "主程式更新失敗"
                    }
                })?;
                true
            } else {
                false
            }
        } else {
            false
        };
        Ok(PairUpdateResult {
            restart,
            scheduler_updated,
            scheduler_installed: installed,
            message: match (restart, installed, scheduler_updated) {
                (true, true, _) if same => "共用 EXE 即將更新並重新啟動",
                (true, true, _) => "排程 EXE 已是最新版本；主程式即將重新啟動",
                (true, false, _) => "尚未安裝排程；主程式即將重新啟動",
                (false, true, true) => "排程 EXE 已更新；主程式已是最新版本",
                (false, true, false) => "主程式與排程 EXE 均為最新版本",
                _ => "主程式已是最新版本；尚未安裝排程",
            }
            .into(),
        })
    }
    #[cfg(not(windows))]
    anyhow::bail!("自我更新僅支援 Windows Toolkit")
}
