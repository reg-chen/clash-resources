//! Windows-only self-replacement. A copy of the installed executable is the
//! helper; no scripts, elevation, downloaded helper, or forced termination.
use super::native::{from_wide, wide, Handle};
use crate::{
    paths, settings,
    update::{self, UpdateInfo},
};
use anyhow::{ensure, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{fs::MetadataExt, process::CommandExt},
    path::{Component, Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    Storage::FileSystem::{ReplaceFileW, FILE_ATTRIBUTE_REPARSE_POINT},
    System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    },
};

const PREFIX: &str = ".vpn-toolkit-update-";
const WORKER: &str = "worker.exe";
const CANDIDATE: &str = "candidate.exe";
const BACKUP: &str = "backup.exe";
const PLAN: &str = "plan.json";
const READY: &str = "ready";
const FINISHED: &str = "finished";
const WAIT_MS: u32 = 120_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    parent: u32,
    target_name: String,
    installed_sha256: String,
    sha256: String,
    restart: bool,
}

// The portable directory may be user-writable. Never run a helper with a
// privileged token, even if someone manually launched Toolkit as administrator.
pub(crate) fn require_normal_token() -> Result<()> {
    let mut token = std::ptr::null_mut();
    super::native::win(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let token = Handle(token);
    let mut elevation: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
    let mut len = 0;
    super::native::win(unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    })?;
    ensure!(
        elevation.TokenIsElevated == 0,
        "請以一般使用者權限啟動 Toolkit 進行自我更新"
    );
    Ok(())
}
pub(crate) fn regular(path: &Path, directory: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Update path is a reparse point"
    );
    ensure!(
        if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        },
        "Invalid update path type"
    );
    Ok(())
}
fn simple_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(parts.next(), Some(Component::Normal(n)) if n == name)
        && parts.next().is_none()
        && !name.contains(':')
        && name.to_ascii_lowercase().ends_with(".exe")
}
fn stage_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(PREFIX) && n.len() > PREFIX.len())
}
fn read_plan(dir: &Path) -> Result<Plan> {
    regular(dir, true)?;
    ensure!(stage_name(dir), "Invalid update directory");
    let file = dir.join(PLAN);
    regular(&file, false)?;
    ensure!(
        fs::metadata(&file)?.len() <= 4096,
        "Invalid update plan size"
    );
    let plan: Plan = serde_json::from_slice(&fs::read(file)?)?;
    ensure!(
        simple_name(&plan.target_name)
            && update::valid_sha256(&plan.installed_sha256)
            && update::valid_sha256(&plan.sha256),
        "Invalid update plan"
    );
    Ok(plan)
}
fn target_of(dir: &Path, plan: &Plan) -> Result<PathBuf> {
    Ok(dir
        .parent()
        .context("Missing update parent")?
        .join(&plan.target_name))
}
fn has_hash(path: &Path, expected: &str) -> bool {
    regular(path, false).is_ok() && update::sha256_file(path).is_ok_and(|hash| hash == expected)
}
fn status(message: &str, success: bool) {
    use crate::logging::{Capture, LogKind, Sink};
    if let Ok(mut log) = Capture::open(LogKind::Update, None, true, |_| {}) {
        let _ = log.emit(message);
    }
    let result = (|| -> Result<()> {
        let json = serde_json::json!({"success":success,"message":message,"time":chrono::Local::now().to_rfc3339()});
        settings::write_json(
            &paths::local_root()?.join("self-update-result.json"),
            json.as_object().unwrap(),
        )
    })();
    if let Err(e) = result {
        eprintln!("Update result: {e:#}");
    }
}
pub fn result_status() -> Option<serde_json::Value> {
    let path = paths::local_root().ok()?.join("self-update-result.json");
    if fs::metadata(&path).ok()?.len() > 8192 {
        return None;
    }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}
fn lock() -> Result<File> {
    let root = paths::local_root()?;
    fs::create_dir_all(&root)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("self-update.lock"))?;
    file.try_lock_exclusive()
        .context("另一個 Toolkit 更新正在進行")?;
    Ok(file)
}

pub(crate) fn stage(
    target: &Path,
    info: &UpdateInfo,
    restart: bool,
    download: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    require_normal_token()?;
    regular(target, false)?;
    let parent = target.parent().context("Missing executable directory")?;
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid executable filename")?;
    ensure!(simple_name(name), "Invalid executable filename");
    ensure!(
        has_hash(target, &info.installed_sha256),
        "Installed executable changed"
    );
    // Same volume as the installed executable, with a new random directory.
    let dir = tempfile::Builder::new().prefix(PREFIX).tempdir_in(parent)?;
    let plan = Plan {
        parent: std::process::id(),
        target_name: name.to_owned(),
        installed_sha256: info.installed_sha256.clone(),
        sha256: info.sha256.clone(),
        restart,
    };
    download(&dir.path().join(CANDIDATE))?;
    ensure!(
        has_hash(&dir.path().join(CANDIDATE), &plan.sha256),
        "Staged executable mismatch"
    );
    fs::copy(target, dir.path().join(WORKER))?;
    ensure!(
        has_hash(&dir.path().join(WORKER), &plan.installed_sha256),
        "Helper executable mismatch"
    );
    let plan_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.path().join(PLAN))?;
    serde_json::to_writer(&plan_file, &plan)?;
    plan_file.sync_all()?;
    let mut child = Command::new(dir.path().join(WORKER))
        .arg("--finish-self-update")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("Unable to start native update worker")?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if dir.path().join(READY).is_file() {
            let _ = dir.keep();
            return Ok(());
        }
        if let Some(exit) = child.try_wait()? {
            anyhow::bail!("更新程序無法啟動（{exit}），原執行檔保留");
        }
        if Instant::now() >= deadline {
            // Only terminate the newly spawned helper before it begins work.
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("更新程序未就緒，原執行檔保留");
        }
        thread::sleep(Duration::from_millis(40));
    }
}
fn process_image(handle: &Handle) -> Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    super::native::win(unsafe {
        QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut len)
    })?;
    Ok(dunce::canonicalize(PathBuf::from(from_wide(
        &buffer[..len as usize],
    )))?)
}
fn replace(target: &Path, candidate: &Path, backup: Option<&Path>) -> Result<()> {
    let target = wide(target)?;
    let candidate = wide(candidate)?;
    let backup = backup.map(wide).transpose()?;
    super::native::win(unsafe {
        ReplaceFileW(
            target.as_ptr(),
            candidate.as_ptr(),
            backup.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })
}
fn restore(target: &Path, backup: &Path, original: &str) -> Result<()> {
    if has_hash(target, original) {
        return Ok(());
    }
    ensure!(
        has_hash(backup, original),
        "原執行檔備份無法驗證；保留更新暫存以供復原"
    );
    if target.exists() {
        regular(target, false)?;
        replace(target, backup, None)?;
    } else {
        fs::rename(backup, target)?;
    }
    ensure!(has_hash(target, original), "回滾後執行檔不一致");
    Ok(())
}
fn launch(target: &Path, dir: &Path, restart: bool) -> Result<()> {
    let mode = if restart {
        "--updated-from"
    } else {
        "--cleanup-self-update"
    };
    Command::new(target)
        .arg(mode)
        .arg(dir)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("Unable to start updated executable")?;
    Ok(())
}
fn finish() -> Result<()> {
    require_normal_token()?;
    let own = dunce::canonicalize(std::env::current_exe()?)?;
    ensure!(
        own.file_name().and_then(|s| s.to_str()) == Some(WORKER),
        "Invalid native worker location"
    );
    let dir = own.parent().context("Missing worker directory")?;
    let plan = read_plan(dir)?;
    let target = target_of(dir, &plan)?;
    let candidate = dir.join(CANDIDATE);
    let backup = dir.join(BACKUP);
    let _lock = lock()?;
    // Serialize against task installation/removal and GUI replacement.
    let _scheduler_lock = if dunce::canonicalize(crate::scheduler::scheduler_executable()?)
        .is_ok_and(|path| dunce::canonicalize(&target).is_ok_and(|actual| actual == path))
    {
        Some(crate::scheduler::executable_lock()?)
    } else {
        None
    };
    ensure!(
        has_hash(&own, &plan.installed_sha256)
            && has_hash(&target, &plan.installed_sha256)
            && has_hash(&candidate, &plan.sha256),
        "Update plan digest mismatch"
    );
    let parent = Handle(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            plan.parent,
        )
    });
    ensure!(!parent.0.is_null(), "Cannot open original Toolkit process");
    ensure!(
        process_image(&parent)? == dunce::canonicalize(&target)?,
        "Update parent is not the installed Toolkit"
    );
    // The parent exits only after this worker has pinned its actual handle.
    File::create(dir.join(READY))?.sync_all()?;
    let waited = unsafe { WaitForSingleObject(parent.0, WAIT_MS) };
    if waited != WAIT_OBJECT_0 {
        let msg = if waited == WAIT_TIMEOUT {
            "主程式未退出；未更新"
        } else {
            "等待主程式退出失敗；未更新"
        };
        status(msg, false);
        File::create(dir.join(FINISHED))?;
        let _ = launch(&target, dir, false);
        anyhow::bail!(msg);
    }
    ensure!(
        has_hash(&target, &plan.installed_sha256),
        "Installed executable changed during update"
    );
    let result = (|| -> Result<()> {
        replace(&target, &candidate, Some(&backup))?;
        ensure!(
            has_hash(&target, &plan.sha256),
            "New executable failed final verification"
        );
        ensure!(
            has_hash(&backup, &plan.installed_sha256),
            "Original executable backup failed verification"
        );
        File::create(dir.join(FINISHED))?;
        status(
            if _scheduler_lock.is_some() {
                "排程 Toolkit 已更新"
            } else {
                "Toolkit 已更新"
            },
            true,
        );
        launch(&target, dir, plan.restart)?;
        Ok(())
    })();
    if let Err(error) = result {
        if let Err(rollback) = restore(&target, &backup, &plan.installed_sha256) {
            anyhow::bail!(
                "更新失敗：{error:#}；回滾失敗：{rollback:#}；備份保留於 {}",
                dir.display()
            );
        }
        status(&format!("更新失敗，已回滾原執行檔：{error:#}"), false);
        File::create(dir.join(FINISHED))?;
        let _ = launch(&target, dir, plan.restart);
        return Err(error.context("Original executable restored"));
    }
    Ok(())
}
fn cleanup(dir: &Path) -> Result<()> {
    require_normal_token()?;
    let own = dunce::canonicalize(std::env::current_exe()?)?;
    let dir = dunce::canonicalize(dir)?;
    let plan = read_plan(&dir)?;
    ensure!(
        target_of(&dir, &plan)? == own && dir.join(FINISHED).is_file(),
        "Unrelated update directory"
    );
    ensure!(
        has_hash(&own, &plan.sha256) || has_hash(&own, &plan.installed_sha256),
        "Unverified cleanup process"
    );
    let worker = dir.join(WORKER);
    // The helper cannot delete itself. Its child cleans the known files only,
    // after it exits; never traverse or recursively delete an arbitrary path.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match fs::remove_file(&worker) {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) if Instant::now() < until => thread::sleep(Duration::from_millis(80)),
            Err(error) => return Err(error.into()),
        }
    }
    for name in [CANDIDATE, BACKUP, READY, FINISHED, PLAN] {
        let path = dir.join(name);
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    fs::remove_dir(dir)?;
    Ok(())
}
pub(crate) fn dispatch() -> Option<i32> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first()?.to_str()? {
        "--finish-self-update" if args.len() == 1 => {
            match finish() {
                Ok(()) => Some(0),
                Err(error) => {
                    // Preserve the detailed rollback status if one was written.
                    if !format!("{error:#}").contains("Original executable restored") {
                        status(&format!("更新程序失敗：{error:#}"), false);
                    }
                    Some(1)
                }
            }
        }
        "--cleanup-self-update" if args.len() == 2 => {
            Some(if cleanup(Path::new(&args[1])).is_ok() {
                0
            } else {
                1
            })
        }
        "--finish-self-update" | "--cleanup-self-update" => Some(2),
        _ => None,
    }
}
pub(crate) fn cleanup_after_restart() -> bool {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "--updated-from" {
        let _ = cleanup(Path::new(&args[1]));
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_replace_preserves_a_verified_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("tool.exe");
        let candidate = dir.path().join("candidate.exe");
        let backup = dir.path().join("backup.exe");
        fs::write(&target, b"old")?;
        fs::write(&candidate, b"new")?;
        let original = update::sha256_file(&target)?;
        replace(&target, &candidate, Some(&backup))?;
        assert_eq!(fs::read(&target)?, b"new");
        assert_eq!(fs::read(&backup)?, b"old");
        restore(&target, &backup, &original)?;
        assert_eq!(fs::read(&target)?, b"old");
        Ok(())
    }
    #[test]
    fn plan_targets_only_a_single_executable_filename() {
        for good in ["VPN-Network-Toolkit.exe", "我的工具.exe"] {
            assert!(simple_name(good));
        }
        for bad in [
            "../tool.exe",
            "C:\\tool.exe",
            "tool.exe:stream",
            "tool",
            "\\tool.exe",
        ] {
            assert!(!simple_name(bad));
        }
    }
}
