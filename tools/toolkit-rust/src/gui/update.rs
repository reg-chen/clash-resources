//! Renderer receives only Release metadata and an explicit digest selection.
use super::{blocking, Reply, UPDATE_READY};
use std::sync::atomic::Ordering;
use tauri::AppHandle;
use vpn_network_toolkit_core::update;

#[tauri::command]
pub(super) async fn check_update() -> Reply<update::UpdateInfo> {
    tauri::async_runtime::spawn_blocking(update::check)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:#}"))
}
#[tauri::command]
pub(super) async fn save_auto_check_update(enabled: bool) -> Reply<()> {
    blocking(move || update::save_auto_check(enabled)).await
}
#[tauri::command]
pub(super) async fn install_update(app: AppHandle, sha256: String) -> Reply<bool> {
    let staged = blocking(move || {
        let staged = update::install(&sha256, true)?;
        if staged {
            UPDATE_READY.store(true, Ordering::Release);
        }
        Ok(staged)
    })
    .await?;
    if staged {
        app.exit(0);
    }
    Ok(staged)
}

#[tauri::command]
pub(super) async fn save_auto_update_scheduler(enabled: bool) -> Reply<()> {
    blocking(move || update::save_auto_update_scheduler(enabled)).await
}
#[tauri::command]
pub(super) async fn install_update_pair(app: AppHandle) -> Reply<update::PairUpdateResult> {
    let result = blocking(move || {
        let result = update::install_pair()?;
        if result.restart {
            UPDATE_READY.store(true, Ordering::Release);
        }
        Ok(result)
    })
    .await?;
    if result.restart {
        app.exit(0);
    }
    Ok(result)
}
