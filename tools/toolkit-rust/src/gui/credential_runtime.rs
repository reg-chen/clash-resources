//! WebView2-only lifecycle checks. Every COM operation stays on the UI thread.
use anyhow::{ensure, Context, Result};
use std::{cell::RefCell, collections::BTreeMap, fs, path::{Path, PathBuf}, sync::mpsc, time::{Duration, SystemTime}};
use tauri::{webview::PlatformWebview, WebviewWindow};
use webview2_com::{
    BrowserProcessExitedEventHandler, CoTaskMemPWSTR, ProcessFailedEventHandler,
    Microsoft::Web::WebView2::Win32::{ICoreWebView2Environment5, ICoreWebView2Environment7, ICoreWebView2Settings4, ICoreWebView2_13},
};
use windows::core::{Interface, PWSTR};

const RELEASED: &str = ".toolkit-browser-released";
thread_local! {
    // Keep the environment alive until the browser-exit event or bounded cleanup.
    static HOOKS: RefCell<BTreeMap<String, (ICoreWebView2Environment5, i64)>> = RefCell::new(BTreeMap::new());
}
fn unhook(label: &str) {
    let hook = HOOKS.with(|hooks| hooks.borrow_mut().remove(label));
    if let Some((environment, token)) = hook {
        let _ = unsafe { environment.remove_BrowserProcessExited(token) };
    }
}
pub(super) fn remove_watch(parent: &WebviewWindow, label: String) {
    let _ = parent.run_on_main_thread(move || unhook(&label));
}
pub(super) fn released(path: &Path) -> bool {
    if path.join(RELEASED).is_file() { return true; }
    // Crash/legacy profiles without an exit marker may only be reclaimed after
    // reboot (never reuse them, and never guess from elapsed wall-clock time alone).
    let uptime = Duration::from_millis(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() });
    let Some(boot) = SystemTime::now().checked_sub(uptime) else { return false; };
    fs::metadata(path).and_then(|m| m.created()).is_ok_and(|created|
        boot.duration_since(created).is_ok_and(|age| age > Duration::from_secs(60)))
}
fn configure(webview: PlatformWebview, expected: PathBuf, label: String, exited: mpsc::Sender<()>) -> Result<()> {
    unsafe {
        let environment = webview.environment();
        let environment7: ICoreWebView2Environment7 = environment.cast()?;
        let mut raw = PWSTR::null();
        environment7.UserDataFolder(&mut raw)?;
        let actual = CoTaskMemPWSTR::from(raw).to_string();
        ensure!(!actual.is_empty() && dunce::canonicalize(Path::new(&actual))? == dunce::canonicalize(&expected)?,
            "WebView2 資料目錄遭覆寫，已拒絕開啟憑證視窗");
        let environment5: ICoreWebView2Environment5 = environment.cast()?;
        let event_label = label.clone();
        let event_path = expected.clone();
        let handler = BrowserProcessExitedEventHandler::create(Box::new(move |_, _| {
            // Microsoft guarantees UDF handles have been released at this event.
            let _ = fs::write(event_path.join(RELEASED), b"released");
            let _ = exited.send(());
            super::credential_window::cancel_on_close(&event_label);
            unhook(&event_label);
            Ok(())
        }));
        let mut token = 0;
        environment5.add_BrowserProcessExited(&handler, &mut token)?;
        HOOKS.with(|hooks| { hooks.borrow_mut().insert(label.clone(), (environment5, token)); });
        let core = webview.controller().CoreWebView2()?;
        let core13: ICoreWebView2_13 = core.cast()?;
        let profile = core13.Profile()?;
        let mut private = Default::default();
        profile.IsInPrivateModeEnabled(&mut private)?;
        ensure!(private.as_bool(), "WebView2 未啟用 InPrivate，已拒絕開啟憑證視窗");
        let settings: ICoreWebView2Settings4 = core.Settings()?.cast()?;
        settings.SetIsPasswordAutosaveEnabled(false)?;
        settings.SetIsGeneralAutofillEnabled(false)?;
        let mut autosave = Default::default();
        let mut autofill = Default::default();
        settings.IsPasswordAutosaveEnabled(&mut autosave)?;
        settings.IsGeneralAutofillEnabled(&mut autofill)?;
        ensure!(!autosave.as_bool() && !autofill.as_bool(), "WebView2 未停用帳密自動填寫");
        let failed = ProcessFailedEventHandler::create(Box::new(move |_, _| {
            super::credential_window::cancel_on_close(&label);
            Ok(())
        }));
        let mut failure_token = 0;
        core.add_ProcessFailed(&failed, &mut failure_token)?;
        Ok(())
    }
}
pub(super) fn prepare(window: &WebviewWindow, path: PathBuf, label: String, exited: mpsc::Sender<()>) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    window.with_webview(move |platform| {
        let _ = tx.send(configure(platform, path, label, exited));
    })?;
    rx.recv_timeout(Duration::from_secs(10)).context("WebView2 原生隔離驗證逾時")?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_profile_requires_release_marker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(!released(dir.path()));
        fs::write(dir.path().join(RELEASED), b"released")?;
        assert!(released(dir.path()));
        Ok(())
    }
}
