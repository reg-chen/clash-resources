//! An explicitly scoped, disposable WebView2. No credential readback or shared browser profile.
use super::{appearance, Reply};
#[cfg(windows)]
use super::credential_runtime;
use anyhow::{ensure, Context, Result};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{mpsc, Mutex},
    time::Duration,
};
use tauri::{Emitter, Manager, Theme, WebviewUrl, WebviewWindow, WebviewWindowBuilder, webview::NewWindowResponse};
use vpn_network_toolkit_core::presentation::credential_flows::{CredentialDialog, Field};
use zeroize::Zeroizing;

const PREFIX: &str = "credential-";
const LIMIT: usize = 4096;
type Values = Vec<Zeroizing<String>>;
enum Signal { Ready, Done(Option<Values>) }
struct Pending {
    label: String,
    count: usize,
    ready: bool,
    verified: bool,
    sender: mpsc::Sender<Signal>,
}
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

fn pending() -> Reply<std::sync::MutexGuard<'static, Option<Pending>>> {
    PENDING.lock().map_err(|_| "憑證視窗狀態鎖定失敗".into())
}
fn complete(label: &str, values: Option<Values>) -> Reply<()> {
    let mut slot = pending()?;
    let session = slot.as_ref().filter(|p| p.label == label)
        .ok_or_else(|| "憑證視窗已失效".to_owned())?;
    if let Some(values) = &values {
        if !session.ready || !session.verified || values.len() != session.count || values.iter().any(|v| v.encode_utf16().count() > LIMIT) {
            return Err("無效憑證欄位".into());
        }
    }
    let session = slot.take().unwrap();
    session.sender.send(Signal::Done(values)).map_err(|_| "憑證視窗已失效".into())
}
pub(super) fn is_credential(label: &str) -> bool { label.starts_with(PREFIX) }
pub(super) fn cancel_on_close(label: &str) -> bool {
    complete(label, None).is_ok()
}
#[tauri::command]
pub(super) fn credential_ready(window: WebviewWindow) -> Reply<()> {
    {
        let mut slot = pending()?;
        let session = slot.as_mut().filter(|p| p.label == window.label() && !p.ready)
            .ok_or_else(|| "憑證視窗已失效".to_owned())?;
        session.ready = true;
        session.sender.send(Signal::Ready).map_err(|_| "憑證視窗已失效".to_owned())?;
    }
    Ok(())
}
#[tauri::command]
pub(super) fn credential_submit(window: WebviewWindow, values: Vec<String>) -> Reply<()> {
    // Move, rather than clone, the deserialized strings into zeroizing Rust storage.
    complete(window.label(), Some(values.into_iter().map(Zeroizing::new).collect()))
}
#[tauri::command]
pub(super) fn credential_cancel(window: WebviewWindow) -> Reply<()> {
    complete(window.label(), None)
}

fn warn(parent: &WebviewWindow, message: &str) {
    let _ = parent.emit("toolkit-log", json!({"scope":"WARN","message":message}));
}
fn clean(path: &Path, parent: &WebviewWindow) {
    // Called only after the browser has released its profile (or no browser was created).
    for delay in [0, 100, 250, 500, 1000] {
        std::thread::sleep(Duration::from_millis(delay));
        match fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {}
        }
    }
    warn(parent, "憑證視窗暫存目錄仍無法清除；下次開啟時重試。");
}
fn profile(parent: &WebviewWindow) -> Result<(File, PathBuf)> {
    let root = vpn_network_toolkit_core::paths::local_root()?.join("credential-webviews");
    fs::create_dir_all(&root)?;
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(root.join("profiles.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context("另一個 Toolkit 憑證視窗仍在使用中")?;
    #[cfg(windows)]
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(PREFIX) && entry.file_type()?.is_dir() {
            if credential_runtime::released(&entry.path()) { clean(&entry.path(), parent); }
            else { warn(parent, "尚無 WebView2 資源釋放證明，保留舊暫存目錄至安全清理時機。"); }
        }
    }
    // RAII deletion by TempDir would race the browser on failure. Manage this
    // unique directory explicitly, and never use an old profile for input.
    let dir = tempfile::Builder::new().prefix(PREFIX).tempdir_in(root)?.keep();
    Ok((lock, dir))
}
struct Session {
    label: String,
    parent: WebviewWindow,
    child: Option<WebviewWindow>,
    directory: PathBuf,
    _profile_lock: File,
    parent_disabled: bool,
    creation_attempted: bool,
    exited: Option<mpsc::Receiver<()>>,
}
impl Session {
    fn close(&mut self) -> Result<()> {
        if let Some(child) = self.child.take() {
            if self.parent.get_webview_window(&self.label).is_some() {
                if let Err(error) = child.destroy() {
                    self.child = Some(child);
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        cancel_on_close(&self.label);
        if self.child.is_none() && self.exited.is_none() && self.creation_attempted {
            self.child = self.parent.get_webview_window(&self.label);
        }
        if self.close().is_err() { warn(&self.parent, "憑證視窗銷毀失敗。"); }
        if self.parent_disabled {
            let _ = self.parent.set_enabled(true);
            let _ = self.parent.set_focus();
        }
        let released = !self.creation_attempted || self.exited.take().is_some_and(|rx|
            rx.recv_timeout(Duration::from_secs(8)).is_ok());
        #[cfg(windows)]
        {
            credential_runtime::remove_watch(&self.parent, self.label.clone());
            if released || credential_runtime::released(&self.directory) {
                clean(&self.directory, &self.parent);
            } else {
                warn(&self.parent, "WebView2 尚未確認資源釋放，保留暫存目錄；不強制刪除。");
            }
        }
        #[cfg(not(windows))]
        if released { clean(&self.directory, &self.parent); }
    }
}

pub(super) struct GuiDialog { parent: WebviewWindow, theme: Theme }
impl GuiDialog {
    pub(super) fn new(window: &WebviewWindow) -> Reply<Self> {
        Ok(Self { parent: window.clone(), theme: window.theme().map_err(|e| e.to_string())? })
    }
}
impl CredentialDialog for GuiDialog {
    fn prompt(&self, title: &str, message: &str, fields: &[Field]) -> Result<Option<Values>> {
        ensure!(cfg!(windows), "獨立憑證視窗僅支援 Windows WebView2");
        ensure!(fields.len() <= 3, "無效憑證欄位數");
        // WebView2 environment overrides must not silently collapse the isolation.
        ensure!(std::env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none(), "請移除 WEBVIEW2_USER_DATA_FOLDER 環境覆寫後再設定憑證");
        let (lock, dir) = profile(&self.parent)?;
        let label = dir.file_name().and_then(|s| s.to_str()).context("無效憑證視窗識別")?.to_owned();
        let data_directory = dir.clone();
        let mut session = Session {
            label: label.clone(), parent: self.parent.clone(), child: None,
            directory: dir, _profile_lock: lock, parent_disabled: false, creation_attempted: false, exited: None,
        };
        let (sender, receiver) = mpsc::channel();
        {
            let mut slot = PENDING.lock().map_err(|_| anyhow::anyhow!("憑證視窗狀態鎖定失敗"))?;
            ensure!(slot.is_none(), "另一個憑證視窗尚未關閉");
            *slot = Some(Pending { label: label.clone(), count: fields.len(), ready: false, verified: false, sender });
        }
        let payload = json!({
            "title": title, "message": message,
            "theme": if self.theme == Theme::Dark { "dark" } else { "light" },
            "fields": fields.iter().map(|f| json!({"label": f.label, "secret": f.secret})).collect::<Vec<_>>()
        });
        let script = format!("if (location.origin === 'http://tauri.localhost' && location.pathname === '/credential.html') {{ globalThis.__toolkitCredential = {}; }}", payload);
        self.parent.set_enabled(false)?;
        session.parent_disabled = true;
        // Called from the existing blocking worker, never synchronously from the UI thread.
        session.creation_attempted = true;
        let child = WebviewWindowBuilder::new(self.parent.app_handle(), &label, WebviewUrl::App("credential.html".into()))
            .parent(&self.parent)?
            .title(title)
            .inner_size(510.0, 230.0 + 82.0 * fields.len() as f64)
            .center()
            .resizable(false)
            .maximizable(false)
            .minimizable(false)
            .skip_taskbar(true)
            .visible(false)
            .theme(Some(self.theme))
            .data_directory(data_directory)
            .incognito(true)
            .devtools(false)
            .on_navigation(|url| url.as_str() == "http://tauri.localhost/credential.html")
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .on_download(|_, _| false)
            .initialization_script(script)
            .build()?;
        session.child = Some(child.clone());
        #[cfg(windows)]
        {
            let (exit_tx, exit_rx) = mpsc::channel();
            session.exited = Some(exit_rx);
            credential_runtime::prepare(&child, session.directory.clone(), label.clone(), exit_tx)?;
        }
        let result = match receiver.recv_timeout(Duration::from_secs(30)).context("憑證視窗未完成初始化")? {
            Signal::Done(values) => values,
            Signal::Ready => {
                {
                    let mut slot = PENDING.lock().map_err(|_| anyhow::anyhow!("憑證視窗狀態鎖定失敗"))?;
                    // A ProcessFailed/close callback may already have cancelled.
                    if let Some(p) = slot.as_mut().filter(|p| p.label == label) { p.verified = true; }
                    else { return Ok(None); }
                }
                appearance::backdrop(&child, self.theme).map_err(anyhow::Error::msg)?;
                child.show()?;
                child.set_focus()?;
                match receiver.recv_timeout(Duration::from_secs(15 * 60)).context("憑證視窗已逾時")? {
                    Signal::Done(values) => values,
                    Signal::Ready => anyhow::bail!("無效憑證視窗狀態"),
                }
            },
        };
        session.close().context("無法銷毀憑證視窗")?;
        drop(session);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commands_are_one_shot_and_label_scoped() {
        let (sender, receiver) = mpsc::channel();
        *PENDING.lock().unwrap() = Some(Pending { label: "credential-test".into(), count: 1, ready: true, verified: false, sender });
        assert!(complete("credential-test", Some(vec![Zeroizing::new("test".into())])).is_err());
        PENDING.lock().unwrap().as_mut().unwrap().verified = true;
        assert!(complete("main", Some(vec![Zeroizing::new("test".into())])).is_err());
        assert!(complete("credential-test", Some(vec![])).is_err());
        assert!(complete("credential-test", Some(vec![Zeroizing::new("x".repeat(LIMIT + 1))])).is_err());
        assert!(complete("credential-test", Some(vec![Zeroizing::new("test".into())])).is_ok());
        assert!(matches!(receiver.recv().unwrap(), Signal::Done(Some(v)) if v.len() == 1));
        assert!(complete("credential-test", None).is_err());
    }
}
