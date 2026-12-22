//! An explicitly scoped, disposable WebView2. No credential readback or shared browser profile.
use super::{appearance, Reply};
use anyhow::{ensure, Context, Result};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{mpsc, Mutex},
    time::Duration,
};
use tauri::{Manager, Theme, WebviewUrl, WebviewWindow, WebviewWindowBuilder, webview::NewWindowResponse};
use tempfile::TempDir;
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
        if !session.ready || values.len() != session.count || values.iter().any(|v| v.encode_utf16().count() > LIMIT) {
            return Err("無效憑證欄位".into());
        }
    }
    let session = slot.take().unwrap();
    session.sender.send(Signal::Done(values)).map_err(|_| "憑證視窗已失效".into())
}
pub(super) fn cancel_on_close(label: &str) {
    let _ = complete(label, None);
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
    appearance::backdrop(&window, window.theme().map_err(|e| e.to_string())?)?;
    window.show().and_then(|_| window.set_focus()).map_err(|e| e.to_string())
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

fn clean(path: &Path) {
    // Browser subprocesses may release handles asynchronously after destruction.
    for delay in [0, 100, 250, 500, 1000, 2000] {
        std::thread::sleep(Duration::from_millis(delay));
        match fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {}
        }
    }
    // On next use, stale profiles are retried under the exclusive directory lock.
    eprintln!("憑證視窗暫存目錄仍被鎖定；下次開啟時清理。");
}
fn profile() -> Result<(File, TempDir)> {
    let root = dirs::data_local_dir().context("無法解析 LocalAppData")?
        .join("reg-chen").join("VPN-Network-Toolkit").join("credential-webviews");
    fs::create_dir_all(&root)?;
    // Prevent another Toolkit process from removing a live profile.
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(root.join("profiles.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context("另一個 Toolkit 憑證視窗仍在使用中")?;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(PREFIX) && entry.file_type()?.is_dir() {
            // Do not follow directory links, and never reuse a previous profile.
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let dir = tempfile::Builder::new().prefix(PREFIX).tempdir_in(root)?;
    Ok((lock, dir))
}
struct Session {
    label: String,
    parent: WebviewWindow,
    child: Option<WebviewWindow>,
    directory: Option<TempDir>,
    _profile_lock: File,
    parent_disabled: bool,
}
impl Drop for Session {
    fn drop(&mut self) {
        cancel_on_close(&self.label);
        // Never hide/reuse the input WebView: destroy it before doing any storage work.
        if let Some(child) = self.child.take().or_else(|| self.parent.get_webview_window(&self.label)) {
            let _ = child.destroy();
        }
        if self.parent_disabled {
            let _ = self.parent.set_enabled(true);
            let _ = self.parent.set_focus();
        }
        if let Some(dir) = self.directory.take() {
            let path: PathBuf = dir.path().to_owned();
            if dir.close().is_err() { clean(&path); }
        }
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
        ensure!(fields.len() <= 3, "無效憑證欄位數");
        // WebView2 environment overrides must not silently collapse the isolation.
        ensure!(std::env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none(), "請移除 WEBVIEW2_USER_DATA_FOLDER 環境覆寫後再設定憑證");
        let (lock, dir) = profile()?;
        let label = dir.path().file_name().and_then(|s| s.to_str()).context("無效憑證視窗識別")?.to_owned();
        let data_directory = dir.path().to_owned();
        let mut session = Session {
            label: label.clone(), parent: self.parent.clone(), child: None,
            directory: Some(dir), _profile_lock: lock, parent_disabled: false,
        };
        let (sender, receiver) = mpsc::channel();
        {
            let mut slot = PENDING.lock().map_err(|_| anyhow::anyhow!("憑證視窗狀態鎖定失敗"))?;
            ensure!(slot.is_none(), "另一個憑證視窗尚未關閉");
            *slot = Some(Pending { label: label.clone(), count: fields.len(), ready: false, sender });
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
        session.child = Some(child);
        let result = match receiver.recv_timeout(Duration::from_secs(30)).context("憑證視窗未完成初始化")? {
            Signal::Done(values) => values,
            Signal::Ready => match receiver.recv_timeout(Duration::from_secs(15 * 60)).context("憑證視窗已逾時")? {
                Signal::Done(values) => values,
                Signal::Ready => anyhow::bail!("無效憑證視窗狀態"),
            },
        };
        if let Some(child) = session.child.as_ref() {
            // A normal close request is intercepted so destruction is owned here.
            if self.parent.get_webview_window(&label).is_some() {
                child.destroy().context("無法銷毀憑證視窗")?;
            }
        }
        session.child.take();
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
        *PENDING.lock().unwrap() = Some(Pending { label: "credential-test".into(), count: 1, ready: true, sender });
        assert!(complete("main", Some(vec![Zeroizing::new("test".into())])).is_err());
        assert!(complete("credential-test", Some(vec![])).is_err());
        assert!(complete("credential-test", Some(vec![Zeroizing::new("x".repeat(LIMIT + 1))])).is_err());
        assert!(complete("credential-test", Some(vec![Zeroizing::new("test".into())])).is_ok());
        assert!(matches!(receiver.recv().unwrap(), Signal::Done(Some(v)) if v.len() == 1));
        assert!(complete("credential-test", None).is_err());
    }
}
