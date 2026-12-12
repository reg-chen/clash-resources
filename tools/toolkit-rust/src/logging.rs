use anyhow::{Context, Result};
use std::{fs::{self, File, OpenOptions}, io::Write, path::{Path, PathBuf}};

#[derive(Clone, Copy)]
pub enum LogKind {
    Mrs,
    MrsSummary,
    Warp,
}

impl LogKind {
    fn filename(self) -> &'static str {
        match self {
            Self::Mrs => "local-mrs.log",
            Self::MrsSummary => "local-mrs-summary.json",
            Self::Warp => "warp-generator.log",
        }
    }
}

pub fn local_data_root() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|p| p.join("AppData").join("Local")))
        .context("Cannot resolve LocalAppData")?;
    Ok(base.join("reg-chen").join("VPN-Network-Toolkit"))
}

pub fn log_path(kind: LogKind) -> Result<PathBuf> {
    Ok(local_data_root()?.join("logs").join(kind.filename()))
}

/// Explicit per-operation sink: no process-wide stdout redirection.
pub trait Sink {
    fn emit(&mut self, message: &str) -> Result<()>;
}

pub struct Capture<F> {
    file: File,
    callback: F,
}

impl<F: FnMut(&str)> Capture<F> {
    pub fn open(kind: LogKind, override_path: Option<&Path>, append: bool, callback: F) -> Result<Self> {
        let path = match override_path {
            Some(path) => path.to_owned(),
            None => log_path(kind)?,
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).write(true)
            .append(append).truncate(!append).open(path)?;
        Ok(Self { file, callback })
    }
}

impl<F: FnMut(&str)> Sink for Capture<F> {
    fn emit(&mut self, message: &str) -> Result<()> {
        let message = message.trim_end_matches('\n');
        let truncated: String = message.chars().take(4096).collect();
        writeln!(self.file, "{truncated}")?;
        self.file.flush()?;
        (self.callback)(message);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_appends_and_truncates_only_persistent_log() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.log");
        let long = "界".repeat(4097);
        let mut observed = Vec::new();
        {
            let mut sink = Capture::open(LogKind::Warp, Some(&path), false, |s| observed.push(s.to_owned()))?;
            sink.emit(&long)?;
        }
        {
            let mut sink = Capture::open(LogKind::Warp, Some(&path), true, |_| {})?;
            sink.emit("next")?;
        }
        assert_eq!(observed, vec![long]);
        assert_eq!(fs::read_to_string(path)?, format!("{}\nnext\n", "界".repeat(4096)));
        Ok(())
    }
}
