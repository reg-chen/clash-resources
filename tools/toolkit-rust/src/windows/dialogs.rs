//! Native Windows file dialogs without another Rust GUI/plugin dependency.
use anyhow::{Result,ensure};
use std::{ffi::OsString,path::PathBuf,time::Duration};
use super::powershell;

pub fn pick(kind:&str,initial:&str)->Result<Option<PathBuf>>{
    ensure!(matches!(kind,"directory"|"zip"|"exe"|"json-open"|"json-save"),"Unsupported file dialog");
    let vars=[(OsString::from("TOOLKIT_PICK_KIND"),kind.into()),(OsString::from("TOOLKIT_PICK_INITIAL"),initial.into())];
    let value=powershell::run(include_str!("dialogs.ps1"),&vars,Duration::from_secs(300))?;
    Ok((!value.is_empty()).then(||PathBuf::from(value)))
}
