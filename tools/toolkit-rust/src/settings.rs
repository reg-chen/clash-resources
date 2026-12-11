use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::{fs, io::Write, path::{Path, PathBuf}};
use crate::{controller, credentials};

pub fn roaming_root() -> Result<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty()).map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|p| p.join("AppData").join("Roaming")))
        .context("Cannot resolve AppData")?;
    Ok(base.join("reg-chen").join("VPN-Network-Toolkit"))
}

pub fn profile_path() -> Result<PathBuf> {
    Ok(roaming_root()?.join("local-mrs.json"))
}

pub fn load_profile(path: &Path) -> Result<Map<String, Value>> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).context("Invalid local-mrs.json")?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(default_profile()?),
        Err(e) => Err(e.into()),
    }
}

fn default_profile() -> Result<Map<String, Value>> {
    let catalog: Vec<Value> = serde_json::from_str(include_str!("../../third-party-mrs-sources.json"))?;
    let sources: Vec<Value> = catalog.iter().filter(|s| s.get("distribution").and_then(Value::as_str).unwrap_or("public") == "public")
        .filter_map(|s| s.get("name").cloned()).collect();
    Ok(serde_json::from_value(serde_json::json!({
        "sources": sources, "directory": r"P:\Clash", "mihomo": "", "hours": 2,
        "notify_controller": true, "notify_warp_controller": false,
        "controller_url": controller::DEFAULT_URL
    }))?)
}

pub fn notify_mrs(profile: &Map<String, Value>) -> bool {
    profile.get("notify_controller").or_else(|| profile.get("notify_mihomo"))
        .and_then(Value::as_bool).unwrap_or(true)
}

pub fn notify_warp(profile: &Map<String, Value>) -> bool {
    profile.get("notify_warp_controller").and_then(Value::as_bool).unwrap_or(false)
}

pub fn settings_path() -> Result<PathBuf> {
    Ok(roaming_root()?.join("settings.json"))
}
pub fn load_settings() -> Result<Map<String, Value>> {
    let current=settings_path()?;
    let legacy=roaming_root()?.parent().context("Missing profile parent")?.join("VPN-Mihomo-Generator/settings.json");
    let path=if current.exists()||!legacy.is_file(){current}else{legacy};
    match fs::read(path){
        Ok(raw)=>Ok(serde_json::from_slice(&raw).context("Invalid settings.json")?),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(Map::new()),
        Err(e)=>Err(e.into())
    }
}
pub fn write_json(path:&Path,data:&Map<String,Value>)->Result<()>{
    let dir=path.parent().context("Settings directory missing")?;
    fs::create_dir_all(dir)?;
    let mut temp=tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut temp,data)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e|e.error)?;
    Ok(())
}
pub fn save_settings(data:&Map<String,Value>)->Result<()>{
    write_json(&settings_path()?,data)
}
pub fn save_controller_settings(path: &Path, mrs: bool, warp: bool, url: &str, secret: &str) -> Result<()> {
    let mut profile = load_profile(path)?;
    profile.insert("notify_controller".into(), Value::Bool(mrs));
    profile.insert("notify_warp_controller".into(), Value::Bool(warp));
    profile.insert("controller_url".into(), Value::String(controller::normalize_url(url)?));
    profile.insert("controller_secret_dpapi".into(), Value::String(credentials::protect_secret(secret)?));
    write_json(path,&profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_legacy_keys() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("profile.json");
        let default = load_profile(&path)?;
        assert!(notify_mrs(&default));
        assert!(!notify_warp(&default));
        assert!(!default["sources"].as_array().unwrap().is_empty());
        fs::write(&path, r#"{"notify_mihomo":false,"custom":"keep","hours":8}"#)?;
        assert!(!notify_mrs(&load_profile(&path)?));
        save_controller_settings(&path, true, true, "https://localhost", "")?;
        let p = load_profile(&path)?;
        assert!(notify_mrs(&p) && notify_warp(&p));
        assert_eq!(p["custom"], "keep");
        assert_eq!(p["hours"], 8);
        assert_eq!(p["controller_url"], "https://localhost:443");
        Ok(())
    }
}
