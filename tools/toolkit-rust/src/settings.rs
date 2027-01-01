use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::{fs, io::Write, path::{Path, PathBuf}};
use crate::{controller, credentials};
pub mod output;

pub fn profile_path() -> Result<PathBuf> {
    Ok(crate::paths::roaming_root()?.join("local-mrs.json"))
}

pub fn load_profile(path: &Path) -> Result<Map<String, Value>> {
    match fs::read(path) {
        Ok(bytes) => {
            let mut profile:Map<String,Value>=serde_json::from_slice(&bytes).context("Invalid local-mrs.json")?;
            if let Some(value)=profile.get("sources"){
                if let Some(defs)=crate::source_auth::migrate(value)?{
                    profile.insert("sources".into(),serde_json::json!(defs));
                    write_json(path,&profile)?;
                }
            }
            Ok(profile)
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(default_profile()?),
        Err(e) => Err(e.into()),
    }
}

pub fn default_profile() -> Result<Map<String, Value>> {
    let sources = crate::mrs::source::default_definitions()?;
    Ok(serde_json::from_value(serde_json::json!({
        "sources": sources, "directory": "", "mihomo": "", "hours": 2,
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
    Ok(crate::paths::roaming_root()?.join("settings.json"))
}
pub fn load_settings() -> Result<Map<String, Value>> {
    match fs::read(settings_path()?){
        Ok(raw)=>Ok(serde_json::from_slice(&raw).context("Invalid settings.json")?),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(Map::new()),
        Err(e)=>Err(e.into())
    }
}
pub(crate) fn required_output_directory<'a>(value:Option<&'a Value>,name:&str)->Result<&'a str>{
    value.and_then(Value::as_str).map(str::trim).filter(|s|!s.is_empty())
        .with_context(||format!("尚未設定 {name} 輸出目錄。請使用 GUI、--set-dir 或 --set-{}-dir 儲存初次設定，或使用 --out-dir 指定本次輸出目錄。",name.to_ascii_lowercase()))
}
pub fn warp_port(config:&Map<String,Value>)->Result<crate::providers::warp::WarpPort>{
    let value=config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("warp_port"));
    match value{
        Some(port)=>serde_json::from_value(port.clone()).context("Invalid WARP UDP port"),
        None=>Ok(Default::default())
    }
}
pub fn configured_warp_port()->Result<crate::providers::warp::WarpPort>{warp_port(&load_settings()?)}
pub fn save_warp_port(port:crate::providers::warp::WarpPort)->Result<()>{
    let mut config=load_settings()?;
    provider_entry(&mut config,"warp")?.insert("warp_port".into(),serde_json::json!(port));
    save_settings(&config)
}
pub fn configured_warp_output()->Result<PathBuf>{
    let config=load_settings()?;
    let value=config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("out_dir"));
    Ok(PathBuf::from(required_output_directory(value,"WARP")?))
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
pub fn valid_theme(mode:&str)->bool{matches!(mode,"system"|"light"|"dark")}
pub fn theme(config:&Map<String,Value>)->&str{
    config.get("theme").and_then(Value::as_str).filter(|s|valid_theme(s)).unwrap_or("system")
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
    fn warp_port_is_validated_and_defaulted()->Result<()>{
        assert_eq!(warp_port(&Map::new())?.number(),2408);
        for port in crate::providers::warp::PORTS {
            let config=serde_json::from_value(serde_json::json!({"providers":{"warp":{"warp_port":port}}}))?;
            assert_eq!(warp_port(&config)?.number(),port);
        }
        for port in [serde_json::json!(53),serde_json::json!("4500"),serde_json::json!(null)]{
            let config=serde_json::from_value(serde_json::json!({"providers":{"warp":{"warp_port":port}}}))?;
            assert!(warp_port(&config).is_err());
        }
        Ok(())
    }
    #[test]
    fn missing_output_directory_reports_how_to_configure() -> Result<()> {
        let blank=Value::String("  ".into());
        for name in ["MRS","WARP"] {
            for value in [None,Some(&Value::Null),Some(&blank)]{
                let message=required_output_directory(value,name).unwrap_err().to_string();
                assert!(message.contains(name)&&message.contains("初次設定")&&message.contains("--out-dir"));
            }
        }
        let set=Value::String(" P:\\Clash ".into());
        assert_eq!(required_output_directory(Some(&set),"MRS")?,r"P:\Clash");
        Ok(())
    }
    #[test]
    fn defaults_and_legacy_keys() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("profile.json");
        let default = load_profile(&path)?;
        assert!(notify_mrs(&default));
        assert!(!notify_warp(&default));
        assert_eq!(default["directory"],"");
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

/// Convert legacy name-only profiles once, when the GUI initializes. An existing
/// editable catalog is never supplemented or overwritten by EXE updates.
pub fn initialize_profile() -> Result<Map<String,Value>> {
    let path=profile_path()?;
    let mut profile=load_profile(&path)?;
    let current=profile.get("sources").context("Missing source list")?;
    let definitions=serde_json::to_value(crate::mrs::source::profile_definitions(current)?)?;
    if !path.exists() || current!=&definitions {
        profile.insert("sources".into(),definitions);
        write_json(&path,&profile)?;
    }
    Ok(profile)
}
pub fn provider_entry<'a>(config:&'a mut Map<String,Value>,name:&str)->Result<&'a mut Map<String,Value>> {
    anyhow::ensure!(matches!(name,"pia"|"surfshark"|"warp"),"Unknown provider");
    config.entry("providers").or_insert_with(||serde_json::json!({})).as_object_mut()
        .context("Invalid provider settings")?.entry(name).or_insert_with(||serde_json::json!({})).as_object_mut().context("Invalid provider entry")
}
pub fn set_account(entry:&mut Map<String,Value>,remember:bool,user:&str,password:&str)->Result<()> {
    let protected=if remember {Some((credentials::protect_account(user)?,credentials::protect_account(password)?))}else{None};
    for k in ["username","password","username_dpapi","password_dpapi","remember_credentials"] {entry.remove(k);}
    if let Some((user,password))=protected {
        entry.insert("remember_credentials".into(),Value::Bool(true));
        entry.insert("username_dpapi".into(),Value::String(user));
        entry.insert("password_dpapi".into(),Value::String(password));
    }
    Ok(())
}
pub fn read_account(entry:&Value)->Result<(zeroize::Zeroizing<String>,zeroize::Zeroizing<String>)> {
    let remember=entry.get("remember_credentials").and_then(Value::as_bool).unwrap_or(false);
    let read=|key:&str|credentials::unprotect_account(if remember {entry.get(key).and_then(Value::as_str).unwrap_or("")} else {""});
    Ok((read("username_dpapi")?,read("password_dpapi")?))
}
