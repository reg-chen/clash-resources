//! Versioned portable settings. Native DPAPI ciphertext never crosses machines.
use anyhow::{ensure,Context,Result};
use base64::{engine::general_purpose::STANDARD,Engine};
use ring::{aead,pbkdf2,rand::{SecureRandom,SystemRandom}};
use serde_json::{json,Map,Value};
use std::{fs,io::Read,num::NonZeroU32,path::Path};
use zeroize::Zeroizing;
use crate::{settings,credentials::{self,SensitiveJson},controller,mrs::source,doh};

const KIND:&str="vpn-network-toolkit-settings";
const SOURCES:&str="vpn-network-toolkit-mrs-sources";
const ALGORITHM:&str="PBKDF2-HMAC-SHA256/AES-256-GCM";
const AAD:&[u8]=b"vpn-network-toolkit-settings/v1";
const ITERATIONS:u32=600_000;
const MAX:u64=8*1024*1024;
const NAMES:[&str;3]=["pia","surfshark","warp"];

fn key(password:&str,salt:&[u8])->Result<aead::LessSafeKey>{
    ensure!(!password.is_empty() && password.len()<=4096,"請輸入有效的備份密碼");
    let mut raw=Zeroizing::new([0u8;32]);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256,NonZeroU32::new(ITERATIONS).unwrap(),salt,password.as_bytes(),&mut raw[..]);
    Ok(aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM,&raw[..]).map_err(|_|anyhow::anyhow!("Invalid encryption key"))?))
}
fn seal(value:&Value,password:&str)->Result<Value>{
    let random=SystemRandom::new();
    let mut salt=[0u8;16];let mut nonce=[0u8;12];
    random.fill(&mut salt).map_err(|_|anyhow::anyhow!("Cannot obtain random salt"))?;
    random.fill(&mut nonce).map_err(|_|anyhow::anyhow!("Cannot obtain random nonce"))?;
    let key=key(password,&salt)?;
    let mut bytes=Zeroizing::new(serde_json::to_vec(value)?);
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce),aead::Aad::from(AAD),&mut *bytes)
        .map_err(|_|anyhow::anyhow!("Backup encryption failed"))?;
    Ok(json!({"kind":KIND,"schema_version":1,"encryption":ALGORITHM,"iterations":ITERATIONS,
        "salt":STANDARD.encode(salt),"nonce":STANDARD.encode(nonce),"ciphertext":STANDARD.encode(&bytes[..])}))
}
fn check(value:&Value,kind:&str)->Result<()>{
    ensure!(value["kind"]==kind && value["schema_version"]==1,"不支援的備份格式或版本");
    Ok(())
}
fn open(value:SensitiveJson,password:&str)->Result<SensitiveJson>{
    check(&value,KIND)?;
    if value.get("encryption").is_none(){return Ok(value);}
    ensure!(value["encryption"]==ALGORITHM && value["iterations"]==ITERATIONS,"不支援的備份加密參數");
    let decode=|k:&str|->Result<Vec<u8>>{Ok(STANDARD.decode(value[k].as_str().context("Invalid encrypted backup")?)?)};
    let salt=decode("salt")?;let nonce:[u8;12]=decode("nonce")?.try_into().map_err(|_|anyhow::anyhow!("Invalid backup nonce"))?;
    ensure!(salt.len()==16,"Invalid backup salt");
    let mut raw=Zeroizing::new(decode("ciphertext")?);
    let plain=key(password,&salt)?.open_in_place(aead::Nonce::assume_unique_for_key(nonce),aead::Aad::from(AAD),&mut raw[..])
        .map_err(|_|anyhow::anyhow!("備份密碼錯誤或檔案已損毀"))?;
    let result=SensitiveJson::new(serde_json::from_slice(plain)?);
    check(&result,KIND)?;
    Ok(result)
}
fn read(path:&Path)->Result<SensitiveJson>{
    let mut bytes=Zeroizing::new(Vec::new());
    fs::File::open(path)?.take(MAX+1).read_to_end(&mut bytes)?;
    ensure!((bytes.len() as u64)<=MAX,"備份檔案過大");
    Ok(SensitiveJson::new(serde_json::from_slice(&bytes).context("Invalid JSON backup")?))
}
pub(crate) fn write(path:&Path,value:&Value)->Result<()>{
    for internal in [settings::profile_path()?,settings::settings_path()?] {
        ensure!(path!=internal && !(path.exists() && internal.exists() && dunce::canonicalize(path)?==dunce::canonicalize(internal)?),"不能覆寫 Toolkit 內部設定檔");
    }
    let bytes=Zeroizing::new(serde_json::to_vec_pretty(value)?);
    ensure!((bytes.len() as u64)<=MAX,"備份檔案過大");
    source::atomic_write(path,&bytes)
}
fn copy_fields(object:&Map<String,Value>,strings:&[&str],booleans:&[&str])->Result<Map<String,Value>>{
    let mut result=Map::new();
    for &k in strings {if let Some(v)=object.get(k){ensure!(v.as_str().is_some_and(|s|s.len()<=16384&&!s.contains('\0')),"Invalid string setting: {k}");result.insert(k.into(),v.clone());}}
    for &k in booleans {if let Some(v)=object.get(k){ensure!(v.is_boolean(),"Invalid boolean setting: {k}");result.insert(k.into(),v.clone());}}
    Ok(result)
}
fn portable_profile(profile:&Map<String,Value>)->Result<Map<String,Value>>{
    let mut p=copy_fields(profile,&["directory","mihomo","controller_url"],&["notify_controller","notify_warp_controller"])?;
    p.insert("notify_controller".into(),json!(settings::notify_mrs(profile)));
    p.insert("notify_warp_controller".into(),json!(settings::notify_warp(profile)));
    let hours=profile.get("hours").and_then(Value::as_u64).filter(|n|(1..=744).contains(n)).context("Invalid MRS hours")?;
    p.insert("hours".into(),json!(hours));
    p.insert("sources".into(),json!(crate::source_auth::portable(profile.get("sources").context("Missing sources")?)?));
    let url=controller::normalize_url(p.get("controller_url").and_then(Value::as_str).unwrap_or(controller::DEFAULT_URL))?;
    p.insert("controller_url".into(),json!(url));
    Ok(p)
}
fn portable_settings(config:&Map<String,Value>)->Result<Map<String,Value>>{
    let mut result=copy_fields(config,&["provider","theme"],&["auto_check_update","auto_update_scheduler"])?;
    if let Some(theme)=result.get("theme"){ensure!(theme.as_str().is_some_and(settings::valid_theme),"Invalid theme");}
    if let Some(name)=result.get("provider"){ensure!(name.as_str().is_some_and(|s|NAMES.contains(&s)),"Unknown provider");}
    let mut providers=Map::new();
    if let Some(all)=config.get("providers") {
        let all=all.as_object().context("Invalid providers")?;
        for name in NAMES {
            if let Some(entry)=all.get(name) {
                let entry=entry.as_object().context("Invalid provider settings")?;
                let mut fields=copy_fields(entry,&["udp_zip","tcp_zip","out_dir"],&["openvpn","wireguard","single_file","exclude_streaming"])?;
                if name=="warp"&&entry.contains_key("warp_port"){
                    fields.insert("warp_port".into(),json!(settings::warp_port(config)?));
                }
                providers.insert(name.into(),Value::Object(fields));
            }
        }
    }
    result.insert("providers".into(),Value::Object(providers));
    if let Some(d)=config.get("doh") {
        let mut d=copy_fields(d.as_object().context("Invalid DoH settings")?,&["cert_root","host"],&[])?;
        if let Some(host)=d.get("host").and_then(Value::as_str){let host=doh::normalize_host(host)?;d.insert("host".into(),json!(host));}
        result.insert("doh".into(),Value::Object(d));
    }
    if let Some(w)=config.get("warp_network_schedule"){
        let poll=w["poll_minutes"].as_u64().filter(|v|*v<=1440).context("Invalid WARP network check interval")?;
        let out_dir=w["out_dir"].as_str().filter(|v|!v.trim().is_empty()).context("Invalid WARP network output directory")?;
        result.insert("warp_network_schedule".into(),json!({"out_dir":out_dir,"poll_minutes":poll}));
    }
    if let Some(w)=config.get("warp_schedule") {
        let mode=w["mode"].as_str().filter(|s|matches!(*s,"monthly"|"daily"|"interval")).context("Invalid WARP schedule mode")?;
        let time=w["time"].as_str().context("Invalid WARP schedule time")?;
        let b=time.as_bytes();
        ensure!(b.len()==5 && b[2]==b':' && b[..2].iter().all(u8::is_ascii_digit) && b[3..].iter().all(u8::is_ascii_digit) && time[..2].parse::<u8>().is_ok_and(|v|v<24) && time[3..].parse::<u8>().is_ok_and(|v|v<60),"Invalid WARP schedule time");
        let interval=w["interval"].as_u64().filter(|v|(1..=365).contains(v)).context("Invalid WARP schedule interval")?;
        result.insert("warp_schedule".into(),json!({"mode":mode,"time":time,"interval":interval}));
    }
    Ok(result)
}
pub fn export_settings(path:&Path,include_accounts:bool,include_controller:bool,include_source_credentials:bool,password:Option<&str>)->Result<()>{
    let profile=settings::load_profile(&settings::profile_path()?)?;
    let config=settings::load_settings()?;
    ensure!(!include_source_credentials || password.is_some(),"Source credentials require encrypted backup");
    let mut payload=SensitiveJson::new(json!({"kind":KIND,"schema_version":1,"profile":portable_profile(&profile)?,"settings":portable_settings(&config)?}));
    if let Some(snapshot)=crate::windows::uwp::cached_from(&config)? {
        payload["uwp_backup"]=snapshot;
    }
    if include_accounts {
        payload["accounts"]=Value::Object(Map::new());
        for name in ["pia","surfshark"] {
            if let Some(entry)=config.get("providers").and_then(|p|p.get(name)){
                if entry["remember_credentials"]==true {
                    let (user,pass)=settings::read_account(entry)?;
                    payload["accounts"][name]=json!({"username":user.as_str(),"password":pass.as_str()});
                }
            }
        }
    }
    if include_controller {
        let secret=credentials::unprotect_secret(profile.get("controller_secret_dpapi").and_then(Value::as_str).unwrap_or(""))?;
        payload["controller_secret"]=json!(secret.as_str());
    }
    if include_source_credentials{
        payload["source_credentials"]=crate::source_auth::export_credentials(profile.get("sources").context("Missing sources")?)?;
    }
    match password {Some(p)=>write(path,&seal(&payload,p)?),None=>write(path,&payload)}
}
pub fn encrypted(path:&Path)->Result<bool>{let v=read(path)?;check(&v,KIND)?;Ok(v.get("encryption").is_some())}
/// Return whether this backup actually supplied a UWP snapshot, not whether a prior cache exists.
pub fn import_settings(path:&Path,password:&str)->Result<bool>{
    let envelope=read(path)?;
    let was_encrypted=envelope.get("encryption").is_some();
    let payload=open(envelope,password)?;
    ensure!(was_encrypted || payload.get("source_credentials").is_none(),"Source credentials require encrypted backup");
    ensure!(payload.get("encryption").is_none(),"Nested encrypted backup");
    let raw_profile=payload["profile"].as_object().context("Missing MRS profile")?;
    let mut safe_profile=raw_profile.clone();
    let source_rows=raw_profile.get("sources").context("Missing sources")?;
    safe_profile.insert("sources".into(),json!(source::default_definitions()?));
    let mut p=portable_profile(&safe_profile)?;
    let mut config=portable_settings(payload["settings"].as_object().context("Missing settings")?)?;
    let profile_path=settings::profile_path()?;
    let config_path=settings::settings_path()?;
    let old_profile=settings::load_profile(&profile_path)?;
    p.insert("sources".into(),json!(crate::source_auth::restore(source_rows,old_profile.get("sources"),payload.get("source_credentials"))?));
    let old_config=settings::load_settings()?;
    if !config.contains_key("theme"){config.insert("theme".into(),json!(settings::theme(&old_config)));}
    if !config.contains_key("auto_check_update"){config.insert("auto_check_update".into(),json!(crate::update::auto_check(&old_config)));}
    if !config.contains_key("auto_update_scheduler"){config.insert("auto_update_scheduler".into(),json!(crate::update::auto_update_scheduler(&old_config)));}
    // Older backups do not specify a WARP port; preserve a local selection.
    if config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("warp_port")).is_none(){
        if old_config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("warp_port")).is_some(){
            settings::provider_entry(&mut config,"warp")?.insert("warp_port".into(),json!(settings::warp_port(&old_config)?));
        }
    }
    let imported_uwp=merge_uwp_snapshot(&mut config,&old_config,payload.get("uwp_backup"))?;
    // Never import machine-specific takeover consent. Preserve only existing consent for the same directory.
    if p.get("directory")==old_profile.get("directory") {
        if let Some(v)=old_profile.get("takeover_root"){p.insert("takeover_root".into(),v.clone());}
    }
    if let Some(secret)=payload.get("controller_secret"){
        p.insert("controller_secret_dpapi".into(),json!(credentials::protect_secret(secret.as_str().context("Invalid Controller Secret")?)?));
    }else if let Some(v)=old_profile.get("controller_secret_dpapi"){
        let endpoint=|profile:&Map<String,Value>|controller::normalize_url(
            profile.get("controller_url").and_then(Value::as_str).unwrap_or(controller::DEFAULT_URL)
        );
        if endpoint(&p).ok().zip(endpoint(&old_profile).ok()).is_some_and(|(new,old)|new==old){
            p.insert("controller_secret_dpapi".into(),v.clone());
        }
    }
    let accounts=payload.get("accounts").map(|v|v.as_object().context("Invalid accounts")).transpose()?;
    if let Some(a)=accounts{ensure!(a.keys().all(|k|matches!(k.as_str(),"pia"|"surfshark")),"Unknown account provider");}
    for name in ["pia","surfshark"]{
        let entry=settings::provider_entry(&mut config,name)?;
        if let Some(account)=accounts.and_then(|a|a.get(name)){
            let user=account["username"].as_str().context("Invalid username")?;
            let pass=account["password"].as_str().context("Invalid password")?;
            settings::set_account(entry,true,user,pass)?;
        }else if let Some(old)=old_config.get("providers").and_then(|p|p.get(name)){
            for k in ["remember_credentials","username_dpapi","password_dpapi"]{if let Some(v)=old.get(k){entry.insert(k.into(),v.clone());}}
        }
    }
    // Validate and encrypt every field before touching either local file. The
    // scheduler reads the profile only; publish it last and roll back settings on failure.
    let old_raw=match fs::read(&config_path){Ok(raw)=>Some(raw),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,Err(e)=>return Err(e.into())};
    settings::write_json(&config_path,&config)?;
    if let Err(error)=settings::write_json(&profile_path,&p){
        let rollback=match old_raw {Some(raw)=>source::atomic_write(&config_path,&raw),None=>fs::remove_file(&config_path).map_err(Into::into)};
        rollback.context("設定匯入失敗，且無法回復原設定")?;
        return Err(error);
    }
    Ok(imported_uwp)
}
/// Missing optional UWP field (including old schema-1 settings backups)
/// preserves the previous cache. Importing never calls native restore APIs.
fn merge_uwp_snapshot(config:&mut Map<String,Value>,old:&Map<String,Value>,snapshot:Option<&Value>)->Result<bool>{
    if let Some(value)=snapshot {
        crate::windows::uwp::put_cached(config,value)?;
        return Ok(true);
    }
    if let Some(value)=old.get("uwp_backup"){
        crate::windows::uwp::put_cached(config,value)?;
    }
    Ok(false)
}
pub fn export_sources(path:&Path,sources:&Value)->Result<()>{
    write(path,&json!({"kind":SOURCES,"schema_version":1,"sources":crate::source_auth::portable(sources)?}))
}
pub fn import_sources(path:&Path)->Result<Vec<Map<String,Value>>>{
    let value=read(path)?;
    if value.is_array(){return source::profile_definitions(&value);}
    check(&value,SOURCES)?;
    source::profile_definitions(&value["sources"])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn optional_uwp_snapshot_roundtrip_and_legacy_preservation()->Result<()>{
        let old_snapshot=json!({"Type":"UWP-LoopbackExemptions","Schema":2,"ExportedAt":"2026-12-11T00:00:00Z","UnresolvedCount":0,
            "Exemptions":[{"AppContainerName":"app","PackageFamilyName":"family"}]});
        let mut old=Map::new();crate::windows::uwp::put_cached(&mut old,&old_snapshot)?;
        let mut target=Map::new();assert!(!merge_uwp_snapshot(&mut target,&old,None)?);
        assert_eq!(target,old);
        let new_snapshot=json!({"Type":"UWP-LoopbackExemptions","Schema":2,"ExportedAt":"2026-12-11T01:00:00Z","UnresolvedCount":0,"Exemptions":[]});
        assert!(merge_uwp_snapshot(&mut target,&old,Some(&new_snapshot))?);
        assert_eq!(crate::windows::uwp::cached_from(&target)?.unwrap()["Exemptions"],json!([]));
        let payload=json!({"kind":KIND,"schema_version":1,"uwp_backup":crate::windows::uwp::cached_from(&target)?});
        assert_eq!(&*open(SensitiveJson::new(seal(&payload,"test")?),"test")?,&payload);
        let before=target.clone();
        assert!(merge_uwp_snapshot(&mut target,&old,Some(&json!({}))).is_err());
        assert_eq!(target,before);
        let complete=json!({"Type":"UWP-LoopbackExemptions","Schema":3,"ExportedAt":"2026-12-11T01:00:00Z","UnresolvedCount":1,
            "Exemptions":[{"ObservedSID":"S-1-15-2-123","ObservationOnly":true}]});
        assert!(merge_uwp_snapshot(&mut target,&old,Some(&complete))?);
        let saved=crate::windows::uwp::cached_from(&target)?.unwrap();
        assert_eq!(saved["Exemptions"][0]["ObservedSID"],"S-1-15-2-123");
        assert_eq!(saved["Exemptions"][0]["ObservationOnly"],true);
        let before=target.clone();
        let mut invalid=complete;invalid["UnresolvedCount"]=json!(0);
        assert!(merge_uwp_snapshot(&mut target,&old,Some(&invalid)).is_err());
        assert_eq!(target,before);
        Ok(())
    }
    #[test]
    fn portable_update_preferences_are_independent_and_validated()->Result<()>{
        let config=serde_json::from_value(json!({"auto_check_update":false,"auto_update_scheduler":true}))?;
        let out=portable_settings(&config)?;
        assert_eq!(out["auto_check_update"],false);
        assert_eq!(out["auto_update_scheduler"],true);
        let invalid=serde_json::from_value(json!({"auto_update_scheduler":"true"}))?;
        assert!(portable_settings(&invalid).is_err());
        Ok(())
    }
    #[test]
    fn portable_warp_port_keeps_only_approved_values()->Result<()>{
        let config=serde_json::from_value(json!({"providers":{"warp":{"warp_port":4500},"pia":{"warp_port":53}}}))?;
        let out=portable_settings(&config)?;
        assert_eq!(out["providers"]["warp"]["warp_port"],4500);
        assert!(out["providers"]["pia"].get("warp_port").is_none());
        let invalid=serde_json::from_value(json!({"providers":{"warp":{"warp_port":53}}}))?;
        assert!(portable_settings(&invalid).is_err());
        Ok(())
    }
    #[test]
    fn portable_theme_is_validated()->Result<()>{
        let mut config=Map::new();
        assert_eq!(settings::theme(&config),"system");
        for mode in ["system","light","dark"]{
            config.insert("theme".into(),json!(mode));
            assert_eq!(portable_settings(&config)?["theme"],mode);
        }
        config.insert("theme".into(),json!("invalid"));
        assert!(portable_settings(&config).is_err());
        Ok(())
    }
    #[test]
    fn authenticated_portable_backup()->Result<()>{
        let value=json!({"kind":KIND,"schema_version":1,"accounts":{"pia":{"username":"測試","password":"secret"}}});
        let encrypted=seal(&value,"password")?;
        assert!(!encrypted.to_string().contains("secret"));
        assert_eq!(&*open(SensitiveJson::new(encrypted.clone()),"password")?,&value);
        assert!(open(SensitiveJson::new(encrypted.clone()),"wrong").is_err());
        let mut bad=encrypted;
        let mut data=STANDARD.decode(bad["ciphertext"].as_str().unwrap())?;data[0]^=1;
        bad["ciphertext"]=json!(STANDARD.encode(data));
        assert!(open(SensitiveJson::new(bad),"password").is_err());
        Ok(())
    }
    #[test]
    fn portable_fields_exclude_secrets_and_consent()->Result<()>{
        let mut p=settings::default_profile()?;
        p.insert("controller_secret_dpapi".into(),json!("cipher"));
        p.insert("takeover_root".into(),json!("path"));
        let p=portable_profile(&p)?;
        assert!(!p.contains_key("controller_secret_dpapi")&&!p.contains_key("takeover_root"));
        let config=serde_json::from_value(json!({"providers":{"pia":{"username":"plain","password_dpapi":"cipher","remember_credentials":true,"safe_paths":true,"openvpn":true}}}))?;
        let result=portable_settings(&config)?;
        assert_eq!(result["providers"]["pia"],json!({"openvpn":true}));
        Ok(())
    }
}
