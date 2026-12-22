//! Credential operations owned by the native host, not the renderer.
use anyhow::{ensure,Result};
use serde_json::{json,Map,Value};
use std::{collections::BTreeMap,path::Path,sync::Mutex};
use zeroize::Zeroizing;
use crate::{controller,settings,settings_backup,source_auth,windows::dialogs};

/// Rendering-independent, write-only credential and confirmation interface.
pub struct Field {
    pub label: &'static str,
    pub secret: bool,
}
impl Field {
    pub const fn entry(label: &'static str) -> Self { Self { label, secret: false } }
    pub const fn secret(label: &'static str) -> Self { Self { label, secret: true } }
}
pub trait CredentialDialog {
    fn prompt(&self, title: &str, message: &str, fields: &[Field]) -> Result<Option<Vec<Zeroizing<String>>>>;
    fn confirm(&self, title: &str, message: &str) -> Result<bool> {
        Ok(self.prompt(title, message, &[])?.is_some())
    }
    fn read_secret(&self, title: &str, message: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.prompt(title, message, &[Field::secret("憑證")])?.and_then(|mut values| values.pop()))
    }
}

type Account=(Zeroizing<String>,Zeroizing<String>);
static ACCOUNTS:Mutex<BTreeMap<String,Account>>=Mutex::new(BTreeMap::new());
type SourceId=(String,String,String);
static SOURCE_DRAFTS:Mutex<BTreeMap<SourceId,Value>>=Mutex::new(BTreeMap::new());
fn lock<T>(value:&Mutex<T>)->Result<std::sync::MutexGuard<'_,T>>{
    value.lock().map_err(|_|anyhow::anyhow!("憑證狀態鎖定失敗"))
}
fn vpn_name(provider:&str)->Result<&'static str>{
    match provider{"pia"=>Ok("Private Internet Access"),"surfshark"=>Ok("Surfshark"),_=>anyhow::bail!("無效 VPN 供應商")}
}
pub fn edit_account(dialog:&impl CredentialDialog,provider:&str,remember:bool)->Result<bool>{
    let name=vpn_name(provider)?;
    let text=format!("設定 {name} 帳號及密碼。{}",if remember{"將以 Windows DPAPI 儲存。"}else{"只在本次執行期間保留。"});
    let Some(mut values)=dialog.prompt("VPN 帳密",&text,&[Field::entry("帳號"),Field::secret("密碼")])? else{return Ok(false);};
    let pass=values.pop().unwrap();
    let user=values.pop().unwrap();
    ensure!(!user.trim().is_empty()&&!pass.is_empty(),"請輸入非空白的 VPN 帳密");
    let mut config=settings::load_settings()?;
    settings::set_account(settings::provider_entry(&mut config,provider)?,remember,user.trim(),&pass)?;
    settings::save_settings(&config)?;
    let mut cache=lock(&ACCOUNTS)?;
    if remember{cache.remove(provider);}else{cache.insert(provider.into(),(user,pass));}
    Ok(true)
}
pub fn forget_account(dialog:&impl CredentialDialog,provider:&str)->Result<bool>{
    let name=vpn_name(provider)?;
    if !dialog.confirm("清除 VPN 帳密",&format!("清除 {name} 的本機與本次執行帳密？"))?{return Ok(false);}
    let mut config=settings::load_settings()?;
    settings::set_account(settings::provider_entry(&mut config,provider)?,false,"","")?;
    settings::save_settings(&config)?;
    lock(&ACCOUNTS)?.remove(provider);
    Ok(true)
}
pub fn account(provider:&str)->Result<Account>{
    vpn_name(provider)?;
    if let Some((user,pass))=lock(&ACCOUNTS)?.get(provider){
        return Ok((Zeroizing::new(user.to_string()),Zeroizing::new(pass.to_string())));
    }
    let config=settings::load_settings()?;
    settings::read_account(config.get("providers").and_then(|p|p.get(provider)).unwrap_or(&Value::Null))
}
pub fn account_status()->Result<Value>{
    let config=settings::load_settings()?;
    let cache=lock(&ACCOUNTS)?;
    Ok(Value::Object(["pia","surfshark"].into_iter().map(|p|{
        let saved=config.get("providers").and_then(|v|v.get(p)).is_some_and(|e|
            e["remember_credentials"]==true&&e["password_dpapi"].as_str().is_some_and(|s|!s.is_empty()));
        (p.into(),json!({"saved":saved,"session":cache.contains_key(p)}))
    }).collect()))
}
fn controller_url(profile:&Map<String,Value>)->&str{
    profile.get("controller_url").and_then(Value::as_str).unwrap_or(controller::DEFAULT_URL)
}
fn has_secret(profile:&Map<String,Value>)->bool{
    profile.get("controller_secret_dpapi").and_then(Value::as_str).is_some_and(|s|!s.is_empty())
}
pub fn controller_state()->Result<Value>{
    let p=settings::load_profile(&settings::profile_path()?)?;
    Ok(json!({"mrs":settings::notify_mrs(&p),"warp":settings::notify_warp(&p),"url":controller_url(&p),"secret_configured":has_secret(&p)}))
}
pub fn save_controller(dialog:&impl CredentialDialog,mrs:bool,warp:bool,url:&str,action:&str)->Result<bool>{
    let path=settings::profile_path()?;
    let mut p=settings::load_profile(&path)?;
    let url=controller::normalize_url(url)?;
    match action{
        "keep"=>ensure!(!has_secret(&p)||controller::normalize_url(controller_url(&p))?==url,"Controller URL 已變更，請替換或清除原有 Secret。"),
        "replace"=>{
            let Some(secret)=dialog.read_secret("替換 Controller Secret",&format!("將 Secret 綁定至 {url}"))? else{return Ok(false);};
            ensure!(!secret.is_empty(),"請輸入 Secret；若要移除請選清除。");
            settings::save_controller_settings(&path,mrs,warp,&url,&secret)?;
            return Ok(true);
        }
        "clear"=>{
            if !dialog.confirm("清除 Controller Secret","清除已儲存的 Controller Secret？")?{return Ok(false);}
            p.remove("controller_secret_dpapi");
        }
        _=>anyhow::bail!("無效的 Secret 操作"),
    }
    p.insert("notify_controller".into(),json!(mrs));
    p.insert("notify_warp_controller".into(),json!(warp));
    p.insert("controller_url".into(),json!(url));
    settings::write_json(&path,&p)?;
    Ok(true)
}

fn source_id(row:&Map<String,Value>)->Option<SourceId>{
    let field=|key|row.get(key).and_then(Value::as_str).map(str::to_owned);
    Some((field("name")?,field("source")?,field("auth_mode")?))
}
fn redact_source(mut row:Map<String,Value>)->Map<String,Value>{
    let configured=row.remove("auth_dpapi").is_some();
    row.remove("auth_configured");
    if row.contains_key("auth_mode"){row.insert("auth_configured".into(),json!(configured));}
    row
}
pub fn source_views(rows:Vec<Map<String,Value>>)->Vec<Map<String,Value>>{
    rows.into_iter().map(redact_source).collect()
}
pub fn resolve_sources(rows:&[Map<String,Value>],saved:Option<&Value>)->Result<Vec<Map<String,Value>>>{
    let saved=saved.map(crate::mrs::source::profile_definitions).transpose()?.unwrap_or_default();
    let drafts=lock(&SOURCE_DRAFTS)?;
    let rows:Vec<_>=rows.iter().cloned().map(|mut row|{
        row.remove("auth_dpapi");
        row.remove("auth_configured");
        if let Some(id)=source_id(&row){
            let cipher=drafts.get(&id).or_else(||saved.iter().find(|item|source_id(item).as_ref()==Some(&id)).and_then(|item|item.get("auth_dpapi")));
            if let Some(cipher)=cipher{row.insert("auth_dpapi".into(),cipher.clone());}
            else{row.insert("enabled".into(),Value::Bool(false));}
        }
        row
    }).collect();
    crate::mrs::source::profile_definitions(&json!(rows))
}
pub fn edit_source(dialog:&impl CredentialDialog,entry:Map<String,Value>,mode:&str,replace:bool)->Result<Option<Map<String,Value>>>{
    let source=entry.get("source").and_then(Value::as_str).unwrap_or_default();
    let url=reqwest::Url::parse(source).map_err(|_|anyhow::anyhow!("無效來源 URL"))?;
    ensure!(url.query().is_none(),"含私人參數的 URL 請用「私有下載 URL」獨立憑證視窗輸入");
    let saved=settings::load_profile(&settings::profile_path()?)?;
    let enabled=entry.get("enabled").cloned().unwrap_or(Value::Bool(true));
    let mut row=entry;
    if mode=="none"{row.remove("auth_mode");}
    else{
        row.insert("source_type".into(),json!("custom"));
        row.insert("distribution".into(),json!("local"));
        row.insert("auth_mode".into(),json!(mode));
    }
    let mut resolved=resolve_sources(&[row],saved.get("sources"))?.pop().unwrap();
    if mode=="none"{return Ok(Some(redact_source(source_auth::edit(resolved,mode,"","")?)));}
    if !replace&&resolved.contains_key("auth_dpapi"){
        return Ok(Some(redact_source(source_auth::edit(resolved,mode,"","")?)));
    }
    let fields=match mode{
        "basic"=>vec![Field::entry("帳號"),Field::secret("密碼")],
        "header"=>vec![Field::entry("Header 名稱"),Field::secret("Header 值")],
        "query"=>vec![Field::entry("Query 參數名稱"),Field::secret("Token")],
        "bearer"=>vec![Field::secret("Bearer Token")],
        "url"=>vec![Field::secret("完整私有 HTTPS URL")],
        _=>anyhow::bail!("無效來源認證方式"),
    };
    let message=format!("憑證只會用於來源：{}",url.origin().ascii_serialization());
    let Some(mut values)=dialog.prompt("情報來源憑證",&message,&fields)? else{return Ok(None);};
    let value=values.pop().unwrap();
    let key=values.pop().unwrap_or_default();
    ensure!(!value.is_empty(),"請輸入憑證");
    // A newly configured row preserves the renderer's original enable choice;
    // the resolver only disables it when there is still no credential after saving.
    resolved.insert("enabled".into(),enabled);
    let updated=source_auth::edit(resolved,mode,&key,&value)?;
    let id=source_id(&updated).ok_or_else(||anyhow::anyhow!("無效來源識別"))?;
    let cipher=updated.get("auth_dpapi").cloned().ok_or_else(||anyhow::anyhow!("未產生來源憑證"))?;
    let mut drafts=lock(&SOURCE_DRAFTS)?;
    ensure!(drafts.len()<1024||drafts.contains_key(&id),"待儲存的來源憑證過多，請重新開啟工具");
    drafts.insert(id,cipher);
    Ok(Some(redact_source(updated)))
}
pub fn export_backup(dialog:&impl CredentialDialog,accounts:bool,controller:bool,sources:bool,encrypted:bool)->Result<bool>{
    ensure!(!sources||encrypted,"情報來源憑證僅能匯出至加密備份");
    let Some(path)=dialogs::pick("json-save","toolkit-settings.json")? else{return Ok(false);};
    let password=if encrypted{
        let mut fields=match dialog.prompt("加密設定備份","請輸入並確認備份密碼。若有勾選帳密，憑證將一併寫入加密備份。",&[Field::secret("備份密碼"),Field::secret("確認密碼")])?{
            Some(values)=>values,None=>return Ok(false),
        };
        let confirm=fields.pop().unwrap();
        let password=fields.pop().unwrap();
        ensure!(!password.is_empty()&&password.as_str()==confirm.as_str(),"請輸入相同且非空白的備份密碼");
        Some(password)
    }else{
        if (accounts||controller)&&!dialog.confirm("明文匯出","匯出檔含可直接讀取的帳密／Secret。確定繼續？")?{return Ok(false);}
        None
    };
    settings_backup::export_settings(&path,accounts,controller,sources,password.as_ref().map(|p|p.as_str()))?;
    Ok(true)
}
pub fn import_backup(dialog:&impl CredentialDialog,path:&Path)->Result<Option<bool>>{
    if !dialog.confirm("匯入設定","將取代 Toolkit 的設定與來源。請只匯入信任的備份。")?{return Ok(None);}
    let password=if settings_backup::encrypted(path)?{
        let Some(secret)=dialog.read_secret("解密設定備份","請輸入備份密碼。")? else{return Ok(None);};
        secret
    }else{Zeroizing::new(String::new())};
    let imported=settings_backup::import_settings(path,&password)?;
    lock(&ACCOUNTS)?.clear();
    lock(&SOURCE_DRAFTS)?.clear();
    Ok(Some(imported))
}
pub fn clear_source_drafts()->Result<()>{
    lock(&SOURCE_DRAFTS)?.clear();
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    fn source(url:&str)->Map<String,Value>{
        json!({"name":"security-example","source":url,"format":"text","auth_mode":"bearer","source_type":"custom","distribution":"local","enabled":true}).as_object().unwrap().clone()
    }
    #[test]
    fn renderer_only_gets_source_credential_status(){
        let mut saved=source("https://example.test/feed");
        saved.insert("auth_dpapi".into(),json!("opaque"));
        let view=source_views(vec![saved]).pop().unwrap();
        assert_eq!(view.get("auth_configured"),Some(&Value::Bool(true)));
        assert!(!view.contains_key("auth_dpapi"));
    }
    #[test]
    fn renderer_cannot_supply_or_rebind_a_source_credential()->Result<()>{
        let mut saved=source("https://example.test/feed");
        saved.insert("auth_dpapi".into(),json!("native"));
        let saved=json!([saved]);
        let mut projected=source("https://example.test/feed");
        projected.insert("auth_dpapi".into(),json!("renderer"));
        projected.insert("auth_configured".into(),Value::Bool(true));
        let rows=resolve_sources(&[projected],Some(&saved))?;
        assert_eq!(rows[0].get("auth_dpapi"),Some(&json!("native")));
        assert!(!rows[0].contains_key("auth_configured"));
        let rows=resolve_sources(&[source("https://other.test/feed")],Some(&saved))?;
        assert!(!rows[0].contains_key("auth_dpapi"));
        assert_eq!(rows[0].get("enabled"),Some(&Value::Bool(false)));
        Ok(())
    }
}
