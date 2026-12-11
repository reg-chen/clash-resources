//! Provider GUI adapter: one settings contract and one scoped log sink.
use super::{blocking,Reply};
use anyhow::{ensure,Context,Result};
use serde::Deserialize;
use serde_json::{json,Value};
use std::{path::{Path,PathBuf},time::Duration};
use tauri::{AppHandle,Emitter};
use vpn_network_toolkit_core::{providers::{pia,surfshark,warp},settings,windows::safe_paths,logging::{Sink,Capture,LogKind}};
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub(super) struct ProviderForm{
    provider:String,openvpn:bool,wireguard:bool,udp_zip:PathBuf,tcp_zip:PathBuf,out_dir:PathBuf,
    username:String,password:String,single_file:bool,exclude_streaming:bool,safe_paths:bool,
    #[serde(default)] remember_credentials:bool,
}
struct EventLog(AppHandle);
impl Sink for EventLog{
    fn emit(&mut self,s:&str)->Result<()>{let _=self.0.emit("toolkit-log",json!({"scope":"provider","message":s}));Ok(())}
}
fn zip(path:&Path)->bool{path.is_file()&&path.extension().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("zip"))}
fn persist(form:&ProviderForm,username:&str,password:&str)->Result<()>{
    let mut config=settings::load_settings()?;
    config.insert("provider".into(),json!(form.provider));
    let providers=config.entry("providers").or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
    let entry=providers.entry(&form.provider).or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
    entry.extend(serde_json::from_value::<serde_json::Map<String,Value>>(json!({
        "udp_zip":form.udp_zip,"tcp_zip":form.tcp_zip,"out_dir":form.out_dir,
        "openvpn":form.openvpn,"wireguard":form.wireguard,"single_file":form.single_file,
        "exclude_streaming":form.exclude_streaming
    }))?);
    // Never persist plaintext credentials or consent to modify HKLM.
    entry.remove("safe_paths");
    settings::set_account(entry,form.provider!="warp"&&form.remember_credentials,username,password)?;
    settings::save_settings(&config)
}
#[tauri::command]
pub(super) async fn save_provider(mut form:ProviderForm)->Reply<()>{
    blocking(move||{
        let user=Zeroizing::new(std::mem::take(&mut form.username));
        let pass=Zeroizing::new(std::mem::take(&mut form.password));
        ensure!(matches!(form.provider.as_str(),"pia"|"surfshark"|"warp"),"未知 VPN 供應商");
        persist(&form,&user,&pass)
    }).await
}
#[tauri::command]
pub(super) async fn forget_account(provider:String)->Reply<()>{
    blocking(move||{
        ensure!(matches!(provider.as_str(),"pia"|"surfshark"),"Unknown account provider");
        let mut config=settings::load_settings()?;
        settings::set_account(settings::provider_entry(&mut config,&provider)?,false,"","")?;
        settings::save_settings(&config)
    }).await
}
#[tauri::command]
pub(super) async fn load_accounts()->Reply<Value>{
    blocking(||{
        let config=settings::load_settings()?;
        let mut accounts=serde_json::Map::new();
        for name in ["pia","surfshark"]{
            if let Some(entry)=config.get("providers").and_then(|p|p.get(name)){
                let account=match settings::read_account(entry){
                    Ok((user,pass))=>json!({"username":user.as_str(),"password":pass.as_str()}),
                    Err(_)=>json!({"warning":"已儲存帳密無法解密，請重新輸入。"})
                };
                accounts.insert(name.into(),account);
            }
        }
        Ok(Value::Object(accounts))
    }).await
}
#[tauri::command]
pub(super) async fn generate_provider(app:AppHandle,mut form:ProviderForm)->Reply<Value>{
    blocking(move||{
        let password=Zeroizing::new(std::mem::take(&mut form.password));
        let username=Zeroizing::new(std::mem::take(&mut form.username));
        ensure!(matches!(form.provider.as_str(),"pia"|"surfshark"|"warp"),"未知 VPN 供應商");
        ensure!(!form.out_dir.as_os_str().is_empty(),"請選擇輸出目錄");
        if form.provider=="warp"{form.openvpn=false;form.wireguard=true;}
        if form.provider=="surfshark"{form.wireguard=false;}
        ensure!(form.openvpn||form.wireguard,"請至少選擇一個支援的協定");
        if form.openvpn{
            ensure!(zip(&form.udp_zip),"請選擇有效的 OpenVPN ZIP");
            if form.provider=="pia"{ensure!(zip(&form.tcp_zip),"請選擇有效的 OpenVPN TCP ZIP");}
        }
        if form.provider=="pia"&&form.wireguard||form.provider=="surfshark"&&form.openvpn{
            ensure!(!username.trim().is_empty()&&!password.is_empty(),"請輸入 VPN 帳號與密碼");
        }
        persist(&form,&username,&password)?;
        let mut log=EventLog(app.clone());
        let mut pending=Vec::new();
        let mut warnings=Vec::new();
        match form.provider.as_str(){
            "pia"=>{
                if form.openvpn{pia::openvpn::generate(&form.udp_zip,&form.tcp_zip,username.trim(),&password,&form.out_dir,form.single_file,form.exclude_streaming,None,&mut log)?;}
                if form.wireguard{
                    let result=pia::wireguard::generate(username.trim(),&password,&form.out_dir,form.single_file,form.exclude_streaming,Duration::from_secs(15),None,&mut log)?;
                    if result.failed>0{warnings.push(format!("{} 個 WireGuard endpoint 失敗",result.failed));}
                }
            }
            "surfshark"=>{surfshark::openvpn::generate(&form.udp_zip,username.trim(),&password,&form.out_dir,form.single_file,form.exclude_streaming,None,&mut log)?;}
            "warp"=>{
                let mut capture=Capture::open(LogKind::Warp,None,true,|s|{let _=app.emit("toolkit-log",json!({"scope":"warp","message":s}));})?;
                capture.emit("===== WARP manual run =====")?;
                if let warp::WarpOutcome::Pending(_,names)=warp::generate_warp(&form.out_dir,Duration::from_secs(15),&mut capture)?{pending=names;}
            }
            _=>unreachable!()
        }
        if form.safe_paths{
            let updated=safe_paths::provider_directory(&form.out_dir).and_then(|p|safe_paths::ensure_machine(p.to_str().context("Invalid path encoding")?));
            match updated{
                Ok(changed)=>log.emit(if changed{"SAFE_PATHS 已加入；需重啟核心"}else{"SAFE_PATHS 已包含 providers"})?,
                Err(e)=>warnings.push(format!("SAFE_PATHS 未更新：{e}"))
            }
        }
        Ok(json!({"root":form.out_dir,"pending":pending,"warnings":warnings}))
    }).await
}
