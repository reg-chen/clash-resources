//! Provider GUI adapter: one settings contract and one scoped log sink.
use super::{blocking,owner,Reply};
use anyhow::{ensure,Context,Result};
use serde::Deserialize;
use serde_json::{json,Value};
use std::{path::{Path,PathBuf},time::Duration};
use tauri::{AppHandle,Emitter,WebviewWindow};
use vpn_network_toolkit_core::{providers::{pia,surfshark,warp},settings,windows::safe_paths,logging::{Sink,Capture,LogKind}};
use zeroize::Zeroizing;
use vpn_network_toolkit_core::presentation::credential_flows::{self,CredentialDialog};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderForm{
    provider:String,openvpn:bool,wireguard:bool,udp_zip:PathBuf,tcp_zip:PathBuf,out_dir:PathBuf,
    single_file:bool,exclude_streaming:bool,safe_paths:bool,
    #[serde(default)]
    warp_port:warp::WarpPort,
}
struct EventLog(AppHandle);
impl Sink for EventLog{
    fn emit(&mut self,s:&str)->Result<()>{let _=self.0.emit("toolkit-log",json!({"scope":"provider","message":s}));Ok(())}
}
fn zip(path:&Path)->bool{path.is_file()&&path.extension().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("zip"))}
fn persist(form:&ProviderForm)->Result<()>{
    let mut config=settings::load_settings()?;
    config.insert("provider".into(),json!(form.provider));
    let providers=config.entry("providers").or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
    let entry=providers.entry(&form.provider).or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
    entry.extend(serde_json::from_value::<serde_json::Map<String,Value>>(json!({
        "udp_zip":form.udp_zip,"tcp_zip":form.tcp_zip,"out_dir":form.out_dir,
        "openvpn":form.openvpn,"wireguard":form.wireguard,"single_file":form.single_file,
        "exclude_streaming":form.exclude_streaming
    }))?);
    if form.provider=="warp"{entry.insert("warp_port".into(),json!(form.warp_port));}
    // Never persist plaintext credentials or consent to modify HKLM.
    entry.remove("safe_paths");
    settings::save_settings(&config)
}
#[tauri::command]
pub(super) async fn save_provider(form:ProviderForm)->Reply<()>{
    blocking(move||{
        ensure!(matches!(form.provider.as_str(),"pia"|"surfshark"|"warp"),"未知 VPN 供應商");
        persist(&form)
    }).await
}
#[tauri::command]
pub(super) async fn edit_account(window:WebviewWindow,provider:String,remember:bool)->Reply<bool>{
    let owner=owner(&window)?;
    blocking(move||credential_flows::edit_account(&owner,&provider,remember)).await
}
#[tauri::command]
pub(super) async fn forget_account(window:WebviewWindow,provider:String)->Reply<bool>{
    let owner=owner(&window)?;
    blocking(move||credential_flows::forget_account(&owner,&provider)).await
}
#[tauri::command]
pub(super) async fn account_status()->Reply<Value>{blocking(credential_flows::account_status).await}
#[tauri::command]
pub(super) async fn generate_provider(window:WebviewWindow,app:AppHandle,mut form:ProviderForm)->Reply<Option<Value>>{
    let owner=owner(&window)?;
    blocking(move||{
        ensure!(matches!(form.provider.as_str(),"pia"|"surfshark"|"warp"),"未知 VPN 供應商");
        ensure!(!form.out_dir.as_os_str().is_empty(),"請選擇輸出目錄");
        if form.provider=="warp"{form.openvpn=false;form.wireguard=true;}
        if form.provider=="surfshark"{form.wireguard=false;}
        ensure!(form.openvpn||form.wireguard,"請至少選擇一個支援的協定");
        if form.openvpn{
            ensure!(zip(&form.udp_zip),"請選擇有效的 OpenVPN ZIP");
            if form.provider=="pia"{ensure!(zip(&form.tcp_zip),"請選擇有效的 OpenVPN TCP ZIP");}
        }
        let (username,password)=if form.provider=="warp"{
            (Zeroizing::new(String::new()),Zeroizing::new(String::new()))
        }else{credential_flows::account(&form.provider)?};
        if form.provider=="pia"&&form.wireguard||form.provider=="surfshark"&&form.openvpn{
            ensure!(!username.trim().is_empty()&&!password.is_empty(),"請先用獨立憑證視窗設定 VPN 帳密");
        }
        if form.provider!="warp"&&!password.is_empty(){
            ensure!(form.out_dir.is_absolute(),"請指定絕對輸出目錄");
            let prompt=format!("將使用已設定的帳密產生設定檔。輸出檔可能包含帳密或金鑰。

輸出：{}",form.out_dir.display());
            if !owner.confirm("確認 VPN 設定輸出",&prompt)?{return Ok(None);}
        }
        persist(&form)?;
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
                if let warp::WarpOutcome::Pending(_,names)=warp::generate_warp(&form.out_dir,Duration::from_secs(15),form.warp_port,&mut capture)?{pending=names;}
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
        Ok(Some(json!({"root":form.out_dir,"pending":pending,"warnings":warnings})))
    }).await
}
