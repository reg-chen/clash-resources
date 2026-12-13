//! GUI adapter: the native core is independent of Tauri.
mod provider;
mod system;
mod appearance;
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use std::{path::PathBuf,sync::Mutex};
use tauri::{AppHandle,Emitter,Manager};
use vpn_network_toolkit_core::{mrs,scheduler,settings,credentials,windows::dialogs};
static MUTATION:Mutex<()>=Mutex::new(());
type Reply<T>=std::result::Result<T,String>;

async fn blocking<T:Send+'static>(work:impl FnOnce()->Result<T>+Send+'static)->Reply<T>{
    tauri::async_runtime::spawn_blocking(move||{
        let _guard=MUTATION.lock().map_err(|_|anyhow::anyhow!("Toolkit operation lock poisoned"))?;
        work()
    }).await.map_err(|e|e.to_string())?.map_err(|e|format!("{e:#}"))
}

#[derive(Clone,Deserialize,Serialize)]
struct MrsSettings{directory:String,mihomo:String,sources:Vec<Map<String,Value>>,hours:u32}
fn profile_with(form:&MrsSettings,confirmed_root:Option<&str>,build:bool)->Result<Map<String,Value>>{
    let mut profile=settings::load_profile(&settings::profile_path()?)?;
    profile.insert("directory".into(),json!(form.directory.trim()));
    profile.insert("mihomo".into(),json!(form.mihomo.trim()));
    profile.insert("sources".into(),json!(mrs::source::profile_definitions(&json!(form.sources))?));
    ensure!((1..=744).contains(&form.hours),"Invalid MRS hours");
    profile.insert("hours".into(),json!(form.hours));
    if let Some(root)=mrs::local::takeover_required(form.directory.trim())?{
        let root=root.to_str().context("Invalid output path encoding")?;
        let already=profile.get("takeover_root").and_then(Value::as_str)==Some(root);
        ensure!(already||confirmed_root==Some(root),"未確認接管既有 MRS。");
        profile.insert("takeover_root".into(),json!(root));
    }
    if build {mrs::local::validate(&profile)?;}
    Ok(profile)
}
#[tauri::command]
async fn initial_state()->Reply<Value>{
    blocking(||{
        let profile=settings::initialize_profile()?;
        let config=settings::load_settings()?;
        let catalog=mrs::source::default_definitions()?;
        let providers:Map<String,Value>=["pia","surfshark","warp"].into_iter().map(|name|{
            let old=config.get("providers").and_then(|p|p.get(name));
            let fields:Map<String,Value>=["udp_zip","tcp_zip","out_dir","openvpn","wireguard","single_file","exclude_streaming","remember_credentials"].into_iter().filter_map(|key|old.and_then(|v|v.get(key)).map(|v|(key.to_owned(),v.clone()))).collect();
            (name.to_owned(),Value::Object(fields))
        }).collect();
        // Source entries carry only opaque DPAPI ciphertext, never decrypted credentials; provider credentials remain native.
        Ok(json!({
            "mrs":{"directory":profile.get("directory"),"mihomo":profile.get("mihomo"),"sources":profile.get("sources"),"hours":profile.get("hours")},
            "catalog":catalog,
            "provider":config.get("provider"),"providers":providers,
            "theme":settings::theme(&config),
            "warp_schedule":config.get("warp_schedule"),
            "doh":{"cert_root":config.get("doh").and_then(|d|d.get("cert_root")).and_then(Value::as_str).map(str::to_owned).unwrap_or_else(||settings::roaming_root().ok().and_then(|p|p.parent()?.parent().map(|base|base.join("mihomo-party/work").to_string_lossy().into_owned())).unwrap_or_default()),"host":config.get("doh").and_then(|d|d.get("host")).and_then(Value::as_str).unwrap_or("127.0.0.1")}
        }))
    }).await
}
// History is read-only and atomically published by the build lock owner;
 // do not block the GUI behind a running manual build.
#[tauri::command]
async fn mrs_summary_history()->Reply<Vec<mrs::summary::Record>>{
    tauri::async_runtime::spawn_blocking(mrs::summary::history).await
        .map_err(|e|e.to_string())?.map_err(|e|format!("{e:#}"))
}
#[tauri::command]
async fn mrs_takeover(directory:String)->Reply<Option<String>>{
    blocking(move||{
        let profile=settings::load_profile(&settings::profile_path()?)?;
        let required=mrs::local::takeover_required(directory.trim())?;
        match required{
            Some(root)=>{
                let root=root.to_str().context("Invalid output path encoding")?;
                Ok((profile.get("takeover_root").and_then(Value::as_str)!=Some(root)).then(||root.to_owned()))
            }
            None=>Ok(None)
        }
    }).await
}
#[tauri::command]
async fn save_mrs(form:MrsSettings,confirmed_root:Option<String>)->Reply<()>{
    blocking(move||{
        let profile=profile_with(&form,confirmed_root.as_deref(),false)?;
        settings::write_json(&settings::profile_path()?,&profile)
    }).await
}
#[tauri::command]
async fn build_mrs(app:AppHandle,form:MrsSettings,confirmed_root:Option<String>)->Reply<Value>{
    blocking(move||{
        let profile=profile_with(&form,confirmed_root.as_deref(),true)?;
        settings::write_json(&settings::profile_path()?,&profile)?;
        let outcome=mrs::local::run(Some(profile),|message|{let _=app.emit("toolkit-log",json!({"scope":"mrs","message":message}));})?;
        Ok(json!({"root":outcome.root,"pending":outcome.pending}))
    }).await
}
#[derive(Deserialize)]
#[serde(tag="task",rename_all="lowercase")]
enum ScheduleForm{
    Mrs{form:MrsSettings,confirmed_root:Option<String>},
    Warp{out_dir:PathBuf,mode:scheduler::WarpMode,time:String,interval_days:u32}
}
#[tauri::command]
async fn schedule_install(request:ScheduleForm)->Reply<String>{
    blocking(move||match request{
        ScheduleForm::Mrs{form,confirmed_root}=>{
            let profile=profile_with(&form,confirmed_root.as_deref(),true)?;
            settings::write_json(&settings::profile_path()?,&profile)?;
            scheduler::install(&scheduler::Schedule::Mrs{hours:form.hours})
        },
        ScheduleForm::Warp{out_dir,mode,time,interval_days}=>{
            let result=scheduler::install(&scheduler::Schedule::Warp{out_dir:out_dir.clone(),mode,time:time.clone(),interval_days})?;
            let mut config=settings::load_settings()?;
            config.insert("warp_schedule".into(),json!({"mode":mode,"time":time,"interval":interval_days}));
            let providers=config.entry("providers").or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
            let warp=providers.entry("warp").or_insert_with(||json!({})).as_object_mut().context("Invalid WARP settings")?;
            warp.insert("out_dir".into(),json!(out_dir));
            settings::save_settings(&config)?;
            Ok(result)
        }
    }).await
}
#[tauri::command]
async fn schedule_remove(task:scheduler::Task)->Reply<String>{
    blocking(move||scheduler::remove(task)).await
}
#[tauri::command]
async fn schedule_status()->Reply<Vec<scheduler::TaskStatus>>{
    blocking(scheduler::status).await
}
#[tauri::command]
async fn pick_path(kind:String,initial:String)->Reply<Option<PathBuf>>{
    blocking(move||dialogs::pick(&kind,&initial)).await
}
#[tauri::command]
async fn controller_settings()->Reply<Value>{
    blocking(||{
        let p=settings::load_profile(&settings::profile_path()?)?;
        let secret=credentials::unprotect_secret(p.get("controller_secret_dpapi").and_then(Value::as_str).unwrap_or(""));
        let (secret,warning)=match secret{
            Ok(s)=>(s.to_string(),""),
            Err(_)=>(String::new(),"Controller Secret 無法解密，請重新輸入。")
        };
        Ok(json!({"mrs":settings::notify_mrs(&p),"warp":settings::notify_warp(&p),"url":p.get("controller_url").and_then(Value::as_str).unwrap_or(vpn_network_toolkit_core::controller::DEFAULT_URL),"secret":secret,"warning":warning}))
    }).await
}
#[derive(Deserialize)]
struct ControllerForm{mrs:bool,warp:bool,url:String,secret:Option<String>}
#[tauri::command]
async fn save_controller(form:ControllerForm)->Reply<()>{
    blocking(move||{
        let path=settings::profile_path()?;
        if let Some(secret)=form.secret{
            let secret=zeroize::Zeroizing::new(secret);
            settings::save_controller_settings(&path,form.mrs,form.warp,&form.url,&secret)
        }else{
            let mut p=settings::load_profile(&path)?;
            p.insert("notify_controller".into(),json!(form.mrs));
            p.insert("notify_warp_controller".into(),json!(form.warp));
            p.insert("controller_url".into(),json!(vpn_network_toolkit_core::controller::normalize_url(&form.url)?));
            settings::write_json(&path,&p)
        }
    }).await
}
#[tauri::command]
async fn export_settings(path:PathBuf,include_accounts:bool,include_controller:bool,include_source_credentials:bool,password:Option<String>)->Reply<()>{
    blocking(move||{
        let password=password.map(zeroize::Zeroizing::new);
        vpn_network_toolkit_core::settings_backup::export_settings(&path,include_accounts,include_controller,include_source_credentials,password.as_ref().map(|p|p.as_str()))
    }).await
}
#[tauri::command]
async fn settings_encrypted(path:PathBuf)->Reply<bool>{
    blocking(move||vpn_network_toolkit_core::settings_backup::encrypted(&path)).await
}
#[tauri::command]
async fn import_settings(path:PathBuf,password:String)->Reply<bool>{
    blocking(move||{
        let password=zeroize::Zeroizing::new(password);
        vpn_network_toolkit_core::settings_backup::import_settings(&path,&password)
    }).await
}
#[tauri::command]
async fn protect_source(entry:Map<String,Value>,mode:String,key:String,value:String)->Reply<Map<String,Value>>{
    blocking(move||{
        let key=zeroize::Zeroizing::new(key);let value=zeroize::Zeroizing::new(value);
        vpn_network_toolkit_core::source_auth::edit(entry,&mode,&key,&value)
    }).await
}
#[tauri::command]
async fn export_sources(path:PathBuf,sources:Vec<Map<String,Value>>)->Reply<()>{
    blocking(move||vpn_network_toolkit_core::settings_backup::export_sources(&path,&json!(sources))).await
}
#[tauri::command]
async fn import_sources(path:PathBuf)->Reply<Vec<Map<String,Value>>>{
    blocking(move||{
        let sources=vpn_network_toolkit_core::settings_backup::import_sources(&path)?;
        let profile_path=settings::profile_path()?;
        let mut profile=settings::load_profile(&profile_path)?;
        let sources=vpn_network_toolkit_core::source_auth::restore(&json!(sources),profile.get("sources"),None)?;
        profile.insert("sources".into(),json!(sources));
        settings::write_json(&profile_path,&profile)?;
        Ok(sources)
    }).await
}
#[tauri::command]
fn license_notices()->&'static str{
    include_str!(concat!(env!("OUT_DIR"),"/third-party-licenses.txt"))
}
pub fn run()->Result<()>{
    tauri::Builder::default()
        .setup(|app|{
            if let Some(window)=app.get_webview_window("main"){appearance::prepare_window(window);}
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![initial_state,mrs_summary_history,mrs_takeover,save_mrs,build_mrs,schedule_install,schedule_remove,schedule_status,provider::generate_provider,provider::save_provider,provider::load_accounts,provider::forget_account,export_settings,settings_encrypted,import_settings,protect_source,export_sources,import_sources,pick_path,controller_settings,save_controller,system::doh_preview,system::doh_generate,system::doh_trust,system::uwp_backup,system::uwp_cache_status,system::uwp_refresh,system::uwp_preview,system::uwp_restore,system::uwp_compare,system::uwp_remove_cache,system::uwp_remove_current,appearance::log_layout,appearance::apply_theme,appearance::save_theme,appearance::reveal_window,license_notices])
        .on_window_event(|window,event|{
            if let tauri::WindowEvent::ThemeChanged(theme)=event{
                if let Some(webview)=window.get_webview_window(window.label()){
                    let _=appearance::backdrop(&webview,*theme);
                }
            }
            if let tauri::WindowEvent::CloseRequested{api,..}=event{
                if MUTATION.try_lock().is_err(){
                    api.prevent_close();
                    let _=window.emit("toolkit-log",json!({"scope":"WARN","message":"操作尚未完成，請勿關閉程式。"}));
                }
            }
        })
        .run(tauri::generate_context!())?;
    Ok(())
}
