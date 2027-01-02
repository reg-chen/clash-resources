//! GUI adapter: the native core is independent of Tauri.
mod provider;
mod system;
mod appearance;
mod update;
mod credential_window;
#[cfg(windows)]
mod credential_runtime;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{json,Map,Value};
use std::{path::PathBuf,sync::{Mutex,atomic::{AtomicBool,Ordering}}};
use tauri::{AppHandle,Emitter,Manager,WebviewWindow};
use vpn_network_toolkit_core::{mrs,scheduler,settings,windows::dialogs,presentation::credential_flows};
use vpn_network_toolkit_core::presentation::workflows::{self,MrsSettings,ScheduleForm};
static OUTPUT_SETUP_ACTIVE:AtomicBool=AtomicBool::new(false);
static MUTATION:Mutex<()>=Mutex::new(());
static UPDATE_READY:AtomicBool=AtomicBool::new(false);
type Reply<T>=std::result::Result<T,String>;

async fn blocking<T:Send+'static>(work:impl FnOnce()->Result<T>+Send+'static)->Reply<T>{
    tauri::async_runtime::spawn_blocking(move||{
        let _guard=MUTATION.lock().map_err(|_|anyhow::anyhow!("Toolkit operation lock poisoned"))?;
        anyhow::ensure!(!UPDATE_READY.load(Ordering::Acquire),"程式正準備更新");
        work()
    }).await.map_err(|e|e.to_string())?.map_err(|e|format!("{e:#}"))
}

#[tauri::command]
async fn initial_state()->Reply<Value>{
    blocking(workflows::initial_state).await
}
#[tauri::command]
async fn begin_output_setup()->Reply<Option<settings::output::OutputDirectories>>{
    let setup=blocking(settings::output::pending_setup).await?;
    OUTPUT_SETUP_ACTIVE.store(setup.is_some(),Ordering::Release);
    Ok(setup)
}
#[tauri::command]
async fn save_initial_output(paths:settings::output::OutputDirectories)->Reply<settings::output::OutputDirectories>{
    let saved=blocking(move||settings::output::save(paths)).await?;
    OUTPUT_SETUP_ACTIVE.store(false,Ordering::Release);
    Ok(saved)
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
    blocking(move||workflows::mrs_takeover(&directory)).await
}
#[tauri::command]
async fn save_mrs(form:MrsSettings,confirmed_root:Option<String>)->Reply<()>{
    blocking(move||workflows::save_mrs(&form,confirmed_root.as_deref())).await
}
#[tauri::command]
async fn build_mrs(app:AppHandle,form:MrsSettings,confirmed_root:Option<String>)->Reply<Value>{
    blocking(move||workflows::build_mrs(&form,confirmed_root.as_deref(),|message|{
        let _=app.emit("toolkit-log",json!({"scope":"mrs","message":message}));
    })).await
}
#[tauri::command]
async fn schedule_install(request:ScheduleForm)->Reply<String>{
    blocking(move||workflows::schedule_install(request)).await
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
fn owner(window:&WebviewWindow)->Reply<credential_window::GuiDialog>{
    credential_window::GuiDialog::new(window)
}
#[tauri::command]
async fn controller_settings()->Reply<Value>{blocking(credential_flows::controller_state).await}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControllerForm{mrs:bool,warp:bool,url:String,action:String}
#[tauri::command]
async fn save_controller(window:WebviewWindow,form:ControllerForm)->Reply<bool>{
    let owner=owner(&window)?;
    blocking(move||credential_flows::save_controller(&owner,form.mrs,form.warp,&form.url,&form.action)).await
}
#[tauri::command]
async fn export_settings(window:WebviewWindow,include_accounts:bool,include_controller:bool,include_source_credentials:bool,encrypted:bool)->Reply<bool>{
    let owner=owner(&window)?;
    blocking(move||credential_flows::export_backup(&owner,include_accounts,include_controller,include_source_credentials,encrypted)).await
}
#[tauri::command]
async fn import_settings(window:WebviewWindow)->Reply<Option<bool>>{
    let owner=owner(&window)?;
    blocking(move||{
        let Some(path)=dialogs::pick("json-open","")? else{return Ok(None);};
        credential_flows::import_backup(&owner,&path)
    }).await
}
#[tauri::command]
async fn protect_source(window:WebviewWindow,entry:Map<String,Value>,mode:String,replace:bool)->Reply<Option<Map<String,Value>>>{
    let owner=owner(&window)?;
    blocking(move||credential_flows::edit_source(&owner,entry,&mode,replace)).await
}
#[tauri::command]
async fn export_sources(path:PathBuf,sources:Vec<Map<String,Value>>)->Reply<()>{
    blocking(move||{
        let rows=credential_flows::resolve_sources(&sources,None)?;
        vpn_network_toolkit_core::settings_backup::export_sources(&path,&json!(rows))
    }).await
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
        credential_flows::clear_source_drafts()?;
        Ok(credential_flows::source_views(sources))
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
        .invoke_handler(tauri::generate_handler![initial_state,update::check_update,update::install_update,update::save_auto_check_update,update::save_auto_update_scheduler,update::install_update_pair,begin_output_setup,save_initial_output,mrs_summary_history,mrs_takeover,save_mrs,build_mrs,schedule_install,schedule_remove,schedule_status,provider::generate_provider,provider::save_provider,provider::account_status,provider::edit_account,provider::forget_account,export_settings,import_settings,protect_source,export_sources,import_sources,pick_path,controller_settings,save_controller,system::doh_preview,system::doh_generate,system::doh_trust,system::uwp_backup,system::uwp_cache_status,system::uwp_refresh,system::uwp_preview,system::uwp_restore,system::uwp_compare,system::uwp_remove_cache,system::uwp_remove_current,appearance::log_layout,appearance::apply_theme,appearance::save_theme,appearance::reveal_window,license_notices,credential_window::credential_ready,credential_window::credential_submit,credential_window::credential_cancel])
        .on_window_event(|window,event|{
            if credential_window::is_credential(window.label()){
                match event {
                    tauri::WindowEvent::CloseRequested{api,..} => {
                        if credential_window::cancel_on_close(window.label()) { api.prevent_close(); }
                    }
                    tauri::WindowEvent::Destroyed => { credential_window::cancel_on_close(window.label()); },
                    _=>{}
                }
                return;
            }
            if window.label()!="main" {return;}
            if let tauri::WindowEvent::ThemeChanged(theme)=event{
                if let Some(webview)=window.get_webview_window(window.label()){
                    let _=appearance::backdrop(&webview,*theme);
                }
            }
            if let tauri::WindowEvent::CloseRequested{api,..}=event{
                if OUTPUT_SETUP_ACTIVE.load(Ordering::Acquire){
                    api.prevent_close();
                    let _=window.emit("output-setup-close-requested",());
                }else if MUTATION.try_lock().is_err(){
                    api.prevent_close();
                    let _=window.emit("toolkit-log",json!({"scope":"WARN","message":"操作尚未完成，請勿關閉程式。"}));
                }
            }
        })
        .run(tauri::generate_context!())?;
    Ok(())
}
