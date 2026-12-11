//! GUI adapter: the native core is independent of Tauri.
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use std::{path::PathBuf,sync::Mutex};
use tauri::{AppHandle,Emitter};
use vpn_network_toolkit_core::{mrs,providers::warp,scheduler,settings,logging::{Sink,LogKind,Capture}};
static MUTATION:Mutex<()>=Mutex::new(());
type Reply<T>=std::result::Result<T,String>;

async fn blocking<T:Send+'static>(work:impl FnOnce()->Result<T>+Send+'static)->Reply<T>{
    tauri::async_runtime::spawn_blocking(move||{
        let _guard=MUTATION.lock().map_err(|_|anyhow::anyhow!("Toolkit operation lock poisoned"))?;
        work()
    }).await.map_err(|e|e.to_string())?.map_err(|e|format!("{e:#}"))
}

#[derive(Clone,Deserialize,Serialize)]
struct MrsSettings{directory:String,mihomo:String,sources:Vec<String>,hours:u32}
fn profile_with(form:&MrsSettings,confirmed_root:Option<&str>)->Result<Map<String,Value>>{
    let mut profile=settings::load_profile(&settings::profile_path()?)?;
    profile.insert("directory".into(),json!(form.directory.trim()));
    profile.insert("mihomo".into(),json!(form.mihomo.trim()));
    profile.insert("sources".into(),json!(form.sources));
    profile.insert("hours".into(),json!(form.hours));
    if let Some(root)=mrs::local::takeover_required(form.directory.trim())?{
        let root=root.to_str().context("Invalid output path encoding")?;
        let already=profile.get("takeover_root").and_then(Value::as_str)==Some(root);
        ensure!(already||confirmed_root==Some(root),"未確認接管既有 MRS。");
        profile.insert("takeover_root".into(),json!(root));
    }
    mrs::local::validate(&profile)?;
    Ok(profile)
}
#[tauri::command]
async fn initial_state()->Reply<Value>{
    blocking(||{
        let profile=settings::load_profile(&settings::profile_path()?)?;
        let config=settings::load_settings()?;
        let catalog:Vec<_>=mrs::source::catalog()?.into_iter().map(|s|json!({"name":s.name(),"distribution":if s.local_only(){"local"}else{"public"}})).collect();
        let warp_dir=config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("out_dir")).and_then(Value::as_str).unwrap_or("");
        // Send only the fields the GUI needs. DPAPI ciphertext and unknown keys remain native.
        Ok(json!({
            "mrs":{"directory":profile.get("directory"),"mihomo":profile.get("mihomo"),"sources":profile.get("sources"),"hours":profile.get("hours")},
            "catalog":catalog,
            "warp_dir":warp_dir,
            "warp_schedule":config.get("warp_schedule")
        }))
    }).await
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
        let profile=profile_with(&form,confirmed_root.as_deref())?;
        settings::write_json(&settings::profile_path()?,&profile)
    }).await
}
#[tauri::command]
async fn build_mrs(app:AppHandle,form:MrsSettings,confirmed_root:Option<String>)->Reply<Value>{
    blocking(move||{
        let profile=profile_with(&form,confirmed_root.as_deref())?;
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
            let profile=profile_with(&form,confirmed_root.as_deref())?;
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
async fn build_warp(app:AppHandle,out_dir:PathBuf)->Reply<Value>{
    blocking(move||{
        ensure!(!out_dir.as_os_str().is_empty(),"請選擇輸出目錄。");
        let mut config=settings::load_settings()?;
        let providers=config.entry("providers").or_insert_with(||json!({})).as_object_mut().context("Invalid provider settings")?;
        providers.entry("warp").or_insert_with(||json!({})).as_object_mut().context("Invalid WARP settings")?.insert("out_dir".into(),json!(out_dir));
        settings::save_settings(&config)?;
        let mut log=Capture::open(LogKind::Warp,None,true,|message|{let _=app.emit("toolkit-log",json!({"scope":"warp","message":message}));})?;
        log.emit("===== WARP manual run =====")?;
        let (path,pending)=match warp::generate_warp(&out_dir,std::time::Duration::from_secs(15),&mut log)?{
            warp::WarpOutcome::Complete(path)=>(path,vec![]),
            warp::WarpOutcome::Pending(path,pending)=>(path,pending)
        };
        Ok(json!({"path":path,"pending":pending}))
    }).await
}
pub fn run()->Result<()>{
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![initial_state,mrs_takeover,save_mrs,build_mrs,schedule_install,schedule_remove,schedule_status,build_warp])
        .run(tauri::generate_context!())?;
    Ok(())
}
