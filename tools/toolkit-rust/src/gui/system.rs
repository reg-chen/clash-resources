//! GUI adapters for the existing local certificate and UWP operations.
use super::{blocking,Reply};
use anyhow::{ensure,Context};
use serde_json::{json,Value};
use std::path::PathBuf;
use vpn_network_toolkit_core::{controller,doh,presentation::uwp::PreviewView,settings,windows::{safe_paths,uwp}};

fn doh_port()->anyhow::Result<u16>{
    controller::configured_port(&settings::load_profile(&settings::profile_path()?)?)
}
#[tauri::command]
pub(super) async fn doh_preview(host:String)->Reply<Value>{
    blocking(move||Ok(json!({"url":doh::doh_url(&host,doh_port()?)?,"hosts":doh::party_hosts_override(&host)?}))).await
}
#[tauri::command]
pub(super) async fn doh_generate(root:PathBuf,host:String,add_safe_path:bool)->Reply<Value>{
    blocking(move||{
        ensure!(root.is_absolute(),"請指定絕對憑證輸出目錄");
        let host=doh::normalize_host(&host)?;
        let port=doh_port()?;
        let files=doh::generate_certificates(&root,&host)?;
        let mut config=settings::load_settings()?;
        config.insert("doh".into(),json!({"cert_root":root,"host":host}));
        settings::save_settings(&config)?;
        let warning=if add_safe_path{
            let updated=safe_paths::certificate_directory(&root).and_then(|p|safe_paths::ensure_machine(p.to_str().context("Invalid path encoding")?));
            match updated{
                Ok(true)=>"SAFE_PATHS 已加入；需重啟核心".to_owned(),
                Ok(false)=>"SAFE_PATHS 已包含 certs".to_owned(),
                Err(e)=>format!("SAFE_PATHS 未更新：{e}")
            }
        }else{String::new()};
        Ok(json!({"files":files,"yaml":doh::mihomo_yaml(&files,port)?,"url":doh::doh_url(&host,port)?,"hosts":doh::party_hosts_override(&host)?,"warning":warning}))
    }).await
}
#[tauri::command]
pub(super) async fn doh_trust(root:PathBuf)->Reply<String>{
    blocking(move||doh::trust_ca_for_current_user(&root)).await
}
#[tauri::command]
pub(super) async fn uwp_backup(path:PathBuf)->Reply<uwp::CacheStatus>{
    blocking(move||uwp::export_cached(&path)).await
}
#[tauri::command]
pub(super) async fn uwp_cache_status()->Reply<Option<uwp::CacheStatus>>{
    blocking(uwp::cache_status).await
}
#[tauri::command]
pub(super) async fn uwp_refresh()->Reply<uwp::CacheStatus>{
    blocking(uwp::refresh_cache).await
}
#[tauri::command]
pub(super) async fn uwp_preview(path:Option<PathBuf>)->Reply<PreviewView>{
    blocking(move||{
        let rows=match path{Some(path)=>uwp::restore_preview(&path),None=>uwp::preview_cached()}?;
        Ok(PreviewView::restore(rows))
    }).await
}
#[tauri::command]
pub(super) async fn uwp_restore(path:Option<PathBuf>,selected:Vec<String>)->Reply<uwp::ApplyResult>{
    blocking(move||match path{Some(path)=>uwp::restore_selected(&path,&selected),None=>uwp::restore_cached(&selected)}).await
}

#[tauri::command]
pub(super) async fn uwp_compare()->Reply<PreviewView>{
    blocking(||uwp::compare_cached().map(PreviewView::comparison)).await
}
#[tauri::command]
pub(super) async fn uwp_remove_cache(key:String)->Reply<uwp::CacheStatus>{
    blocking(move||uwp::remove_cached(&key)).await
}
#[tauri::command]
pub(super) async fn uwp_remove_current(sid:String)->Reply<()>{
    blocking(move||uwp::remove_current(&sid)).await
}
