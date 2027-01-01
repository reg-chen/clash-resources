//! Execution semantics shared by CLI and the GUI adapter.
use anyhow::{Context,Result};
use chrono::Local;
use fs2::FileExt;
use std::{fs::{self,File,OpenOptions},path::{Path, PathBuf}, time::Duration};
use crate::{controller::{self, Kind}, logging::{Capture, LogKind, Sink}, settings};
use super::{generator,network,WarpPort};

pub enum WarpOutcome {
    Complete(PathBuf),
    Pending(PathBuf, Vec<String>),
}
fn lock()->Result<File>{
    let dir=crate::paths::local_root()?.join("warp");
    fs::create_dir_all(&dir)?;
    let file=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join("generation.lock"))?;
    FileExt::try_lock_exclusive(&file).context("其他 WARP 工作正在執行")?;
    Ok(file)
}
fn notify(target:PathBuf,sink:&mut impl Sink)->Result<WarpOutcome>{
    let pending = match settings::profile_path().and_then(|p| settings::load_profile(&p)) {
        Ok(profile) => controller::refresh(&profile, Kind::Proxies, &["warp-local"], settings::notify_warp(&profile), sink),
        Err(_) => {
            let _ = sink.emit("[WARN] Controller: 無法讀取設定");
            vec!["warp-local".to_owned()]
        }
    };
    if pending.is_empty() {
        Ok(WarpOutcome::Complete(target))
    } else {
        let _ = sink.emit(&format!("[WARN] WARP 已生成；Controller 通知待重試：{}", pending.join(", ")));
        Ok(WarpOutcome::Pending(target, pending))
    }
}
fn regenerate(out_dir:&Path,timeout:Duration,port:WarpPort,sink:&mut impl Sink)->Result<WarpOutcome>{
    let target=generator::generate(out_dir,timeout,port,sink)?;
    sink.emit(&format!("[OK] {}",target.display()))?;
    notify(target,sink)
}
pub fn generate_warp(out_dir:&Path,timeout:Duration,port:WarpPort,sink:&mut impl Sink)->Result<WarpOutcome>{
    let _lock=lock()?;
    let path=network::state_path()?;
    let output_id=network::output_id(out_dir)?;
    // Ordinary generation only observes the WAN if this output is tracked.
    let tracked=network::load(&path).ok().flatten().is_some_and(|p|p.output_id==output_id);
    let snapshot=if tracked{network::snapshot(timeout).ok()}else{None};
    let outcome=regenerate(out_dir,timeout,port,sink)?;
    if let Some(fingerprint)=snapshot{
        network::save(&path,&network::State{output_id,fingerprint,pending_controller:matches!(&outcome,WarpOutcome::Pending(..))})?;
    }else if tracked{
        // Generated under unknown conditions: do not claim the old baseline.
        fs::remove_file(&path)?;
        sink.emit("[WARN] WARP 網路識別未取得；下次網路檢查將重新建立基準")?;
    }
    Ok(outcome)
}
fn check_network(out_dir:&Path,timeout:Duration,port:WarpPort,sink:&mut impl Sink)->Result<Option<WarpOutcome>>{
    let _lock=lock()?;
    let path=network::state_path()?;
    let output_id=network::output_id(out_dir)?;
    let fingerprint=network::snapshot(timeout)?;
    let previous=network::load(&path)?;
    let target=out_dir.join("providers/warp.yaml");
    let refresh=network::needs_refresh(previous.as_ref(),&output_id,&fingerprint,target.is_file());
    let retry=previous.as_ref().is_some_and(|p|p.pending_controller);
    if !refresh&&!retry{return Ok(None);}
    sink.emit(&format!("===== WARP network check {} =====",Local::now().format("%Y-%m-%dT%H:%M:%S%:z")))?;
    let outcome=if refresh{
        sink.emit("[INFO] WARP 網路環境變更、缺少基準或輸出檔，重新生成")?;
        regenerate(out_dir,timeout,port,sink)?
    }else{notify(target,sink)?};
    network::save(&path,&network::State{output_id,fingerprint,pending_controller:matches!(&outcome,WarpOutcome::Pending(..))})?;
    Ok(Some(outcome))
}
fn run_cli(out_dir:Option<&Path>,timeout:Duration,log_file:Option<&Path>,conditional:bool,override_port:Option<WarpPort>)->i32{
    let mut log=match Capture::open(LogKind::Warp,log_file,true,|_|{}){
        Ok(log)=>log,Err(_)=>return 2,
    };
    if !conditional&&log.emit(&format!("\n===== WARP scheduled run {} =====",Local::now().format("%Y-%m-%dT%H:%M:%S%:z"))).is_err(){return 2;}
    let root=match out_dir{
        Some(path) if !path.as_os_str().is_empty()=>Ok(path.to_owned()),
        Some(_)=>Err(anyhow::anyhow!("請指定有效輸出目錄")),
        None=>settings::configured_warp_output(),
    };
    let root=match root{
        Ok(root)=>root,
        Err(e)=>{
            let message=format!("[ERROR] {e:#}");
            let _=log.emit(&message);
            eprintln!("{message}");
            return 2;
        }
    };
    let port=match override_port.map(Ok).unwrap_or_else(settings::configured_warp_port){
        Ok(port)=>port,
        Err(error)=>{let _=log.emit(&format!("[ERROR] WARP port: {error}"));return 2;}
    };
    let result=if conditional{check_network(&root,timeout,port,&mut log)}else{generate_warp(&root,timeout,port,&mut log).map(Some)};
    match result{
        Ok(None|Some(WarpOutcome::Complete(_)))=>0,
        Ok(Some(WarpOutcome::Pending(..)))=>3,
        Err(e)=>{
            let _=log.emit(&format!("[ERROR] {}: {e}",if conditional{"WARP network check failed"}else{"WARP generation failed"}));
            1
        }
    }
}
pub fn run_warp_cli(out_dir:Option<&Path>,timeout:Duration,log_file:Option<&Path>,port:Option<WarpPort>)->i32{run_cli(out_dir,timeout,log_file,false,port)}
pub fn run_warp_network_cli(out_dir:Option<&Path>,timeout:Duration,log_file:Option<&Path>)->i32{run_cli(out_dir,timeout,log_file,true,None)}

// Remove the local baseline when the opt-in task is removed.
pub(crate) fn clear_network_state()->Result<()>{
    let _lock=lock()?;
    match fs::remove_file(network::state_path()?){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(e)=>Err(e.into()),
    }
}
