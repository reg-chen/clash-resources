//! Toolkit desktop workflows shared by desktop frontends.
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use std::path::PathBuf;
use crate::{mrs,scheduler,settings::{self,output}};

#[derive(Clone,Deserialize,Serialize)]
pub struct MrsSettings{pub directory:String,pub mihomo:String,pub sources:Vec<Map<String,Value>>,pub hours:u32}
fn profile_with(form:&MrsSettings,confirmed_root:Option<&str>,build:bool)->Result<Map<String,Value>>{
    let mut profile=settings::load_profile(&settings::profile_path()?)?;
    profile.insert("directory".into(),json!(form.directory.trim()));
    profile.insert("mihomo".into(),json!(form.mihomo.trim()));
    let saved_sources=profile.get("sources").cloned();
    profile.insert("sources".into(),json!(super::credential_flows::resolve_sources(&form.sources,saved_sources.as_ref())?));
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
pub fn initial_state()->Result<Value>{
    let profile=settings::initialize_profile()?;
    let config=settings::load_settings()?;
    let catalog=mrs::source::default_definitions()?;
    let providers:Map<String,Value>=["pia","surfshark","warp"].into_iter().map(|name|{
        let old=config.get("providers").and_then(|p|p.get(name));
        let mut fields:Map<String,Value>=["udp_zip","tcp_zip","out_dir","openvpn","wireguard","single_file","exclude_streaming","remember_credentials"].into_iter().filter_map(|key|old.and_then(|v|v.get(key)).map(|v|(key.to_owned(),v.clone()))).collect();
        if name=="warp"{fields.insert("warp_port".into(),json!(settings::warp_port(&config)?));}
        Ok((name.to_owned(),Value::Object(fields)))
    }).collect::<Result<_>>()?;
    // Only source credential status is projected; DPAPI ciphertext and plaintext remain in Rust.
    Ok(json!({
        "mrs":{"directory":profile.get("directory"),"mihomo":profile.get("mihomo"),"sources":super::credential_flows::source_views(mrs::source::profile_definitions(profile.get("sources").unwrap_or(&Value::Null))?),"hours":profile.get("hours")},
        "catalog":catalog,"output_setup":output::output_setup(&profile,&config),
        "provider":config.get("provider"),"providers":providers,"warp_ports":crate::providers::warp::PORTS,
        "theme":settings::theme(&config),"auto_check_update":crate::update::auto_check(&config),"auto_update_scheduler":crate::update::auto_update_scheduler(&config),"update_result":crate::update::result_status(),
        "warp_schedule":config.get("warp_schedule"),"warp_network_schedule":config.get("warp_network_schedule"),
        "doh":{"cert_root":output::path_value(config.get("doh").and_then(|d|d.get("cert_root"))),"host":config.get("doh").and_then(|d|d.get("host")).and_then(Value::as_str).unwrap_or("127.0.0.1")}
    }))
}

pub fn mrs_takeover(directory:&str)->Result<Option<String>>{
    let profile=settings::load_profile(&settings::profile_path()?)?;
    let required=mrs::local::takeover_required(directory.trim())?;
    match required{
        Some(root)=>{
            let root=root.to_str().context("Invalid output path encoding")?;
            Ok((profile.get("takeover_root").and_then(Value::as_str)!=Some(root)).then(||root.to_owned()))
        }
        None=>Ok(None)
    }
}
pub fn save_mrs(form:&MrsSettings,confirmed_root:Option<&str>)->Result<()>{
    let profile=profile_with(form,confirmed_root,false)?;
    settings::write_json(&settings::profile_path()?,&profile)
}
pub fn build_mrs(form:&MrsSettings,confirmed_root:Option<&str>,emit:impl FnMut(&str))->Result<Value>{
    let profile=profile_with(form,confirmed_root,true)?;
    settings::write_json(&settings::profile_path()?,&profile)?;
    let outcome=mrs::local::run(Some(profile),emit)?;
    Ok(json!({"root":outcome.root,"pending":outcome.pending}))
}
#[derive(Deserialize)]
#[serde(tag="task",rename_all="lowercase")]
pub enum ScheduleForm{
    Mrs{form:MrsSettings,confirmed_root:Option<String>},
    Warp{out_dir:PathBuf,mode:scheduler::WarpMode,time:String,interval_days:u32},
    #[serde(rename="warp_network")]
    WarpNetwork{out_dir:PathBuf,poll_minutes:u32}
}
pub fn schedule_install(request:ScheduleForm)->Result<String>{
    match request{
        ScheduleForm::Mrs{form,confirmed_root}=>{
            let profile=profile_with(&form,confirmed_root.as_deref(),true)?;
            settings::write_json(&settings::profile_path()?,&profile)?;
            scheduler::install(&scheduler::Schedule::Mrs{hours:form.hours})
        },
        ScheduleForm::WarpNetwork{out_dir,poll_minutes}=>{
            let result=scheduler::install(&scheduler::Schedule::WarpNetwork{out_dir:out_dir.clone(),poll_minutes})?;
            let mut config=settings::load_settings()?;
            config.insert("warp_network_schedule".into(),json!({"out_dir":out_dir,"poll_minutes":poll_minutes}));
            settings::save_settings(&config)?;
            Ok(result)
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
    }
}

