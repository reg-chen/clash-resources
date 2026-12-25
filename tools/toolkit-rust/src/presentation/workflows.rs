//! Toolkit desktop workflows shared by desktop frontends.
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use std::path::PathBuf;
use crate::{mrs,scheduler,settings};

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
const DEFAULT_OUTPUT_ROOT:&str=r"P:\Clash";
#[derive(Clone,Copy,Debug,PartialEq,Eq,Deserialize,Serialize)]
pub struct OutputTargets{mrs:bool,warp:bool}
fn missing_path(value:Option<&Value>)->bool{
    value.and_then(Value::as_str).is_none_or(|p|p.trim().is_empty())
}
fn warp_output(config:&Map<String,Value>)->Option<&Value>{
    config.get("providers").and_then(|p|p.get("warp")).and_then(|p|p.get("out_dir"))
}
fn missing_outputs(profile:&Map<String,Value>,config:&Map<String,Value>)->OutputTargets{
    OutputTargets{mrs:missing_path(profile.get("directory")),warp:missing_path(warp_output(config))}
}
impl OutputTargets{fn any(self)->bool{self.mrs||self.warp}}
fn output_setup(profile:&Map<String,Value>,config:&Map<String,Value>)->Option<OutputTargets>{
    let missing=missing_outputs(profile,config);
    missing.any().then_some(missing)
}
fn output_values(profile:&Map<String,Value>,config:&Map<String,Value>)->Value{
    json!({"mrs_directory":profile.get("directory"),"warp_directory":warp_output(config)})
}
fn apply_output_root(profile:&mut Map<String,Value>,config:&mut Map<String,Value>,targets:OutputTargets,root:&std::path::Path)->Result<()>{
    if targets.mrs{
        profile.insert("directory".into(),json!(root));
        profile.remove("takeover_root");
    }
    if targets.warp{settings::provider_entry(config,"warp")?.insert("out_dir".into(),json!(root));}
    Ok(())
}
fn persist_output_root(profile_path:&std::path::Path,profile:&Map<String,Value>,original:&Map<String,Value>,config:&Map<String,Value>,targets:OutputTargets)->Result<()>{
    if targets.mrs{settings::write_json(profile_path,profile)?;}
    if targets.warp{
        if let Err(error)=settings::save_settings(config){
            if targets.mrs{settings::write_json(profile_path,original).context("儲存失敗，且無法回復 MRS 設定")?;}
            return Err(error);
        }
    }
    Ok(())
}
/// Write the default to previously unset fields before presenting the choice.
/// Closing either the prompt or the app therefore leaves an initial setting.
/// No output files are created, and no takeover consent is granted.
pub fn begin_output_setup()->Result<Option<Value>>{
    let profile_path=settings::profile_path()?;
    let mut profile=settings::load_profile(&profile_path)?;
    let mut config=settings::load_settings()?;
    let targets=missing_outputs(&profile,&config);
    if !targets.any(){return Ok(None);}
    let original=profile.clone();
    apply_output_root(&mut profile,&mut config,targets,std::path::Path::new(DEFAULT_OUTPUT_ROOT))?;
    persist_output_root(&profile_path,&profile,&original,&config,targets)?;
    Ok(Some(json!({"targets":targets,"default_root":DEFAULT_OUTPUT_ROOT,"values":output_values(&profile,&config)})))
}
fn still_initial(value:Option<&Value>)->bool{
    value.and_then(Value::as_str)==Some(DEFAULT_OUTPUT_ROOT)
}
/// Replace the provisionally written default only for fields the prompt opened
/// for, and only if another operation has not since changed that field.
pub fn save_initial_output(root:PathBuf,targets:OutputTargets)->Result<Value>{
    ensure!(root.is_absolute(),"請指定絕對輸出目錄");
    if root!=std::path::Path::new(DEFAULT_OUTPUT_ROOT){
        mrs::local::takeover_required(root.to_str().context("Invalid output path encoding")?)?;
    }
    let profile_path=settings::profile_path()?;
    let mut profile=settings::load_profile(&profile_path)?;
    let mut config=settings::load_settings()?;
    let targets=OutputTargets{
        mrs:targets.mrs&&still_initial(profile.get("directory")),
        warp:targets.warp&&still_initial(warp_output(&config)),
    };
    let original=profile.clone();
    apply_output_root(&mut profile,&mut config,targets,&root)?;
    persist_output_root(&profile_path,&profile,&original,&config,targets)?;
    Ok(output_values(&profile,&config))
}
pub fn initial_state()->Result<Value>{
    let profile=settings::initialize_profile()?;
    let mut config=settings::load_settings()?;
    // Remove the now-obsolete acknowledgement written by the previous release.
    if config.remove("output_path_prompt_seen").is_some(){settings::save_settings(&config)?;}
    let catalog=mrs::source::default_definitions()?;
    let providers:Map<String,Value>=["pia","surfshark","warp"].into_iter().map(|name|{
        let old=config.get("providers").and_then(|p|p.get(name));
        let fields:Map<String,Value>=["udp_zip","tcp_zip","out_dir","openvpn","wireguard","single_file","exclude_streaming","remember_credentials"].into_iter().filter_map(|key|old.and_then(|v|v.get(key)).map(|v|(key.to_owned(),v.clone()))).collect();
        (name.to_owned(),Value::Object(fields))
    }).collect();
    // Only source credential status is projected; DPAPI ciphertext and plaintext remain in Rust.
    Ok(json!({
        "mrs":{"directory":profile.get("directory"),"mihomo":profile.get("mihomo"),"sources":super::credential_flows::source_views(mrs::source::profile_definitions(profile.get("sources").unwrap_or(&Value::Null))?),"hours":profile.get("hours")},
        "catalog":catalog,"output_setup":output_setup(&profile,&config),
        "provider":config.get("provider"),"providers":providers,
        "theme":settings::theme(&config),
        "warp_schedule":config.get("warp_schedule"),"warp_network_schedule":config.get("warp_network_schedule"),
        "doh":{"cert_root":config.get("doh").and_then(|d|d.get("cert_root")).and_then(Value::as_str).map(str::to_owned).unwrap_or_else(||crate::paths::roaming_base().ok().map(|p|p.join("mihomo-party/work").to_string_lossy().into_owned()).unwrap_or_default()),"host":config.get("doh").and_then(|d|d.get("host")).and_then(Value::as_str).unwrap_or("127.0.0.1")}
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

#[cfg(test)]
mod output_setup_tests{
    use super::*;
    #[test]fn only_missing_fields_receive_a_default()->Result<()>{
        let mut profile=Map::new();
        let mut config=Map::new();
        assert_eq!(output_setup(&profile,&config),Some(OutputTargets{mrs:true,warp:true}));
        profile.insert("directory".into(),json!("configured"));
        let missing=output_setup(&profile,&config).unwrap();
        assert_eq!(missing,OutputTargets{mrs:false,warp:true});
        apply_output_root(&mut profile,&mut config,missing,std::path::Path::new(DEFAULT_OUTPUT_ROOT))?;
        assert_eq!(profile["directory"],"configured");
        assert_eq!(warp_output(&config).and_then(Value::as_str),Some(DEFAULT_OUTPUT_ROOT));
        assert!(output_setup(&profile,&config).is_none());
        assert!(still_initial(warp_output(&config)));
        profile.insert("directory".into(),json!(""));
        assert_eq!(output_setup(&profile,&config),Some(OutputTargets{mrs:true,warp:false}));
        Ok(())
    }
}
