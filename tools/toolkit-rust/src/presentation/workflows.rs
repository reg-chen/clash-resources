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
#[derive(Clone,Debug,PartialEq,Eq,Deserialize,Serialize)]
pub struct OutputDirectories{pia:String,surfshark:String,warp:String,mrs:String,doh:String}
fn path_value(value:Option<&Value>)->String{
    value.and_then(Value::as_str).unwrap_or_default().trim().to_owned()
}
fn output_values(profile:&Map<String,Value>,config:&Map<String,Value>)->OutputDirectories{
    let provider=|name:&str|path_value(config.get("providers").and_then(|p|p.get(name)).and_then(|p|p.get("out_dir")));
    OutputDirectories{
        pia:provider("pia"),surfshark:provider("surfshark"),warp:provider("warp"),
        mrs:path_value(profile.get("directory")),
        doh:path_value(config.get("doh").and_then(|d|d.get("cert_root"))),
    }
}
impl OutputDirectories{
    fn fields(&self)->[(&str,&str);5]{
        [("PIA",&self.pia),("Surfshark",&self.surfshark),("WARP",&self.warp),("MRS",&self.mrs),("DNS / TLS",&self.doh)]
    }
    fn validate(&self)->Result<()>{
        for (label,root) in self.fields(){
            let path=std::path::Path::new(root.trim());
            let resolved=if label=="MRS"{mrs::local::resolve_root(path)}else{crate::paths::resolve_output_root(path)};
            resolved.with_context(||format!("{label}：目錄無效（{root}）"))?;
        }
        Ok(())
    }
}
fn output_setup(profile:&Map<String,Value>,config:&Map<String,Value>)->Option<OutputDirectories>{
    let paths=output_values(profile,config);
    paths.fields().iter().any(|(_,path)|path.is_empty()).then_some(paths)
}
fn apply_output_paths(profile:&mut Map<String,Value>,config:&mut Map<String,Value>,paths:&OutputDirectories)->Result<()>{
    if path_value(profile.get("directory"))!=paths.mrs.trim(){profile.remove("takeover_root");}
    profile.insert("directory".into(),json!(paths.mrs.trim()));
    for (name,root) in [("pia",&paths.pia),("surfshark",&paths.surfshark),("warp",&paths.warp)]{
        settings::provider_entry(config,name)?.insert("out_dir".into(),json!(root.trim()));
    }
    config.entry("doh").or_insert_with(||json!({})).as_object_mut().context("Invalid DNS / TLS settings")?
        .insert("cert_root".into(),json!(paths.doh.trim()));
    Ok(())
}
/// Read only; the defaults in the form are never persisted before validation.
pub fn begin_output_setup()->Result<Option<OutputDirectories>>{
    let profile=settings::load_profile(&settings::profile_path()?)?;
    let config=settings::load_settings()?;
    Ok(output_setup(&profile,&config))
}
pub fn save_initial_output(paths:OutputDirectories)->Result<OutputDirectories>{
    paths.validate()?;
    let profile_path=settings::profile_path()?;
    let mut profile=settings::load_profile(&profile_path)?;
    let mut config=settings::load_settings()?;
    let original=profile.clone();
    apply_output_paths(&mut profile,&mut config,&paths)?;
    if profile!=original{settings::write_json(&profile_path,&profile)?;}
    if let Err(error)=settings::save_settings(&config){
        if profile!=original{settings::write_json(&profile_path,&original).context("儲存失敗，且無法回復 MRS 設定")?;}
        return Err(error);
    }
    Ok(output_values(&profile,&config))
}
pub fn initial_state()->Result<Value>{
    let profile=settings::initialize_profile()?;
    let config=settings::load_settings()?;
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
        "doh":{"cert_root":path_value(config.get("doh").and_then(|d|d.get("cert_root"))),"host":config.get("doh").and_then(|d|d.get("host")).and_then(Value::as_str).unwrap_or("127.0.0.1")}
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
    #[test]fn any_missing_directory_requires_setup()->Result<()>{
        let mut profile=Map::new();
        let mut config=Map::new();
        assert!(output_setup(&profile,&config).is_some());
        let paths=OutputDirectories{pia:"pia".into(),surfshark:"ss".into(),warp:"warp".into(),mrs:"mrs".into(),doh:"cert".into()};
        config.insert("doh".into(),json!({"host":"example.test"}));
        settings::provider_entry(&mut config,"pia")?.insert("remember_credentials".into(),json!(true));
        profile.insert("directory".into(),json!("old"));
        profile.insert("takeover_root".into(),json!("old"));
        apply_output_paths(&mut profile,&mut config,&paths)?;
        assert_eq!(output_values(&profile,&config),paths);
        assert!(output_setup(&profile,&config).is_none());
        assert_eq!(config["doh"]["host"],"example.test");
        assert_eq!(config["providers"]["pia"]["remember_credentials"],true);
        assert!(!profile.contains_key("takeover_root"));
        for name in ["pia","surfshark","warp"]{
            let mut missing=config.clone();
            settings::provider_entry(&mut missing,name)?.remove("out_dir");
            assert!(output_setup(&profile,&missing).is_some());
        }
        let mut missing=config.clone();missing.remove("doh");
        assert!(output_setup(&profile,&missing).is_some());
        profile.insert("directory".into(),json!(" "));
        assert!(output_setup(&profile,&config).is_some());
        Ok(())
    }
    #[test]fn validate_all_before_writing()->Result<()>{
        let temp=tempfile::tempdir()?;
        let root=temp.path().join("new").to_string_lossy().into_owned();
        let mut paths=OutputDirectories{pia:root.clone(),surfshark:root.clone(),warp:root.clone(),mrs:root.clone(),doh:root.clone()};
        paths.validate()?;
        paths.doh="relative".into();
        assert!(paths.validate().is_err());
        assert!(!temp.path().join("new").exists());
        Ok(())
    }
}
