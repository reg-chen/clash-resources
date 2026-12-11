//! Shared local build entry point for scheduler and future GUI.
use anyhow::{ensure,Context,Result};
use chrono::Local;
use serde_json::{Map,Value};
use std::{collections::BTreeMap,fs,path::{Component,Path,PathBuf}};
use crate::{controller::{self,Kind},logging::{self,Capture,LogKind,Sink},settings};
use super::{build,compiler,merge::{self,Converter,ExternalConverter},provenance::{self,Fingerprint,STATE,MANIFEST,HASHES},publish::{self,BuildLock},source::{self,Fetcher,Source,HttpFetcher}};

const PROVIDERS:[&str;4]=["combined-security","combined-security-ip","combined-privacy","combined-ads"];

pub struct Validated{
    pub root:PathBuf,
    pub selected:Vec<Source>,
    pub hours:u32,
}
fn resolve_root(path:&Path)->Result<PathBuf>{
    ensure!(path.is_absolute() && path.parent().is_some(),"請使用獨立的絕對輸出目錄。");
    // Resolve existing ancestors before creating anything; do not follow an
    // unresolved parent traversal or reinterpret a drive root.
    ensure!(!path.components().any(|c|matches!(c,Component::ParentDir)),"輸出目錄不可包含上層路徑");
    let mut ancestor=path;
    let mut suffix=Vec::new();
    loop{
        match fs::symlink_metadata(ancestor){
            Ok(_)=>break,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                suffix.push(ancestor.file_name().context("Invalid output directory")?.to_owned());
                ancestor=ancestor.parent().context("Invalid output directory")?;
            }
            Err(e)=>return Err(e.into()),
        }
    }
    let mut root=dunce::canonicalize(ancestor)?;
    ensure!(root.is_dir(),"輸出目錄不是資料夾");
    for part in suffix.into_iter().rev(){root.push(part);}
    ensure!(root.parent().is_some() && !root.ancestors().any(|p|p.join(".git").exists()),"本機輸出不可位於 Git 工作樹或磁碟根目錄內。");
    Ok(root)
}

pub fn takeover_required(directory:&str)->Result<Option<PathBuf>>{
    let root=resolve_root(&compiler::expand_home(directory))?;
    if !root.join(".local-mrs").is_file() && merge::OUTPUTS.iter().any(|p|root.join(p).exists()){
        Ok(Some(root))
    }else{Ok(None)}
}

pub fn validate(profile:&Map<String,Value>)->Result<Validated>{
    validate_with_output(profile,None)
}

pub fn validate_with_output(profile:&Map<String,Value>,out_dir:Option<&Path>)->Result<Validated>{
    let ids:Vec<String>=serde_json::from_value(profile.get("sources").context("Missing sources")?.clone()).context("Invalid source selection")?;
    let selected=source::select(&ids)?;
    let hours=profile.get("hours").and_then(Value::as_u64).filter(|h|(1..=744).contains(h)).context("排程間隔必須為 1–744 的整數小時。")? as u32;
    let dir=match out_dir {
        Some(path)=>match path.to_str() {
            Some(value)=>compiler::expand_home(value),
            None=>path.to_owned(),
        },
        None=>{
            let value=profile.get("directory").and_then(Value::as_str)
                .filter(|v|!v.trim().is_empty()).context("請選擇本機輸出目錄。")?;
            compiler::expand_home(value)
        }
    };
    let root=resolve_root(&dir)?;
    if let Some(manual)=profile.get("mihomo").and_then(Value::as_str).map(str::trim).filter(|s|!s.is_empty()){
        ensure!(compiler::expand_home(manual).is_absolute(),"備援執行檔必須為絕對路徑。");
    }
    for path in merge::OUTPUTS{publish::checked_target(&root,path)?;}
    if !root.join(".local-mrs").is_file() && merge::OUTPUTS.iter().any(|p|root.join(p).exists()){
        ensure!(profile.get("takeover_root").and_then(Value::as_str).is_some_and(|v|Path::new(v)==root),"輸出目錄已有 MRS；須先切換為 file provider 並確認接管。");
    }
    if settings::notify_mrs(profile) || settings::notify_warp(profile){
        controller::normalize_url(profile.get("controller_url").and_then(Value::as_str).unwrap_or(controller::DEFAULT_URL))?;
    }
    Ok(Validated{root,selected,hours})
}

fn custom_sources(root:&Path)->Result<BTreeMap<String,Vec<u8>>>{
    let mut result=BTreeMap::new();
    for (category,default) in [
        ("security",include_bytes!("../../../../rules/security/custom.txt").as_slice()),
        ("privacy",include_bytes!("../../../../rules/privacy/custom.txt").as_slice()),
        ("ads",include_bytes!("../../../../rules/ads/custom.txt").as_slice()),
    ]{
        let relative=format!("rules/{category}/custom.txt");
        // The category directory has already been checked by validate().
        let target=root.join(&relative);
        if !target.exists(){
            source::atomic_write(&target,default)?;
        }
        result.insert(relative,fs::read(target)?);
    }
    Ok(result)
}

pub struct Outcome{pub root:PathBuf,pub pending:Vec<String>}

fn build_local(valid:&Validated,work:&Path,cache:&Path,exe:&Path,builder:&Path,fetcher:&impl Fetcher,converter:&impl Converter,sink:&mut impl Sink)->Result<()>{
    let root=&valid.root;
    let mut prepared=build::fetch(&valid.selected,work,cache,fetcher,sink)?;
    let custom=custom_sources(root)?;
    let fingerprint=Fingerprint::from_inputs(&valid.selected,&prepared.inputs,&custom,exe,builder)?;
    if provenance::current_build(root,&fingerprint,&prepared.inputs){
        sink.emit("Local MRS: unchanged inputs and verified outputs; skipped merge/compile")?;
        return Ok(());
    }
    let manifest=build::compile(&mut prepared,&valid.selected,&custom,&fingerprint,root,work,converter,sink)?;
    let stage=prepared.stage.path();
    let mut paths:Vec<String>=manifest.inputs.iter().map(|i|i.source_snapshot_path.clone()).collect();
    paths.extend([HASHES,MANIFEST,"mrs-overlap.md","mrs-skipped.md","local-mrs.yaml"].into_iter().map(str::to_owned));
    paths.extend(manifest.outputs.iter().map(|o|o.path.clone()));
    source::atomic_write(&stage.join(".local-mrs"),b"")?;
    // Preserve existing marker contents if any, matching Python's touch().
    if !root.join(".local-mrs").is_file(){paths.push(".local-mrs".into());}
    paths.push(STATE.into()); // publish build state last
    let changed=publish::publish(stage,root,&paths,work)?;
    sink.emit(&format!("Local MRS: {} sources, {changed} changed files",valid.selected.len()))?;
    Ok(())
}

pub fn run(profile:Option<Map<String,Value>>,on_message:impl FnMut(&str))->Result<Outcome>{
    run_with_output(profile,None,on_message)
}

/// An explicit output directory overrides the profile for this execution only.
pub fn run_with_output(profile:Option<Map<String,Value>>,out_dir:Option<&Path>,on_message:impl FnMut(&str))->Result<Outcome>{
    let base=logging::local_data_root()?.join("local-mrs");
    fs::create_dir_all(&base)?;
    let _lock=BuildLock::acquire(&base.join("build.lock"))?;
    // Lock before opening (truncating) the shared last-run log.
    let mut log=Capture::open(LogKind::Mrs,None,false,on_message)?;
    let work=base.join("work");
    log.emit(&Local::now().to_rfc3339())?;
    let result=(||->Result<Outcome>{
        publish::cleanup_workspace(&work,&mut log)?;
        let profile=match profile{Some(p)=>p,None=>settings::load_profile(&settings::profile_path()?)?};
        let valid=validate_with_output(&profile,out_dir)?;
        log.emit(&format!("Output: {}",valid.root.display()))?;
        fs::create_dir_all(&valid.root)?;
        publish::cleanup_legacy(&valid.root)?;
        fs::create_dir_all(&work)?;
        let exe=compiler::resolve(&profile,&work,&mut log)?;
        let builder=std::env::current_exe()?;
        let fetcher=HttpFetcher::new()?;
        let converter=ExternalConverter{executable:&exe};
        build_local(&valid,&work,&base.join("cache"),&exe,&builder,&fetcher,&converter,&mut log)?;
        // Remove successful staging and committed transaction before notification.
        publish::cleanup_workspace(&work,&mut log)?;
        let pending=controller::refresh(&profile,Kind::Rules,&PROVIDERS,settings::notify_mrs(&profile),&mut log);
        if pending.is_empty(){log.emit("MRS build valid; Controller refresh complete or disabled")?;}
        else{log.emit(&format!("MRS build valid; Controller pending: {}",pending.join(", ")))?;}
        Ok(Outcome{root:valid.root,pending})
    })();
    if let Err(error)=&result{
        let _=log.emit(&format!("Local MRS failed: {error:#}"));
        if let Err(cleanup)=publish::cleanup_workspace(&work,&mut log){
            let _=log.emit(&format!("Local MRS recovery failed; workspace retained: {cleanup:#}"));
        }
    }
    result
}

pub fn run_cli(out_dir:Option<&Path>)->i32{
    match run_with_output(None,out_dir,|_|{}){
        Ok(outcome) if outcome.pending.is_empty()=>0,
        Ok(_)=>3,
        Err(e) if e.chain().any(|cause|cause.is::<std::io::Error>())=>2,
        Err(_)=>1,
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::Cell;
    struct Log;
    impl Sink for Log{fn emit(&mut self,_:&str)->Result<()>{Ok(())}}
    struct Mock{calls:Cell<usize>}
    impl Fetcher for Mock{
        fn fetch(&self,s:&Source,_:u32,_:&mut dyn Sink)->Result<Vec<u8>>{
            Ok(if s.behavior()=="ipcidr"{b"8.8.8.8\n1.1.1.1\n".to_vec()}else{format!("{}.example\nshared.example\n",s.name()).into_bytes()})
        }
    }
    impl Converter for Mock{
        fn convert(&self,_:&str,_:&Path,target:&Path,_:&mut dyn Sink)->Result<()>{
            self.calls.set(self.calls.get()+1);fs::write(target,b"MOCK-MRS")?;Ok(())
        }
    }
    #[test]
    fn output_override_is_run_local_and_checks_takeover()->Result<()>{
        let d=tempfile::tempdir()?;
        let configured=d.path().join("configured");
        let override_dir=d.path().join("override");
        let profile:Map<String,Value>=serde_json::from_value(serde_json::json!({
            "directory":configured,"sources":["security-threat","security-ip-hagezi","privacy-native-apple","ads-popup"],
            "hours":2,"notify_controller":false
        }))?;
        let expected=dunce::canonicalize(d.path())?;
        assert_eq!(validate(&profile)?.root,expected.join("configured"));
        assert_eq!(validate_with_output(&profile,Some(&override_dir))?.root,expected.join("override"));
        assert_eq!(validate(&profile)?.root,expected.join("configured"));
        assert!(validate_with_output(&profile,Some(Path::new("relative"))).is_err());
        let existing=override_dir.join(merge::OUTPUTS[0]);
        fs::create_dir_all(existing.parent().unwrap())?;
        fs::write(existing,b"existing")?;
        assert!(validate_with_output(&profile,Some(&override_dir)).is_err());
        let mut approved=profile.clone();
        approved.insert("takeover_root".into(),serde_json::to_value(expected.join("override"))?);
        assert_eq!(validate_with_output(&approved,Some(&override_dir))?.root,expected.join("override"));
        Ok(())
    }
    #[test]
    fn validates_and_rebuilds_tampered_cache()->Result<()>{
        let d=tempfile::tempdir()?;let root=d.path().join("live");fs::create_dir(&root)?;
        let work=d.path().join("work");let cache=d.path().join("cache");
        let profile:Map<String,Value>=serde_json::from_value(serde_json::json!({
            "directory":root,"sources":["security-threat","security-ip-hagezi","privacy-native-apple","ads-popup"],
            "hours":2,"notify_controller":false
        }))?;
        let valid=validate(&profile)?;
        let exe=d.path().join("mock.exe");fs::write(&exe,b"test")?;
        let mock=Mock{calls:Cell::new(0)};
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log)?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),4);
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log)?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),4);
        fs::write(valid.root.join(merge::OUTPUTS[0]),b"tampered")?;
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log)?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),8);
        assert_eq!(fs::read(valid.root.join(merge::OUTPUTS[0]))?,b"MOCK-MRS");
        Ok(())
    }
}
