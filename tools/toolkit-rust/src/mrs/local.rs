//! Shared local build entry point for scheduler and future GUI.
use anyhow::{ensure,Context,Result};
use chrono::Local;
use serde_json::{Map,Value};
use std::{collections::BTreeMap,fs,path::{Component,Path,PathBuf},time::Instant};
use crate::{controller::{self,Kind},logging::{self,Capture,LogKind,Sink},settings};
use super::{build,compiler,summary,merge::{self,Converter,ExternalConverter},provenance::{self,Fingerprint,STATE,MANIFEST,HASHES},publish::{self,BuildLock},source::{self,Fetcher,Source,HttpFetcher}};

const PROVIDERS:[(&str,&str);4]=[
    ("rules/security/mrs/combined.mrs","combined-security"),
    ("rules/security/mrs/combined-ip.mrs","combined-security-ip"),
    ("rules/privacy/mrs/combined.mrs","combined-privacy"),
    ("rules/ads/mrs/combined.mrs","combined-ads"),
];

// Keep notification state private and scoped to the output directory.
// A missing state starts from the pre-build files, not a full refresh.
type ProviderHashes=BTreeMap<String,String>;
fn provider_hashes(root:&Path)->Result<ProviderHashes>{
    let mut hashes=BTreeMap::new();
    for (path,name) in PROVIDERS{
        let target=publish::checked_target(root,path)?;
        if target.is_file(){hashes.insert(name.into(),provenance::file_digest(&target)?);}
    }
    Ok(hashes)
}
fn changed_providers(previous:&ProviderHashes,current:&ProviderHashes)->Vec<&'static str>{
    PROVIDERS.iter().filter_map(|&(_,name)|
        (current.contains_key(name)&&previous.get(name)!=current.get(name)).then_some(name)
    ).collect()
}
fn notification_baseline(path:&Path,root:&Path)->Result<ProviderHashes>{
    match fs::read(path){
        Ok(raw)=>Ok(serde_json::from_slice(&raw).context("Invalid MRS Controller notification state")?),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            let hashes=provider_hashes(root)?;
            provenance::write_json(path,&hashes)?;
            Ok(hashes)
        }
        Err(e)=>Err(e.into()),
    }
}
fn refresh_changed(profile:&Map<String,Value>,root:&Path,state:&Path,mut baseline:ProviderHashes,sink:&mut impl Sink)->Result<Vec<String>>{
    let current=provider_hashes(root)?;
    let names=changed_providers(&baseline,&current);
    if !settings::notify_mrs(profile){
        // Disabled means no notifications or deferred updates for this run.
        provenance::write_json(state,&current)?;
        return Ok(Vec::new());
    }
    if names.is_empty(){return Ok(Vec::new());}
    let pending=controller::refresh(profile,Kind::Rules,&names,true,sink);
    for name in names{
        if !pending.iter().any(|p|p==name){
            if let Some(hash)=current.get(name){baseline.insert(name.to_owned(),hash.clone());}
        }
    }
    provenance::write_json(state,&baseline)?;
    Ok(pending)
}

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
    let selected=source::select_profile(profile.get("sources").context("Missing sources")?)?;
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

/// Clean only known, verified files published by an older local Toolkit.
/// Never recursively delete sources/ or tools/, which can contain user data.
fn cleanup_old_metadata(root:&Path,sink:&mut impl Sink){
    if let Err(e)=remove_old_metadata(root,sink){
        let _=sink.emit(&format!("[WARN] Old local MRS metadata retained: {e:#}"));
    }
}
fn remove_old_metadata(root:&Path,sink:&mut impl Sink)->Result<()>{
    if !root.join(".local-mrs").is_file(){return Ok(());}
    let old_path=publish::checked_target(root,MANIFEST)?;
    if !old_path.is_file(){return Ok(());}
    let old:provenance::Manifest=serde_json::from_slice(&fs::read(&old_path)?)?;
    ensure!(old.schema==2,"Unrecognized old manifest");
    let catalog=source::catalog()?;
    ensure!(!old.inputs.is_empty(),"Empty old manifest");
    let mut names=std::collections::BTreeSet::new();
    for input in &old.inputs{
        ensure!(names.insert(&input.name),"Duplicate old input");
        ensure!(catalog.iter().any(|s|s.name()==input.name && s.format()==input.format && s.matches_archived_url(&input.source_url)),"Unrecognized old input: {}",input.name);
        input.snapshot_path()?;
    }
    let old_hashes:BTreeMap<String,String>=old.inputs.iter().map(|i|(i.name.clone(),i.source_sha256.clone())).collect();
    let hash_path=publish::checked_target(root,HASHES)?;
    let state_path=publish::checked_target(root,STATE)?;
    // Validate ownership before removing any of the legacy files.
    if hash_path.exists(){
        let hashes:BTreeMap<String,String>=serde_json::from_slice(&fs::read(&hash_path)?)?;
        ensure!(hashes==old_hashes,"Legacy source hashes differ");
    }
    if state_path.exists(){
        let state:Fingerprint=serde_json::from_slice(&fs::read(&state_path)?)?;
        ensure!(state.sources==old_hashes,"Legacy build state differs");
    }
    for input in &old.inputs{
        let path=publish::checked_target(root,input.snapshot_path()?)?;
        if !path.exists(){continue;}
        if input.verify(root).is_ok(){fs::remove_file(path)?;}
        else{sink.emit(&format!("[WARN] Modified legacy source retained: {}",path.display()))?;}
    }
    for path in [state_path,hash_path,old_path]{if path.is_file(){fs::remove_file(path)?;}}
    for directory in ["sources/mrs","sources","tools"]{
        // Non-recursive: shared, modified, or unrelated files are retained.
        let _=fs::remove_dir(root.join(directory));
    }
    sink.emit("Local MRS: removed verified legacy source/metadata copies")?;
    Ok(())
}

fn build_local(valid:&Validated,work:&Path,cache:&Path,exe:&Path,builder:&Path,fetcher:&impl Fetcher,converter:&impl Converter,sink:&mut impl Sink,changes:&mut Vec<summary::Change>)->Result<()>{
    let root=&valid.root;
    let mut prepared=build::fetch(&valid.selected,work,cache,fetcher,sink)?;
    let custom=custom_sources(root)?;
    let fingerprint=Fingerprint::from_inputs(&valid.selected,&prepared.inputs,&custom,exe,builder)?;
    let metadata=provenance::metadata_directory(cache,root);
    if provenance::current_build(root,&metadata,&fingerprint,&prepared.inputs){
        sink.emit("Local MRS: unchanged inputs and verified outputs; skipped merge/compile")?;
        prepared.save_cache(sink);
        cleanup_old_metadata(root,sink);
        return Ok(());
    }
    let mut manifest=build::compile(&mut prepared,&valid.selected,&custom,root,work,converter,sink)?;
    let stage=prepared.stage.path();
    let mut paths:Vec<String>=["mrs-overlap.md","mrs-skipped.md","local-mrs.yaml"].into_iter().map(str::to_owned).collect();
    paths.extend(manifest.outputs.iter().map(|o|o.path.clone()));
    source::atomic_write(&stage.join(".local-mrs"),b"")?;
    // Preserve existing marker contents if any, matching Python's touch().
    if !root.join(".local-mrs").is_file(){paths.push(".local-mrs".into());}
    let changed=publish::publish(stage,root,&paths,work)?;
    *changes=summary::changes(&changed,stage,work,converter,sink);
    prepared.save_cache(sink);
    // A failed private metadata write cannot invalidate already committed MRS.
    // The next run will rebuild if metadata is incomplete or inconsistent.
    if let Err(error)=provenance::save_metadata(&metadata,&mut manifest,&fingerprint){
        sink.emit(&format!("[WARN] MRS valid; private build metadata not saved: {error:#}"))?;
    }else{cleanup_old_metadata(root,sink);}
    sink.emit(&format!("Local MRS: {} sources, {} changed files",valid.selected.len(),changed.len()))?;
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
    let started=Instant::now();
    let mut record=summary::Record{started:Local::now().to_rfc3339(),duration_secs:0,
        trigger:if profile.is_some(){"gui"}else{"cli"}.into(),root:None,sources:None,
        status:"failed".into(),phase:"prepare".into(),pending:0,changes:vec![]};
    let result=(||->Result<Outcome>{
        log.emit(&record.started)?;
        publish::cleanup_workspace(&work,&mut log)?;
        let profile=match profile{Some(p)=>p,None=>settings::load_profile(&settings::profile_path()?)?};
        record.phase="validate".into();
        let valid=validate_with_output(&profile,out_dir)?;
        record.root=Some(valid.root.clone());record.sources=Some(valid.selected.len());
        log.emit(&format!("Output: {}",valid.root.display()))?;
        fs::create_dir_all(&valid.root)?;
        publish::cleanup_legacy(&valid.root)?;
        fs::create_dir_all(&work)?;
        record.phase="compiler".into();
        let exe=compiler::resolve(&profile,&work,&mut log)?;
        let builder=std::env::current_exe()?;
        let cache=base.join("cache");
        if let Err(e)=source::prune_caches(&cache,profile.get("sources").context("Missing sources")?,&mut log){
            log.emit(&format!("WARNING: source cache cleanup failed: {e}"))?;
        }
        let fetcher=HttpFetcher::with_auth(crate::source_auth::request)?;
        let converter=ExternalConverter{executable:&exe};
        record.phase="build".into();
        let notify_state=provenance::metadata_directory(&cache,&valid.root).join("controller-notified.json");
        let baseline=notification_baseline(&notify_state,&valid.root)?;
        build_local(&valid,&work,&base.join("cache"),&exe,&builder,&fetcher,&converter,&mut log,&mut record.changes)?;
        record.phase="cleanup".into();
        // Remove successful staging and committed transaction before notification.
        publish::cleanup_workspace(&work,&mut log)?;
        record.phase="controller".into();
        let pending=refresh_changed(&profile,&valid.root,&notify_state,baseline,&mut log)?;
        if pending.is_empty(){log.emit("MRS build valid; Controller refresh complete or disabled")?;}
        else{log.emit(&format!("MRS build valid; Controller pending: {}",pending.join(", ")))?;}
        record.pending=pending.len();
        Ok(Outcome{root:valid.root,pending})
    })();
    if let Err(error)=&result{
        let _=log.emit(&format!("Local MRS failed: {error:#}"));
        if let Err(cleanup)=publish::cleanup_workspace(&work,&mut log){
            let _=log.emit(&format!("Local MRS recovery failed; workspace retained: {cleanup:#}"));
        }
    }
    if result.is_ok(){
        record.status=if record.changes.is_empty(){"unchanged"}else{"updated"}.into();
        record.phase="done".into();
    }
    record.duration_secs=started.elapsed().as_secs();
    if let Err(error)=summary::append(record){
        let _=log.emit(&format!("[WARN] MRS summary history not saved: {error:#}"));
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
    fn provider_notifications_only_changed_or_pending()->Result<()>{
        let d=tempfile::tempdir()?;
        let root=d.path().join("live");
        fs::create_dir(&root)?;
        let state=d.path().join("private/controller-notified.json");
        for (path,_) in PROVIDERS{
            let target=root.join(path);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::write(target,b"old")?;
        }
        let baseline=notification_baseline(&state,&root)?;
        assert!(changed_providers(&baseline,&provider_hashes(&root)?).is_empty());
        fs::write(root.join(PROVIDERS[1].0),b"new")?;
        assert_eq!(changed_providers(&baseline,&provider_hashes(&root)?),vec!["combined-security-ip"]);
        fs::write(root.join("local-mrs.yaml"),b"metadata")?;
        assert_eq!(changed_providers(&notification_baseline(&state,&root)?,&provider_hashes(&root)?),vec!["combined-security-ip"]);
        let mut profile=Map::new();
        profile.insert("notify_controller".into(),Value::Bool(false));
        assert!(refresh_changed(&profile,&root,&state,baseline,&mut Log)?.is_empty());
        assert!(changed_providers(&notification_baseline(&state,&root)?,&provider_hashes(&root)?).is_empty());
        Ok(())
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
    fn legacy_cleanup_preserves_unrelated_and_modified_files()->Result<()>{
        let d=tempfile::tempdir()?;let root=d.path();
        fs::write(root.join(".local-mrs"),b"")?;
        let sources=source::select(&["security-threat".into(),"security-ip-hagezi".into(),"privacy-native-apple".into(),"ads-popup".into()])?;
        let inputs:Vec<_>=sources.iter().map(|s|provenance::Input::record(s,b"legacy source data",root)).collect::<Result<_>>()?;
        let verified=root.join(inputs[0].snapshot_path()?);
        let modified=root.join(inputs[1].snapshot_path()?);
        fs::write(&modified,b"user modified")?;
        let hashes:BTreeMap<_,_>=inputs.iter().map(|i|(i.name.clone(),i.source_sha256.clone())).collect();
        provenance::write_json(&root.join(HASHES),&hashes)?;
        provenance::write_json(&root.join(MANIFEST),&provenance::Manifest{schema:2,inputs,outputs:vec![]})?;
        fs::write(root.join("tools/keep.txt"),b"user data")?;
        fs::write(root.join("sources/mrs/keep.txt"),b"user data")?;
        remove_old_metadata(root,&mut Log)?;
        assert!(!verified.exists());
        assert_eq!(fs::read(modified)?,b"user modified");
        assert!(!root.join(MANIFEST).exists());
        assert!(root.join("tools/keep.txt").is_file());
        assert!(root.join("sources/mrs/keep.txt").is_file());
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
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log,&mut Vec::new())?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),4);
        assert!(!valid.root.join("sources").exists());
        assert!(!valid.root.join("tools").exists());
        let metadata=provenance::metadata_directory(&cache,&valid.root);
        let manifest:provenance::Manifest=serde_json::from_slice(&fs::read(metadata.join(MANIFEST))?)?;
        assert_eq!(manifest.schema,3);
        assert!(manifest.inputs.iter().all(|i|i.source_snapshot_path.is_none()));
        assert!(metadata.join(STATE).is_file());
        assert_ne!(metadata,provenance::metadata_directory(&cache,&valid.root.join("other")));
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log,&mut Vec::new())?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),4);
        fs::write(valid.root.join(merge::OUTPUTS[0]),b"tampered")?;
        build_local(&valid,&work,&cache,&exe,&exe,&mock,&mock,&mut Log,&mut Vec::new())?;
        publish::cleanup_workspace(&work,&mut Log)?;
        assert_eq!(mock.calls.get(),8);
        assert_eq!(fs::read(valid.root.join(merge::OUTPUTS[0]))?,b"MOCK-MRS");
        Ok(())
    }
}
