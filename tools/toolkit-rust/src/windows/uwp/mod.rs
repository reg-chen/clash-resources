//! Lossless UWP Loopback inventory and separately verified, same-account restore.
mod native;
use anyhow::{ensure,Context,Result};
use chrono::Utc;
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};
use crate::settings;
const CACHE_KEY:&str="uwp_backup";
use crate::providers::output::atomic_write;
use super::elevation;
const TYPE:&str="UWP-LoopbackExemptions";
const MAX:usize=10_000;

#[derive(Clone,Debug,Default,Serialize,Deserialize)]
#[serde(rename_all="PascalCase")]
pub struct Identity{
    #[serde(default)] pub package_family_name:String,
    #[serde(default)] pub app_container_name:String,
    #[serde(default)] pub display_name:String,
    #[serde(default)] pub package_full_name:String,
    // Source SID is an observation for exact inventory comparison, never
    // authority to add an exemption on this or any other machine.
    #[serde(default,rename="ObservedSID",skip_serializing_if="String::is_empty")] pub observed_sid:String,
    #[serde(default,skip_serializing_if="is_false")] pub observation_only:bool,
}
fn is_false(value:&bool)->bool{!*value}
impl Identity{
    fn identity_key(&self)->String{if self.app_container_name.trim().is_empty(){String::new()}else{self.app_container_name.to_lowercase()}}
    fn key(&self)->String{if self.observed_sid.is_empty(){self.identity_key()}else{format!("sid:{}",self.observed_sid)}}
    fn portable(&self)->bool{!self.observation_only&&!self.identity_key().is_empty()&&!self.package_family_name.is_empty()}
}
#[derive(Clone,Debug)]
pub(crate) struct Installed{pub sid:String,pub identity:Identity}
fn valid_sid(sid:&str)->bool{
    let sid=sid.to_ascii_uppercase();
    let rest=sid.strip_prefix("S-1-15-2-").or_else(||sid.strip_prefix("S-1-15-7-"));
    rest.is_some_and(|s|s.split('-').all(|p|!p.is_empty()&&p.bytes().all(|b|b.is_ascii_digit())))
}
fn parse_rows(value:&Value,schema:u32)->Result<Vec<Identity>>{
    let items=value.as_array().context("UWP Loopback 備份清單格式無效。")?;
    ensure!(items.len()<=MAX,"UWP Loopback 備份清單過長");
    let mut result=Vec::new();let mut seen=BTreeSet::new();let mut portable_seen=BTreeSet::new();
    for item in items{
        ensure!(item.is_object(),"UWP Loopback 清單包含無效項目");
        let mut id:Identity=serde_json::from_value(item.clone())?;
        ensure!([&id.package_family_name,&id.app_container_name,&id.display_name,&id.package_full_name].iter().all(|s|s.chars().count()<=2048),"無效 App 身分");
        // Legacy schemas have no trusted observation field. Schema 0 is the
        // privileged restore ticket, which must never accept observations.
        if matches!(schema,1|2){id.observed_sid.clear();id.observation_only=false;}
        if !id.observed_sid.is_empty(){
            ensure!(id.observed_sid.len()<=184&&valid_sid(&id.observed_sid),"無效的擷取 SID");
            id.observed_sid=id.observed_sid.to_ascii_uppercase();
        }
        match schema{
            0=>ensure!(!id.observation_only&&id.observed_sid.is_empty()&&!id.identity_key().is_empty(),"無效或僅供比對的還原身分"),
            1=>ensure!(item.get("SID").and_then(Value::as_str).is_some_and(valid_sid),"舊版備份包含無效 SID"),
            2=>ensure!(id.portable(),"可攜式備份缺少 App 身分"),
            3=>ensure!(!id.observed_sid.is_empty()&&(id.observation_only||id.portable()),"完整備份缺少有效 SID 或可攜身分"),
            _=>anyhow::bail!("不支援的 Loopback 備份版本")
        }
        let key=id.key();
        if schema!=0{ensure!(key.is_empty()||seen.insert(key),"重複 AppContainer 身分");}
        if schema==0||(schema==3&&id.portable()){
            ensure!(portable_seen.insert((id.identity_key(),id.package_family_name.to_ascii_lowercase())),"重複可攜式 AppContainer 身分");
        }
        result.push(id);
    }
    Ok(result)
}
fn read_json(path:&Path)->Result<Value>{
    ensure!(fs::metadata(path)?.len()<=32*1024*1024,"UWP JSON too large");
    let raw=fs::read(path)?;
    Ok(serde_json::from_slice(raw.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(&raw))?)
}
fn write_json(path:&Path,value:&impl Serialize)->Result<()>{
    let mut data=serde_json::to_vec_pretty(value)?;data.push(b'\n');atomic_write(path,&data)
}
pub fn read_backup(path:&Path)->Result<Vec<Identity>>{
    backup_rows(&read_json(path)?)
}
fn backup_rows(data:&Value)->Result<Vec<Identity>>{
    ensure!(data.get("Type").and_then(Value::as_str)==Some(TYPE),"這不是 UWP Loopback 勾選項目的備份。");
    let schema=data.get("Schema").and_then(Value::as_u64).filter(|n|matches!(n,1|2|3)).context("不支援的 UWP Loopback JSON Schema")?;
    let rows=parse_rows(data.get("Exemptions").context("Missing exemptions")?,schema as u32)?;
    if schema==3{
        ensure!(data["UnresolvedCount"].as_u64()==Some(rows.iter().filter(|r|r.observation_only).count() as u64),"僅比對項目數量與備份不一致");
    }
    Ok(rows)
}
fn local_match<'a>(id:&Identity,installed:&'a [Installed])->Option<&'a Installed>{
    let key=id.identity_key();if id.observation_only||key.is_empty(){return None;}
    let mut matches=installed.iter().filter(|r|r.identity.identity_key()==key&&(id.package_family_name.is_empty()||id.package_family_name.eq_ignore_ascii_case(&r.identity.package_family_name)));
    let first=matches.next()?;if matches.next().is_some(){None}else{Some(first)}
}
#[derive(Debug,Serialize,Deserialize)]
#[serde(rename_all="PascalCase")]
pub struct BackupResult{pub total:usize,pub recognized:usize,pub unresolved:usize,pub duplicates:usize}
fn capture_rows(active:&BTreeSet<String>,installed:&[Installed],labels:&[Installed])->(Vec<Identity>,BackupResult){
    let mut records=Vec::with_capacity(active.len());
    let mut recognized=0;let mut duplicates=0;
    for sid in active{
        let mut identity=current_label(sid,installed,labels);
        // A portable row requires a unique verified local identity, not a
        // name from the registry or an unverified package label.
        let verified=installed.iter().find(|r|&r.sid==sid).filter(|r|r.identity.portable());
        let portable=verified.is_some_and(|r|local_match(&r.identity,installed).is_some_and(|matched|matched.sid==*sid));
        if portable{
            let verified=&verified.unwrap().identity;
            identity.app_container_name=verified.app_container_name.clone();
            identity.package_family_name=verified.package_family_name.clone();
            recognized+=1;
        }else if verified.is_some(){duplicates+=1;}
        identity.observed_sid=sid.clone();
        identity.observation_only=!portable;
        records.push(identity);
    }
    let result=BackupResult{total:active.len(),recognized,unresolved:active.len()-recognized,duplicates};
    (records,result)
}
fn backup_stage(path:&Path)->Result<BackupResult>{
    let active=native::enabled()?;
    let (installed,labels,_warning)=native::inventory()?;
    let (rows,result)=capture_rows(&active,&installed,&labels);
    let value=json!({"Schema":3,"Type":TYPE,"ExportedAt":Utc::now().to_rfc3339(),"UnresolvedCount":result.unresolved,"Exemptions":rows});
    let value=canonical_snapshot(&value)?;
    write_json(path,&value)?;Ok(result)
}
fn require_json(path:&Path)->Result<()>{ensure!(path.extension().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("json")),"請選擇 .json 備份檔。");Ok(())}
fn private_temp()->Result<tempfile::TempDir>{
    let root=crate::logging::local_data_root()?.join("uwp");
    fs::create_dir_all(&root)?;Ok(tempfile::Builder::new().prefix("request-").tempdir_in(root)?)
}
fn privilege_error(e:&anyhow::Error)->bool{
    e.chain().filter_map(|e|e.downcast_ref::<std::io::Error>()).any(|e|matches!(e.raw_os_error(),Some(5|1314))||e.kind()==std::io::ErrorKind::PermissionDenied)
}
fn check_login()->Result<(String,bool)>{
    let (sid,admin)=native::user_context()?;
    ensure!(native::login_matches()?,"目前執行帳號與 Windows Shell 登入帳號不同");
    Ok((sid,admin))
}
fn capture()->Result<(Value,BackupResult)>{
    let (sid,admin)=check_login()?;
    let temp=private_temp()?;let stage=temp.path().join("backup.json");
    let result=match backup_stage(&stage){
        Ok(result)=>result,
        Err(e) if privilege_error(&e)=>{
            ensure!(admin&&!native::elevated()?,"不可透過另一個管理員帳號讀取不同使用者的 App。");
            let request=temp.path().join("request.json");let report=temp.path().join("report.json");
            write_json(&request,&json!({"Type":TYPE,"RequestingUserSID":sid}))?;
            elevation::run_self(&["--uwp-loopback-backup",elevation::path_arg(&request)?,"--report",elevation::path_arg(&report)?,"--output",elevation::path_arg(&stage)?])?;
            let response=read_json(&report)?;
            ensure!(response["Errors"].as_array().is_some_and(Vec::is_empty),"提升權限備份失敗");
            serde_json::from_value(response["Result"].clone())?
        }
        Err(e)=>return Err(e)
    };
    let snapshot=canonical_snapshot(&read_json(&stage)?)?;
    let rows=backup_rows(&snapshot)?;
    ensure!(rows.len()==result.total&&rows.iter().filter(|r|r.portable()).count()==result.recognized&&rows.iter().filter(|r|r.observation_only).count()==result.unresolved,"備份與執行結果不一致");
    Ok((snapshot,result))
}

/// Schema 2 retained compatibility but omitted unresolved SIDs. Schema 3
/// preserves the complete observed set; source SIDs are not restore targets.
pub fn canonical_snapshot(data:&Value)->Result<Value>{
    let schema=data["Schema"].as_u64().filter(|s|matches!(s,2|3)).context("暫存僅支援 UWP Loopback Schema 2／3")?;
    ensure!(data["Type"]==TYPE,"無效的 UWP Loopback 暫存");
    let rows=backup_rows(data)?;
    let exported=data["ExportedAt"].as_str().context("Missing backup time")?;
    let exported=chrono::DateTime::parse_from_rfc3339(exported).context("Invalid backup time")?;
    let unresolved=data["UnresolvedCount"].as_u64().context("Invalid unresolved count")?;
    ensure!(unresolved<=u32::MAX as u64,"Invalid unresolved count");
    if schema==3{
        ensure!(unresolved==rows.iter().filter(|r|r.observation_only).count() as u64,"僅比對項目數量與備份不一致");
    }
    Ok(json!({"Schema":schema,"Type":TYPE,"ExportedAt":exported.to_rfc3339(),"UnresolvedCount":unresolved,"Exemptions":rows}))
}
#[derive(Serialize)]
#[serde(rename_all="PascalCase")]
pub struct CacheStatus{pub exported_at:String,pub recognized:usize,pub unresolved:u64,pub unrecorded:u64}
fn snapshot_status(value:&Value)->Result<CacheStatus>{
    let rows=backup_rows(value)?;
    let unresolved=value["UnresolvedCount"].as_u64().context("Invalid unresolved count")?;
    let legacy=value["Schema"]==2;
    Ok(CacheStatus{
        exported_at:value["ExportedAt"].as_str().context("Missing backup time")?.to_owned(),
        recognized:rows.iter().filter(|r|r.portable()).count(),
        unresolved:if legacy{0}else{unresolved},
        unrecorded:if legacy{unresolved}else{0}
    })
}
pub fn cached_from(config:&serde_json::Map<String,Value>)->Result<Option<Value>>{
    config.get(CACHE_KEY).map(canonical_snapshot).transpose()
}
pub fn put_cached(config:&mut serde_json::Map<String,Value>,value:&Value)->Result<()>{
    config.insert(CACHE_KEY.into(),canonical_snapshot(value)?);Ok(())
}
fn cached()->Result<Option<Value>>{cached_from(&settings::load_settings()?)}
pub fn cache_status()->Result<Option<CacheStatus>>{
    cached()?.as_ref().map(snapshot_status).transpose()
}
pub fn refresh_cache()->Result<CacheStatus>{
    // Capture and validate first; a failed native read, UAC cancellation,
    // or write never replaces a previously valid snapshot.
    let (snapshot,_)=capture()?;
    let mut config=settings::load_settings()?;
    put_cached(&mut config,&snapshot)?;
    let status=snapshot_status(&snapshot)?;
    settings::save_settings(&config)?;
    Ok(status)
}
pub fn export_cached(path:&Path)->Result<CacheStatus>{
    require_json(path)?;
    let snapshot=match cached()?{
        Some(value)=>value,
        None=>{refresh_cache()?;cached()?.context("Missing refreshed backup")?}
    };
    crate::settings_backup::write(path,&snapshot)?;
    snapshot_status(&snapshot)
}
pub fn backup(path:&Path)->Result<BackupResult>{
    require_json(path)?;
    let (snapshot,result)=capture()?;
    crate::settings_backup::write(path,&snapshot)?;
    Ok(result)
}

#[derive(Serialize)]
#[serde(rename_all="PascalCase")]
pub struct Preview{
    #[serde(flatten)]pub identity:Identity,pub key:String,
    #[serde(rename="TargetSID")]pub target_sid:String,
    pub status:String
}
pub fn restore_preview(path:&Path)->Result<Vec<Preview>>{
    preview_rows(read_backup(path)?)
}
pub fn preview_cached()->Result<Vec<Preview>>{
    preview_rows(backup_rows(&cached()?.context("尚未暫存 UWP Loopback 備份")?)?)
}
fn preview_rows(rows:Vec<Identity>)->Result<Vec<Preview>>{
    check_login()?;
    let (installed,active)=(native::installed()?,native::enabled()?);
    Ok(restore_previews(rows,&installed,&active))
}
fn restore_previews(rows:Vec<Identity>,installed:&[Installed],active:&BTreeSet<String>)->Vec<Preview>{
    rows.into_iter().enumerate().map(|(i,id)|{
        let key=id.key();let found=local_match(&id,installed);
        let observed=found.is_none()&&active.contains(&id.observed_sid);
        let status=match found{None if observed=>"existing",None if id.observation_only=>"observation",None=>"missing",Some(r) if active.contains(&r.sid)=>"existing",Some(_)=>"available"};
        let target_sid=found.map(|r|r.sid.clone()).unwrap_or_else(||if observed{id.observed_sid.clone()}else{String::new()});
        let identity=found.map(|r|r.identity.clone()).unwrap_or(id);
        Preview{identity,key:if key.is_empty(){format!("unresolved:{i}")}else{key},target_sid,status:status.into()}
    }).collect()
}
#[derive(Serialize)]
#[serde(rename_all="PascalCase")]
pub struct Comparison{pub rows:Vec<Preview>,pub warning:Option<String>}
fn current_label(sid:&str,installed:&[Installed],labels:&[Installed])->Identity{
    let mut id=installed.iter().find(|r|r.sid==sid).map(|r|r.identity.clone()).unwrap_or_default();
    if let Some(label)=labels.iter().find(|r|r.sid==sid){
        // These are display-only enrichments. Matching/restoring must continue
        // to use the independently verified installed inventory.
        if id.display_name.is_empty(){id.display_name=label.identity.display_name.clone();}
        if id.app_container_name.is_empty(){id.app_container_name=label.identity.app_container_name.clone();}
        if id.package_family_name.is_empty(){id.package_family_name=label.identity.package_family_name.clone();}
        if id.package_full_name.is_empty(){id.package_full_name=label.identity.package_full_name.clone();}
    }
    id
}
fn compare_rows(saved:Vec<Identity>,active:&BTreeSet<String>,installed:&[Installed],labels:&[Installed])->Vec<Preview>{
    let mut matched=BTreeSet::new();
    let mut rows=Vec::new();
    // Reserve verified active targets first so an imported observation cannot
    // consume another portable row's locally verified match.
    let verified:BTreeSet<_>=saved.iter().filter_map(|id|local_match(id,installed))
        .filter(|r|active.contains(&r.sid)).map(|r|r.sid.clone()).collect();
    for id in saved{
        let key=id.key();
        let local=local_match(&id,installed);
        let target=local.filter(|r|active.contains(&r.sid)).map(|r|r.sid.clone())
            .or_else(||(local.is_none()&&active.contains(&id.observed_sid)&&!verified.contains(&id.observed_sid)).then(||id.observed_sid.clone()))
            .filter(|sid|matched.insert(sid.clone()));
        let (identity,target_sid,status)=if let Some(sid)=target{
            let mut identity=current_label(&sid,installed,labels);
            if identity.display_name.is_empty(){identity.display_name=id.display_name.clone();}
            if identity.package_family_name.is_empty(){identity.package_family_name=id.package_family_name.clone();}
            if identity.app_container_name.is_empty(){identity.app_container_name=id.app_container_name.clone();}
            if identity.package_full_name.is_empty(){identity.package_full_name=id.package_full_name.clone();}
            identity.observed_sid=id.observed_sid;
            identity.observation_only=id.observation_only;
            (identity,sid,"same")
        }else{(id,String::new(),"cache")};
        rows.push(Preview{identity,key,target_sid,status:status.into()});
    }
    for sid in active.difference(&matched){
        let identity=current_label(sid,installed,labels);
        rows.push(Preview{identity,key:String::new(),target_sid:sid.clone(),status:"current".into()});
    }
    rows
}
pub fn compare_cached()->Result<Comparison>{
    check_login()?;
    let snapshot=cached()?;
    let saved=snapshot.as_ref().map(backup_rows).transpose()?.unwrap_or_default();
    let active=native::enabled()?;
    let (installed,labels,warning)=native::inventory()?;
    let mut warnings=warning.into_iter().collect::<Vec<_>>();
    if let Some(value)=snapshot.as_ref(){
        let count=snapshot_status(value)?.unrecorded;
        if count>0{warnings.push(format!("舊版暫存有 {count} 筆未記錄 SID；請於來源電腦重新整理並匯出。"));}
    }
    Ok(Comparison{rows:compare_rows(saved,&active,&installed,&labels),warning:if warnings.is_empty(){None}else{Some(warnings.join("；"))}})
}
fn without_cached_entry(snapshot:&Value,key:&str)->Result<Value>{
    ensure!(!key.is_empty(),"無效的暫存身分");
    let mut rows=backup_rows(snapshot)?;
    let before=rows.len();rows.retain(|row|row.key()!=key);
    ensure!(rows.len()+1==before,"暫存項目已變更，請重新比對");
    let mut updated=snapshot.clone();
    if updated["Schema"]==3{updated["UnresolvedCount"]=json!(rows.iter().filter(|r|r.observation_only).count());}
    updated["Exemptions"]=serde_json::to_value(rows)?;
    canonical_snapshot(&updated)
}
pub fn remove_cached(key:&str)->Result<CacheStatus>{
    let mut config=settings::load_settings()?;
    let snapshot=cached_from(&config)?.context("尚未暫存 UWP Loopback 備份")?;
    let updated=without_cached_entry(&snapshot,key)?;
    put_cached(&mut config,&updated)?;
    settings::save_settings(&config)?;
    snapshot_status(&updated)
}
fn remove_live(sid:&str)->Result<()>{
    ensure!(valid_sid(sid),"無效的 AppContainer SID");
    let sid=sid.to_ascii_uppercase();
    if native::enabled()?.contains(&sid){
        native::remove(&sid)?;
        ensure!(!native::enabled()?.contains(&sid),"Windows 未移除指定豁免");
    }
    Ok(())
}
pub fn elevated_remove(request:&Path,report:&Path)->i32{
    let result=ticket(request).and_then(|data|{
        ensure!(data["Action"]=="Remove","無效的移除請求");
        remove_live(data["TargetSID"].as_str().context("缺少移除 SID")?)
    });
    let (value,code)=match result{Ok(())=>(json!({"Errors":[]}),0),Err(e)=>(json!({"Errors":[e.to_string()]}),4)};
    if write_json(report,&value).is_err(){4}else{code}
}
pub fn remove_current(sid:&str)->Result<()>{
    ensure!(valid_sid(sid),"無效的 AppContainer SID");
    let (user,admin)=check_login()?;
    ensure!(admin,"目前帳號無法自行提升權限");
    if native::elevated()?{return remove_live(sid);}
    let temp=private_temp()?;let request=temp.path().join("remove.json");let report=temp.path().join("report.json");
    write_json(&request,&json!({"Type":TYPE,"Action":"Remove","RequestingUserSID":user,"TargetSID":sid}))?;
    let invoked=elevation::run_self(&["--uwp-loopback-remove",elevation::path_arg(&request)?,"--report",elevation::path_arg(&report)?]);
    if !report.is_file(){invoked?;anyhow::bail!("Loopback 移除未完成");}
    let response=read_json(&report)?;
    ensure!(response["Errors"].as_array().is_some_and(Vec::is_empty),"Loopback 移除失敗：{}",response["Errors"]);
    invoked?;Ok(())
}
#[derive(Default,Serialize,Deserialize,Debug)]
#[serde(rename_all="PascalCase")]
pub struct ApplyResult{pub total:usize,pub added:usize,pub existing:usize,pub missing_package:usize,pub errors:Vec<String>}
fn apply(rows:&[Identity])->Result<ApplyResult>{
    let installed=native::installed()?;let mut active=native::enabled()?;
    let mut result=ApplyResult{total:rows.len(),..Default::default()};
    for id in rows{
        let Some(target)=local_match(id,&installed) else{result.missing_package+=1;continue;};
        ensure!(valid_sid(&target.sid),"Invalid local AppContainer SID");
        if active.contains(&target.sid){result.existing+=1;continue;}
        match native::add(&target.sid).and_then(|_|native::enabled()){
            Ok(current) if current.contains(&target.sid)=>{active=current;result.added+=1;},
            _=>result.errors.push(format!("{}: Windows did not retain the exemption",id.app_container_name))
        }
    }
    Ok(result)
}
fn ticket(path:&Path)->Result<Value>{
    let data=read_json(path)?;
    ensure!(data["Type"].as_str()==Some(TYPE),"無效的 Loopback 請求");
    let (sid,_)=native::user_context()?;
    ensure!(data["RequestingUserSID"].as_str().is_some_and(|s|s.eq_ignore_ascii_case(&sid)),"管理員授權切換了 Windows 使用者帳號");
    ensure!(native::elevated()? && native::login_matches()?,"提權程序未取得目前登入帳號的管理員權限");
    Ok(data)
}
pub fn elevated_backup(request:&Path,report:&Path,output:&Path)->i32{
    let result=ticket(request).and_then(|_|backup_stage(output));
    let (value,code)=match result{Ok(r)=>(json!({"Result":r,"Errors":[]}),0),Err(e)=>(json!({"Result":null,"Errors":[e.to_string()]}),4)};
    if write_json(report,&value).is_err(){4}else{code}
}
pub fn elevated_apply(request:&Path,report:&Path)->i32{
    let result=ticket(request).and_then(|data|parse_rows(&data["SelectedEntries"],0)).and_then(|rows|apply(&rows));
    let result=result.unwrap_or_else(|e|ApplyResult{errors:vec![e.to_string()],..Default::default()});
    let code=if result.errors.is_empty(){0}else{4};
    if write_json(report,&result).is_err(){4}else{code}
}
pub fn restore_selected(path:&Path,selected:&[String])->Result<ApplyResult>{
    restore_rows(read_backup(path)?,selected)
}
pub fn restore_cached(selected:&[String])->Result<ApplyResult>{
    restore_rows(backup_rows(&cached()?.context("尚未暫存 UWP Loopback 備份")?)?,selected)
}
fn restore_rows(entries:Vec<Identity>,selected:&[String])->Result<ApplyResult>{
    let saved:BTreeMap<_,_>=entries.into_iter().filter(|r|!r.observation_only&&!r.identity_key().is_empty()).map(|r|(r.key(),r)).collect();
    let mut seen=BTreeSet::new();let mut rows=Vec::new();
    for key in selected{
        ensure!(seen.insert(key),"重複選取 App 身分");
        let mut identity=saved.get(key).context("選取的 App 身分不屬於這份備份")?.clone();
        // Do not even transmit the source SID to the privileged add handler.
        identity.observed_sid.clear();
        rows.push(identity);
    }
    if rows.is_empty(){return Ok(ApplyResult::default());}
    let (sid,admin)=check_login()?;ensure!(admin,"目前帳號無法自行提升權限");
    let temp=private_temp()?;let request=temp.path().join("selection.json");let report=temp.path().join("report.json");
    write_json(&request,&json!({"Type":TYPE,"RequestingUserSID":sid,"SelectedEntries":rows}))?;
    let invoked=elevation::run_self(&["--uwp-loopback-apply",elevation::path_arg(&request)?,"--report",elevation::path_arg(&report)?]);
    if !report.is_file(){invoked?;anyhow::bail!("Loopback 還原未完成");}
    let result:ApplyResult=serde_json::from_value(read_json(&report)?)?;
    ensure!(result.errors.is_empty(),"Loopback 部分項目還原失敗：{}",result.errors.join("; "));
    invoked?;Ok(result)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn cached_snapshot_is_portable_and_validated()->Result<()>{
        let snapshot=json!({"Schema":2,"Type":TYPE,"ExportedAt":"2026-12-11T00:00:00Z","UnresolvedCount":1,
            "Exemptions":[{"AppContainerName":"App","PackageFamilyName":"Family","SID":"S-1-15-2-1"}]});
        let mut config=serde_json::Map::new();
        assert!(cached_from(&config)?.is_none());
        put_cached(&mut config,&snapshot)?;
        let cached=cached_from(&config)?.unwrap();
        assert!(!cached.to_string().contains("S-1-15"));
        assert_eq!(snapshot_status(&cached)?.recognized,1);
        assert_eq!(snapshot_status(&cached)?.unresolved,0);
        assert_eq!(snapshot_status(&cached)?.unrecorded,1);
        let before=config.clone();
        let mut bad=snapshot.clone();bad["Exemptions"]=json!([{"AppContainerName":"App"}]);
        assert!(put_cached(&mut config,&bad).is_err());assert_eq!(config,before);
        let mut duplicate=snapshot.clone();duplicate["Exemptions"]=json!([snapshot["Exemptions"][0],snapshot["Exemptions"][0]]);
        assert!(canonical_snapshot(&duplicate).is_err());
        let mut empty=snapshot;empty["Exemptions"]=json!([]);
        assert_eq!(snapshot_status(&canonical_snapshot(&empty)?)?.recognized,0);
        Ok(())
    }
    #[test]
    fn union_keeps_orphans_and_cache_removal_is_portable()->Result<()>{
        let a=Identity{app_container_name:"App".into(),package_family_name:"Family".into(),..Default::default()};
        let b=Identity{app_container_name:"Other".into(),package_family_name:"OtherFamily".into(),..Default::default()};
        let installed=vec![Installed{sid:"S-1-15-2-1".into(),identity:a.clone()}];
        let active=BTreeSet::from(["S-1-15-2-1".into(),"S-1-15-2-2".into()]);
        let labels=vec![Installed{sid:"S-1-15-2-2".into(),identity:Identity{display_name:"Orphan".into(),..Default::default()}},Installed{sid:"S-1-15-2-1".into(),identity:Identity{display_name:"Local name".into(),app_container_name:"Untrusted label".into(),..Default::default()}}];
        let rows=compare_rows(vec![a.clone(),b.clone()],&active,&installed,&labels);
        assert_eq!(rows.iter().map(|r|r.status.as_str()).collect::<Vec<_>>(),vec!["same","cache","current"]);
        assert_eq!(rows[0].identity.display_name,"Local name");
        assert_eq!(rows[0].identity.app_container_name,"App");
        assert_eq!(rows[2].target_sid,"S-1-15-2-2");
        assert_eq!(rows[2].identity.display_name,"Orphan");
        let snapshot=json!({"Type":TYPE,"Schema":2,"ExportedAt":"2026-12-11T00:00:00Z","UnresolvedCount":1,"Exemptions":[a,b]});
        let updated=without_cached_entry(&snapshot,"app")?;
        assert_eq!(backup_rows(&updated)?.len(),1);
        assert_eq!(backup_rows(&updated)?[0].key(),"other");
        assert!(!updated.to_string().contains("S-1-15-"));
        assert!(without_cached_entry(&updated,"app").is_err());
        assert_eq!(compare_rows(backup_rows(&updated)?,&active,&installed,&labels).iter().filter(|r|r.status=="current").count(),2);
        Ok(())
    }
    #[test]
    fn complete_snapshot_roundtrip_and_observations_never_authorize_restore()->Result<()>{
        let active:BTreeSet<_>=(1..=60).map(|i|format!("S-1-15-2-{i}")).collect();
        let installed:Vec<_>=(1..=30).map(|i|Installed{sid:format!("S-1-15-2-{i}"),identity:Identity{
            app_container_name:format!("App{i}"),package_family_name:format!("Family{i}"),..Default::default()}}).collect();
        let labels=vec![Installed{sid:"S-1-15-2-31".into(),identity:Identity{
            app_container_name:"App1".into(),package_family_name:"Family1".into(),display_name:"Unverified label".into(),..Default::default()}}];
        let (rows,result)=capture_rows(&active,&installed,&labels);
        assert_eq!((result.total,result.recognized,result.unresolved),(60,30,30));
        let snapshot=json!({"Type":TYPE,"Schema":3,"ExportedAt":"2026-12-11T00:00:00Z","UnresolvedCount":30,"Exemptions":rows});
        let mut config=serde_json::Map::new();put_cached(&mut config,&snapshot)?;
        let exported=serde_json::to_vec(&cached_from(&config)?.unwrap())?;
        let imported:Value=serde_json::from_slice(&exported)?;
        let mut config=serde_json::Map::new();put_cached(&mut config,&imported)?;
        let snapshot=cached_from(&config)?.unwrap();let saved=backup_rows(&snapshot)?;
        assert_eq!(snapshot_status(&snapshot)?.recognized,30);
        assert_eq!(snapshot_status(&snapshot)?.unresolved,30);
        assert_eq!(snapshot_status(&snapshot)?.unrecorded,0);
        let comparison=compare_rows(saved.clone(),&active,&installed,&labels);
        assert_eq!(comparison.len(),60);
        assert!(comparison.iter().all(|r|r.status=="same"));
        // Even without enumeration labels, the unchanged live SID set is
        // sufficient to compare the exact captured observations.
        assert!(compare_rows(saved.clone(),&active,&[],&[]).iter().all(|r|r.status=="same"));
        let observed=saved.iter().find(|r|r.observed_sid=="S-1-15-2-31").unwrap();
        assert!(observed.observation_only);
        assert!(local_match(observed,&installed).is_none());
        assert!(parse_rows(&json!([observed]),0).is_err());
        let previews=restore_previews(saved.clone(),&installed,&active);
        assert!(previews.iter().all(|r|r.status=="existing"));
        let previews=restore_previews(saved.clone(),&installed,&BTreeSet::new());
        assert_eq!(previews.iter().filter(|r|r.status=="available").count(),30);
        assert_eq!(previews.iter().filter(|r|r.status=="observation").count(),30);
        let removed=without_cached_entry(&snapshot,&observed.key())?;
        assert_eq!(snapshot_status(&removed)?.unresolved,29);
        let comparison=compare_rows(backup_rows(&removed)?,&active,&installed,&labels);
        assert_eq!(comparison.iter().filter(|r|r.status=="same").count(),59);
        assert_eq!(comparison.iter().filter(|r|r.status=="current").count(),1);
        let mut changed=active.clone();changed.remove("S-1-15-2-31");
        let comparison=compare_rows(saved,&changed,&installed,&labels);
        assert_eq!(comparison.iter().filter(|r|r.status=="cache").count(),1);
        let mut invalid=snapshot.clone();invalid["UnresolvedCount"]=json!(0);
        assert!(canonical_snapshot(&invalid).is_err());
        let mut invalid=snapshot.clone();invalid["Exemptions"][0]["ObservedSID"]=json!("");
        assert!(canonical_snapshot(&invalid).is_err());
        let mut invalid=snapshot.clone();let duplicate=invalid["Exemptions"][0]["ObservedSID"].clone();
        invalid["Exemptions"][1]["ObservedSID"]=duplicate;
        assert!(canonical_snapshot(&invalid).is_err());
        Ok(())
    }
    #[test]
    fn distinct_verified_families_with_same_container_name_roundtrip()->Result<()>{
        let installed=vec![
            Installed{sid:"S-1-15-2-1".into(),identity:Identity{app_container_name:"App".into(),package_family_name:"Family1".into(),..Default::default()}},
            Installed{sid:"S-1-15-2-2".into(),identity:Identity{app_container_name:"App".into(),package_family_name:"Family2".into(),..Default::default()}}
        ];
        let active=BTreeSet::from(["S-1-15-2-1".into(),"S-1-15-2-2".into()]);
        let (rows,result)=capture_rows(&active,&installed,&[]);
        assert_eq!(result.recognized,2);
        let saved=parse_rows(&serde_json::to_value(&rows)?,3)?;
        assert!(compare_rows(saved.clone(),&active,&installed,&[]).iter().all(|r|r.status=="same"));
        assert!(parse_rows(&serde_json::to_value(&saved)?,0).is_err());
        let mut ticket=saved;for id in &mut ticket{id.observed_sid.clear();}
        assert_eq!(parse_rows(&serde_json::to_value(&ticket)?,0)?.len(),2);
        Ok(())
    }
    #[test]
    fn verified_local_match_has_priority_over_observed_sid()->Result<()>{
        let installed=vec![Installed{sid:"S-1-15-2-2".into(),identity:Identity{app_container_name:"App".into(),package_family_name:"Family".into(),..Default::default()}}];
        let portable=Identity{app_container_name:"App".into(),package_family_name:"Family".into(),observed_sid:"S-1-15-2-1".into(),..Default::default()};
        let observation=Identity{observed_sid:"S-1-15-2-2".into(),observation_only:true,..Default::default()};
        let active=BTreeSet::from(["S-1-15-2-2".into()]);
        let rows=compare_rows(vec![observation,portable],&active,&installed,&[]);
        assert_eq!(rows[0].status,"cache");
        assert_eq!(rows[1].status,"same");
        assert_eq!(rows[1].target_sid,"S-1-15-2-2");
        Ok(())
    }
    #[test]
    fn portable_identity_not_source_sid()->Result<()>{
        let rows=parse_rows(&json!([{"SID":"S-1-15-2-1","AppContainerName":"App","PackageFamilyName":"Family"}]),1)?;
        let installed=vec![Installed{sid:"S-1-15-2-999".into(),identity:Identity{app_container_name:"app".into(),package_family_name:"Family".into(),..Default::default()}}];
        assert_eq!(local_match(&rows[0],&installed).unwrap().sid,"S-1-15-2-999");
        let (items,result)=capture_rows(&BTreeSet::from(["S-1-15-2-999".into(),"S-1-15-2-88".into()]),&installed,&[]);
        assert_eq!(result.recognized,1);assert_eq!(result.unresolved,1);
        assert_eq!(items.len(),2);
        assert!(items.iter().find(|r|r.observed_sid=="S-1-15-2-88").unwrap().observation_only);
        let portable=items.iter().find(|r|!r.observation_only).unwrap();
        assert_eq!(local_match(portable,&installed).unwrap().sid,"S-1-15-2-999");
        let moved=vec![Installed{sid:"S-1-15-2-123".into(),identity:installed[0].identity.clone()}];
        assert_eq!(local_match(portable,&moved).unwrap().sid,"S-1-15-2-123");
        let mut wrong=rows[0].clone();wrong.package_family_name="wrong".into();
        assert!(local_match(&wrong,&installed).is_none());
        assert!(parse_rows(&json!([{"AppContainerName":"app"}]),2).is_err());
        Ok(())
    }
}
