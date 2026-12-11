//! One current-user scheduled executable shared by Local MRS and WARP.
//! Preserve the established Task Scheduler COM lifecycle and timing.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{ffi::{OsStr,OsString},path::PathBuf,time::Duration};
use crate::{logging,windows::powershell};

const PREFIX:&str=include_str!("prefix.ps1");
const EXECUTABLE:&str=include_str!("executable.ps1");
const COMMON:&str=include_str!("common.ps1");
const SUFFIX:&str=include_str!("suffix.ps1");
const MRS:&str=include_str!("mrs.ps1");
const WARP:&str=include_str!("warp.ps1");

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Task{Mrs,Warp}
impl Task{
    pub const fn name(self)->&'static str{
        match self{Self::Mrs=>"Clash Local MRS Refresh",Self::Warp=>"Clash WARP Refresh"}
    }
    fn script(self)->String{
        [PREFIX,EXECUTABLE,COMMON,match self{Self::Mrs=>MRS,Self::Warp=>WARP},SUFFIX].join("\n")
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum WarpMode{Monthly,Daily,Interval}
impl WarpMode{
    fn value(self)->&'static str{match self{Self::Monthly=>"monthly",Self::Daily=>"daily",Self::Interval=>"interval"}}
}

#[derive(Clone,Debug)]
pub enum Schedule{
    Mrs{hours:u32},
    Warp{out_dir:PathBuf,mode:WarpMode,time:String,interval_days:u32},
}
impl Schedule{
    fn task(&self)->Task{match self{Self::Mrs{..}=>Task::Mrs,Self::Warp{..}=>Task::Warp}}
    fn parameters(&self)->Result<Vec<(OsString,OsString)>>{
        match self{
            Self::Mrs{hours}=>{
                ensure!((1..=744).contains(hours),"排程間隔必須為 1–744 的整數小時。");
                Ok(vec![var("MRS_TASK_HOURS",hours.to_string()),var("TOOLKIT_TASK_ARGUMENTS","--mrs")])
            }
            Self::Warp{out_dir,mode,time,interval_days}=>{
                ensure!((1..=365).contains(interval_days),"排程間隔天數必須為 1 至 365 的整數。");
                ensure!(valid_clock(time),"Invalid HH:mm time");
                let path=out_dir.to_str().context("Invalid output directory encoding")?;
                ensure!(!path.trim().is_empty() && !path.contains(['"', '\0', '\r', '\n']),"請選擇有效的輸出目錄。");
                let args=format!("--warp --out-dir {}",quote_arg(path));
                Ok(vec![var("WARP_TASK_MODE",mode.value()),var("WARP_TASK_TIME",time),var("WARP_TASK_INTERVAL",interval_days.to_string()),var("TOOLKIT_TASK_ARGUMENTS",args)])
            }
        }
    }
}

fn valid_clock(time:&str)->bool{
    let bytes=time.as_bytes();
    bytes.len()==5 && bytes[2]==b':' && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[3..].iter().all(u8::is_ascii_digit)
        && time[..2].parse::<u8>().is_ok_and(|v|v<24)
        && time[3..].parse::<u8>().is_ok_and(|v|v<60)
}

/// Windows CRT command-line quoting, including a trailing path separator.
/// Values containing quotes are rejected before this helper is called.
fn quote_arg(value:&str)->String{
    let trailing=value.chars().rev().take_while(|c|*c=='\\').count();
    format!("\"{value}{}\"","\\".repeat(trailing))
}

fn var(key:&str,value:impl AsRef<OsStr>)->(OsString,OsString){
    (key.into(),value.as_ref().to_owned())
}

pub fn scheduler_executable()->Result<PathBuf>{
    Ok(logging::local_data_root()?.join("scheduler").join("VPN-Network-Toolkit.exe"))
}

fn invoke(task:Task,operation:&str,mut parameters:Vec<(OsString,OsString)>)->Result<String>{
    parameters.extend([
        var("TOOLKIT_TASK_NAME",task.name()),
        var("TOOLKIT_TASK_OPERATION",operation),
        var("TOOLKIT_TASK_SOURCE",std::env::current_exe()?),
        var("TOOLKIT_TASK_EXE",scheduler_executable()?),
    ]);
    powershell::run(&task.script(),&parameters,Duration::from_secs(120))
}

/// Install or replace the selected task, updating the shared executable.
/// The caller must use the complete packaged toolkit, not a development test binary.
pub fn install(schedule:&Schedule)->Result<String>{
    let parameters=schedule.parameters()?;
    // The running portable artifact can have any filename. The installed
    // scheduler copy retains the stable name, and SHA256 is checked by COM adapter.
    ensure!(cfg!(feature="gui") && !cfg!(debug_assertions),"請使用 Actions 提供的完整 Toolkit EXE 安裝排程（非 Debug/Core 測試版本）。");
    let expected=scheduler_executable()?;
    let source=std::env::current_exe()?;
    let report=invoke(schedule.task(),"install",parameters)?;
    #[derive(Deserialize)]
    struct Installed{path:PathBuf,sha256:String,updated:bool}
    let installed:Installed=serde_json::from_str(&report).context("排程已返回，但無法核對安裝結果")?;
    ensure!(dunce::canonicalize(&installed.path)?==dunce::canonicalize(&expected)?,"排程安裝位置不符");
    let source_hash=crate::mrs::provenance::file_digest(&source)?;
    let target_hash=crate::mrs::provenance::file_digest(&expected)?;
    ensure!(source_hash==target_hash && target_hash.eq_ignore_ascii_case(&installed.sha256),"排程 EXE 未更新：SHA256 不符");
    Ok(format!("{}\n{}\nSHA256: {}",if installed.updated{"排程已安裝／更新，EXE 已替換"}else{"排程已安裝／更新，EXE 內容相同"},expected.display(),target_hash))
}

pub fn remove(task:Task)->Result<String>{
    invoke(task,"remove",Vec::new())
}

#[derive(Debug,Serialize,Deserialize)]
pub struct TaskStatus{
    pub name:String,
    pub installed:bool,
    pub enabled:bool,
    /// Task Scheduler TASK_STATE: 0 unknown, 1 disabled, 2 queued,
    /// 3 ready, 4 running.
    pub state:u32,
    pub last_result:Option<i64>,
    pub action_path:Option<String>,
    #[serde(default)] pub executable_matches:Option<bool>,
}
pub fn status()->Result<Vec<TaskStatus>>{
    let result=invoke(Task::Mrs,"status",Vec::new())?;
    let mut rows:Vec<TaskStatus>=serde_json::from_str(&result).context("Invalid Task Scheduler response")?;
    let source_hash=crate::mrs::provenance::file_digest(&std::env::current_exe()?)?;
    let expected=scheduler_executable()?;
    let expected_canonical=dunce::canonicalize(&expected).ok();
    for row in &mut rows{
        if row.installed{
            row.executable_matches=Some(row.action_path.as_deref().is_some_and(|path|{
                let path=std::path::Path::new(path);
                expected_canonical.as_ref().is_some_and(|expected|dunce::canonicalize(path).is_ok_and(|actual|&actual==expected))
                    && crate::mrs::provenance::file_digest(path).is_ok_and(|hash|hash==source_hash)
            }));
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn task_contract_and_validation()->Result<()>{
        assert_eq!(Task::Mrs.name(),"Clash Local MRS Refresh");
        assert_eq!(Task::Warp.name(),"Clash WARP Refresh");
        assert!(Schedule::Mrs{hours:0}.parameters().is_err());
        assert!(Schedule::Mrs{hours:745}.parameters().is_err());
        let p=Schedule::Mrs{hours:7}.parameters()?;
        assert!(p.contains(&var("TOOLKIT_TASK_ARGUMENTS","--mrs")));
        let warp=Schedule::Warp{out_dir:PathBuf::from(r"C:\My Folder\"),mode:WarpMode::Interval,time:"03:00".into(),interval_days:9};
        assert!(warp.parameters()?.contains(&var("TOOLKIT_TASK_ARGUMENTS",r#"--warp --out-dir "C:\My Folder\\""#)));
        for value in ["24:00","01:60","1:00","界:00"]{assert!(!valid_clock(value));}
        assert!(valid_clock("23:59"));
        for task in [Task::Mrs,Task::Warp]{
            let script=task.script();
            for required in ["Clash Local MRS Refresh","Clash WARP Refresh","scheduler.lock","GetInstances(0)","Get-ToolkitSha256","RegisterTaskDefinition","$env:TOOLKIT_TASK_ARGUMENTS","$tasks[$taskName].Enabled = $enabled[$taskName]"]{
                assert!(script.contains(required),"{required}");
            }
        }
        assert!(Task::Mrs.script().contains("AddMinutes(32)"));
        assert!(Task::Mrs.script().contains("AddMinutes(20)"));
        assert!(Task::Warp.script().contains("@(5,10,15,20,25,30)"));
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn actual_executable_replacement_and_idempotence()->Result<()>{
        let d=tempfile::tempdir()?;
        let source=d.path().join("renamed download.exe");
        let target=d.path().join("scheduler").join("VPN-Network-Toolkit.exe");
        std::fs::create_dir_all(target.parent().unwrap())?;
        std::fs::write(&source,b"new native toolkit")?;
        std::fs::write(&target,b"old python toolkit")?;
        let script=format!(r#"$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
$source=$env:TOOLKIT_TEST_SOURCE
$exe=$env:TOOLKIT_TEST_TARGET
$directory=[IO.Path]::GetDirectoryName($exe)
$stage=$null; $backup=$null; $changed=$false
{EXECUTABLE}
if ($backup) {{ [IO.File]::Delete($backup) }}
if ($same) {{ 'same' }} else {{ 'updated' }}"#);
        let vars=[var("TOOLKIT_TEST_SOURCE",&source),var("TOOLKIT_TEST_TARGET",&target)];
        assert_eq!(powershell::run(&script,&vars,Duration::from_secs(30))?,"updated");
        assert_eq!(std::fs::read(&target)?,std::fs::read(&source)?);
        assert_eq!(powershell::run(&script,&vars,Duration::from_secs(30))?,"same");
        assert_eq!(std::fs::read_dir(target.parent().unwrap())?.count(),1);
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn powershell_syntax_without_task_mutation()->Result<()>{
        let parser=r#"$tokens=$null; $errors=$null
[void][System.Management.Automation.Language.Parser]::ParseInput($env:TOOLKIT_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
'OK'"#;
        for task in [Task::Mrs,Task::Warp]{
            let out=powershell::run(parser,&[var("TOOLKIT_TEST_SCRIPT",task.script())],Duration::from_secs(30))?;
            assert_eq!(out,"OK");
        }
        Ok(())
    }
}
