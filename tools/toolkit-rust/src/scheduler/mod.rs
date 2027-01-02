//! One current-user scheduled executable shared by Local MRS and WARP.
//! The Task Scheduler service is accessed with native COM, not shell scripts.
use anyhow::{ensure,Context,Result};
use chrono::{Datelike,Duration,NaiveDateTime,Timelike};
use serde::{Deserialize,Serialize};
use std::path::{Path,PathBuf};


#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Task{Mrs,Warp,#[serde(rename="warp_network")] WarpNetwork}
impl Task{
    pub const fn name(self)->&'static str{
        match self{Self::Mrs=>"Clash Local MRS Refresh",Self::Warp=>"Clash WARP Refresh",Self::WarpNetwork=>"Clash WARP Network Refresh"}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum WarpMode{Monthly,Daily,Interval}
#[derive(Clone,Debug)]
pub enum Schedule{
    Mrs{hours:u32},
    Warp{out_dir:PathBuf,mode:WarpMode,time:String,interval_days:u32},
    WarpNetwork{out_dir:PathBuf,poll_minutes:u32},
}
impl Schedule{
    fn task(&self)->Task{match self{Self::Mrs{..}=>Task::Mrs,Self::Warp{..}=>Task::Warp,Self::WarpNetwork{..}=>Task::WarpNetwork}}
    fn arguments(&self)->Result<String>{
        match self{
            Self::Mrs{hours}=>{
                ensure!((1..=744).contains(hours),"排程間隔必須為 1–744 的整數小時。");
                Ok("--mrs".into())
            }
            Self::Warp{out_dir,time,interval_days,..}=>{
                ensure!((1..=365).contains(interval_days),"排程間隔天數必須為 1 至 365 的整數。");
                ensure!(valid_clock(time),"Invalid HH:mm time");
                warp_arguments(out_dir,false)
            }
            Self::WarpNetwork{out_dir,poll_minutes}=>{
                ensure!(out_dir.is_absolute(),"請指定絕對輸出目錄");
                ensure!(*poll_minutes<=1440,"WAN 檢查間隔必須為 0–1440 分鐘");
                warp_arguments(out_dir,true)
            }
        }
    }
}
fn warp_arguments(out_dir:&Path,conditional:bool)->Result<String>{
    let path=out_dir.to_str().context("Invalid output directory encoding")?;
    ensure!(!path.trim().is_empty()&&!path.contains(['"','\0','\r','\n']),"請選擇有效的輸出目錄。");
    Ok(format!("--warp {}--out-dir {}",if conditional{"--warp-network "}else{""},crate::windows::elevation::quote_arg(path)))
}
fn valid_clock(time:&str)->bool{
    let bytes=time.as_bytes();
    bytes.len()==5 && bytes[2]==b':' && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[3..].iter().all(u8::is_ascii_digit)
        && time[..2].parse::<u8>().is_ok_and(|v|v<24)
        && time[3..].parse::<u8>().is_ok_and(|v|v<60)
}
fn calendar_date(now:NaiveDateTime,hour:u32,minute:u32)->Result<NaiveDateTime>{
    now.date().and_hms_opt(hour,minute,0).context("Invalid schedule time")
}
fn boundary(value:NaiveDateTime)->String{value.format("%Y-%m-%dT%H:%M:%S").to_string()}
fn duration_hours(hours:u32)->String{
    match (hours/24,hours%24){
        (0,h)=>format!("PT{h}H"),
        (d,0)=>format!("P{d}D"),
        (d,h)=>format!("P{d}DT{h}H"),
    }
}
fn xml_text(value:&str)->Result<String>{
    ensure!(value.chars().all(|c|!c.is_control()||matches!(c,'\t'|'\n'|'\r')) && !value.contains(['\u{fffe}','\u{ffff}']),"Invalid task XML character");
    Ok(value.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;").replace('\'',"&apos;"))
}
/// Deterministic timing and XML; the native Task Scheduler parses the
/// definition before registration. No external programs are involved.
fn definition(schedule:&Schedule,exe:&Path,user:&str,now:NaiveDateTime)->Result<String>{
    let args=xml_text(&schedule.arguments()?)?;
    let exe_text=xml_text(exe.to_str().context("Invalid scheduler executable path")?)?;
    let directory=xml_text(exe.parent().context("Invalid scheduler directory")?.to_str().context("Invalid scheduler directory encoding")?)?;
    let user=xml_text(user)?;
    ensure!(!user.is_empty(),"Missing scheduler user");
    let (description,limit,trigger)=match schedule{
        Schedule::Mrs{hours}=>{
            let mut start=if *hours==24{calendar_date(now,3,20)?}else{calendar_date(now,now.hour(),32)?};
            if start<=now{start=start.checked_add_signed(if *hours==24{Duration::days(1)}else{Duration::hours(1)}).context("Invalid next MRS start")?;}
            // Repetition without Duration repeats indefinitely, including across midnight.
            ("Compile private local MRS using VPN Network Toolkit","PT45M",format!(
                "<TimeTrigger><Repetition><Interval>{}</Interval></Repetition><StartBoundary>{}</StartBoundary><Enabled>true</Enabled></TimeTrigger>",
                duration_hours(*hours),boundary(start)))
        }
        Schedule::Warp{mode,time,interval_days,..}=>{
            let start=format!("{:04}-{:02}-{:02}T{time}:00",now.year(),now.month(),now.day());
            let calendar=match mode{
                WarpMode::Monthly=>"<ScheduleByMonth><DaysOfMonth><Day>5</Day><Day>10</Day><Day>15</Day><Day>20</Day><Day>25</Day><Day>30</Day></DaysOfMonth><Months><January/><February/><March/><April/><May/><June/><July/><August/><September/><October/><November/><December/></Months></ScheduleByMonth>".into(),
                WarpMode::Daily=>"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".into(),
                WarpMode::Interval=>format!("<ScheduleByDay><DaysInterval>{interval_days}</DaysInterval></ScheduleByDay>"),
            };
            ("Update WARP WireGuard provider using VPN-Network-Toolkit.exe","PT15M",format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled>{calendar}</CalendarTrigger>"))
        }
        Schedule::WarpNetwork{poll_minutes,..}=>{
            let query=xml_text(r#"<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"><Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[EventID=10000]]</Select></Query></QueryList>"#)?;
            let mut triggers=format!("<LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT30S</Delay></LogonTrigger><EventTrigger><Enabled>true</Enabled><Subscription>{query}</Subscription><Delay>PT30S</Delay></EventTrigger>");
            if *poll_minutes>0{
                let start=boundary(now.checked_add_signed(Duration::minutes(1)).context("Invalid next WARP network check")?);
                triggers.push_str(&format!("<TimeTrigger><Repetition><Interval>PT{poll_minutes}M</Interval></Repetition><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled></TimeTrigger>"));
            }
            ("Check network changes before updating WARP","PT5M",triggers)
        }
    };
    let network_available=if matches!(schedule,Schedule::WarpNetwork{..}){"<RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>"}else{""};
    Ok(format!(r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>{description}</Description></RegistrationInfo>
<Triggers>{trigger}</Triggers>
<Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>{network_available}<Enabled>true</Enabled><ExecutionTimeLimit>{limit}</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>{exe_text}</Command><Arguments>{args}</Arguments><WorkingDirectory>{directory}</WorkingDirectory></Exec></Actions>
</Task>"#))
}

pub fn scheduler_executable()->Result<PathBuf>{
    Ok(crate::paths::local_root()?.join("scheduler").join("VPN-Network-Toolkit.exe"))
}
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub(crate) use native::lock as executable_lock;
#[cfg(windows)]
pub(crate) fn update_verified_executable(source:&Path,sha256:&str)->Result<bool>{
    native::update_verified_executable(source,sha256)
}
pub fn install(schedule:&Schedule)->Result<String>{
    schedule.arguments()?;
    ensure!(cfg!(feature="gui") && !cfg!(debug_assertions),"請使用 Actions 提供的完整 Toolkit EXE 安裝排程（非 Debug/Core 測試版本）。");
    #[cfg(windows)]
    {native::install(schedule)}
    #[cfg(not(windows))]
    {let _=schedule;anyhow::bail!("工作排程器僅支援 Windows")}
}
pub fn remove(task:Task)->Result<String>{
    #[cfg(windows)]
    {
        let result=native::remove(task)?;
        if task==Task::WarpNetwork{crate::providers::warp::clear_network_state()?;}
        Ok(result)
    }
    #[cfg(not(windows))]
    {let _=task;anyhow::bail!("工作排程器僅支援 Windows")}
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
    #[serde(default)] pub executable_ready:Option<bool>,
}
pub fn status()->Result<Vec<TaskStatus>>{
    #[cfg(windows)]
    {
        let mut rows=native::status()?;
        let source_hash=crate::mrs::provenance::file_digest(&std::env::current_exe()?)?;
        let expected=scheduler_executable()?;
        let expected_canonical=dunce::canonicalize(&expected).ok();
        let scheduled_hash=crate::mrs::provenance::file_digest(&expected).ok();
        for row in &mut rows{
            if row.installed{
                let ready=row.action_path.as_deref().is_some_and(|path|{
                    expected_canonical.as_ref().is_some_and(|expected|dunce::canonicalize(path).is_ok_and(|actual|&actual==expected))
                    && scheduled_hash.is_some()
                });
                row.executable_ready=Some(ready);
                row.executable_matches=Some(ready && scheduled_hash.as_ref()==Some(&source_hash));
            }
        }
        Ok(rows)
    }
    #[cfg(not(windows))]
    {anyhow::bail!("工作排程器僅支援 Windows")}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn task_contract_and_validation()->Result<()>{
        assert_eq!(Task::Mrs.name(),"Clash Local MRS Refresh");
        assert_eq!(Task::Warp.name(),"Clash WARP Refresh");
        assert!(Schedule::Mrs{hours:0}.arguments().is_err());
        assert!(Schedule::Mrs{hours:745}.arguments().is_err());
        assert_eq!(Schedule::Mrs{hours:7}.arguments()?,"--mrs");
        let warp=Schedule::Warp{out_dir:PathBuf::from(r"C:\My Folder\"),mode:WarpMode::Interval,time:"03:00".into(),interval_days:9};
        assert_eq!(warp.arguments()?,r#"--warp --out-dir "C:\My Folder\\""#);
        for value in ["24:00","01:60","1:00","界:00"]{assert!(!valid_clock(value));}
        assert!(valid_clock("23:59"));
        let now=chrono::NaiveDate::from_ymd_opt(2026,12,18).unwrap().and_hms_opt(23,33,0).unwrap();
        let path=Path::new("/user/toolkit & scheduler/Toolkit.exe");
        let mrs=definition(&Schedule::Mrs{hours:7},path,"TEST\\User",now)?;
        assert!(mrs.contains("2026-12-19T00:32:00")&&mrs.contains("<Interval>PT7H</Interval>")&&!mrs.contains("<Duration>"));
        let daily=definition(&Schedule::Mrs{hours:24},path,"TEST\\User",now)?;
        assert!(daily.contains("2026-12-19T03:20:00")&&daily.contains("<Interval>P1D</Interval>"));
        assert!(mrs.contains("toolkit &amp; scheduler")&&mrs.contains("InteractiveToken")&&mrs.contains("LeastPrivilege"));
        let monthly=Schedule::Warp{out_dir:PathBuf::from("/output"),mode:WarpMode::Monthly,time:"03:00".into(),interval_days:1};
        let monthly=definition(&monthly,path,"TEST\\User",now)?;
        for day in [5,10,15,20,25,30]{assert!(monthly.contains(&format!("<Day>{day}</Day>")));}
        assert!(monthly.contains("2026-12-18T03:00:00"));
        let out=std::env::temp_dir();
        let check=Schedule::WarpNetwork{out_dir:out.clone(),poll_minutes:15};
        assert_eq!(check.arguments()?,format!("--warp --warp-network --out-dir {}",crate::windows::elevation::quote_arg(out.to_str().unwrap())));
        let check=definition(&check,path,"TEST\\User",now)?;
        assert!(check.contains("EventID=10000")&&check.contains("<LogonTrigger>")&&check.contains("<Interval>PT15M</Interval>"));
        let off=definition(&Schedule::WarpNetwork{out_dir:out,poll_minutes:0},path,"TEST\\User",now)?;
        assert!(!off.contains("<TimeTrigger>"));
        Ok(())
    }
}
