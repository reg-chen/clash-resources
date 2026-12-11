//! Discover an already running core, without starting a service or trusting an ambiguous process.
use anyhow::{ensure, Context, Result};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, fs, io::{Read, Seek, SeekFrom}, path::{Path, PathBuf}, process::{Command, Stdio}, time::Duration};
use wait_timeout::ChildExt;
use crate::{controller, logging::Sink};

fn known_name(name:&str)->bool{
    let name=name.to_ascii_lowercase();
    let Some(stem)=name.strip_suffix(".exe") else{return false;};
    ["mihomo","clash-meta"].iter().any(|base| {
        stem==*base || stem.strip_prefix(base).is_some_and(|tail| {
            tail.len()>1 && b"-_.".contains(&tail.as_bytes()[0])
                && tail[1..].bytes().all(|b|b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    })
}

fn checked_path(path:PathBuf)->Option<PathBuf>{
    if !path.is_absolute() || !path.is_file(){return None;}
    dunce::canonicalize(path).ok()
}
fn process_paths(pids:&BTreeSet<u32>)->BTreeSet<PathBuf>{
    pids.iter().filter_map(|pid|native::process_image(*pid))
        .filter(|p|p.file_name().and_then(|n|n.to_str()).is_some_and(known_name))
        .filter_map(checked_path).collect()
}
fn version_ok(path:&Path,work:&Path)->Result<bool>{
    let mut out=tempfile::tempfile_in(work)?;
    let mut err=tempfile::tempfile_in(work)?;
    let mut command=Command::new(path);
    command.arg("-v").stdin(Stdio::null()).stdout(Stdio::from(out.try_clone()?)).stderr(Stdio::from(err.try_clone()?));
    #[cfg(windows)]{
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child=command.spawn()?;
    let status=match child.wait_timeout(Duration::from_secs(10)){
        Ok(Some(status))=>status,
        Ok(None)=>{let _=child.kill();let _=child.wait();return Ok(false);}
        Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.into());}
    };
    if !status.success(){return Ok(false);}
    out.seek(SeekFrom::Start(0))?;
    err.seek(SeekFrom::Start(0))?;
    let mut bytes=Vec::new();
    out.take(65536).read_to_end(&mut bytes)?;
    bytes.push(b' ');
    err.take(65536).read_to_end(&mut bytes)?;
    let text=String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    Ok(text.split(|c:char| !c.is_ascii_alphanumeric() && c!='_').any(|word|word=="mihomo")
        || text.match_indices("clash meta").any(|(i,s)| {
            let word=|b:u8|b.is_ascii_alphanumeric() || b==b'_';
            (i==0 || !word(text.as_bytes()[i-1])) && (i+s.len()==text.len() || !word(text.as_bytes()[i+s.len()]))
        }))
}

pub fn expand_home(value:&str)->PathBuf{
    if value=="~" {if let Some(home)=dirs::home_dir(){return home;}}
    if let Some(rest)=value.strip_prefix("~/").or_else(||value.strip_prefix("~\\")){
        if let Some(home)=dirs::home_dir(){return home.join(rest);}
    }
    PathBuf::from(value)
}

pub fn resolve(profile:&Map<String,Value>,work:&Path,sink:&mut impl Sink)->Result<PathBuf>{
    fs::create_dir_all(work)?;
    let endpoint=profile.get("controller_url").and_then(Value::as_str).filter(|s|!s.is_empty()).unwrap_or(controller::DEFAULT_URL);
    let mut candidates=Vec::new();
    let mut ambiguous=false;
    if let Ok(owners)=native::controller_pids(endpoint){
        let paths=process_paths(&owners);
        if paths.len()==1 && owners.len()==1{candidates.push(("Controller PID",paths.into_iter().next().unwrap()));}
        else if paths.len()>1 || owners.len()>1{ambiguous=true;}
    }
    if candidates.is_empty() && !ambiguous{
        if let Ok(pids)=native::running_pids(){
            let paths=process_paths(&pids);
            if paths.len()==1{candidates.push(("running core",paths.into_iter().next().unwrap()));}
            else if paths.len()>1{ambiguous=true;}
        }
    }
    if let Some(manual)=profile.get("mihomo").and_then(Value::as_str).map(str::trim).filter(|v|!v.is_empty()){
        if let Some(path)=checked_path(expand_home(manual)){candidates.push(("manual fallback",path));}
    }
    if !ambiguous{
        if let Some(path)=std::env::var_os("PATH"){
            let dirs:Vec<_>=std::env::split_paths(&path).filter(|p|p.is_absolute()).collect();
            for name in ["mihomo.exe","mihomo-alpha.exe","clash-meta.exe","clash-meta-alpha.exe"]{
                if let Some(p)=dirs.iter().find_map(|dir|checked_path(dir.join(name))){candidates.push(("PATH",p));}
            }
        }
    }
    let mut seen=BTreeSet::new();
    for (origin,path) in candidates{
        if seen.insert(path.clone()) && version_ok(&path,work).unwrap_or(false){
            sink.emit(&format!("MRS compiler ({origin}): {}",path.display()))?;
            return Ok(path);
        }
    }
    ensure!(!ambiguous,"偵測到多個核心實例，無法唯一識別；請指定備援執行檔。");
    anyhow::bail!("找不到可用的 MRS 執行檔；請啟動核心或設定備援路徑。")
}

#[cfg(not(windows))]
mod native{
    use super::*;
    pub fn process_image(_:u32)->Option<PathBuf>{None}
    pub fn controller_pids(_: &str)->Result<BTreeSet<u32>>{Ok(BTreeSet::new())}
    pub fn running_pids()->Result<BTreeSet<u32>>{Ok(BTreeSet::new())}
}

#[cfg(windows)]
mod native{
    use super::*;
    use std::{net::{IpAddr,Ipv4Addr,Ipv6Addr,ToSocketAddrs},os::windows::ffi::OsStringExt,ffi::OsString,mem::{size_of,zeroed},ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle,HANDLE,INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::{GetExtendedTcpTable,TCP_TABLE_OWNER_PID_LISTENER},
        Networking::WinSock::{AF_INET,AF_INET6},
        System::{Threading::{OpenProcess,QueryFullProcessImageNameW,PROCESS_QUERY_LIMITED_INFORMATION},
            Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS}}
    };
    struct Handle(HANDLE);
    impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}

    pub fn process_image(pid:u32)->Option<PathBuf>{
        let handle=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};
        if handle.is_null(){return None;}
        let handle=Handle(handle);
        let mut buf=vec![0u16;32768];
        let mut size=buf.len() as u32;
        if unsafe{QueryFullProcessImageNameW(handle.0,0,buf.as_mut_ptr(),&mut size)}==0{return None;}
        Some(PathBuf::from(OsString::from_wide(&buf[..size as usize])))
    }

    pub fn running_pids()->Result<BTreeSet<u32>>{
        let handle=unsafe{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};
        ensure!(handle!=INVALID_HANDLE_VALUE,"Process snapshot failed");
        let handle=Handle(handle);
        let mut entry:PROCESSENTRY32W=unsafe{zeroed()};
        entry.dwSize=size_of::<PROCESSENTRY32W>() as u32;
        let mut ok=unsafe{Process32FirstW(handle.0,&mut entry)};
        ensure!(ok!=0,"Process enumeration failed");
        let mut out=BTreeSet::new();
        while ok!=0{
            let n=entry.szExeFile.iter().position(|&v|v==0).unwrap_or(entry.szExeFile.len());
            if known_name(&String::from_utf16_lossy(&entry.szExeFile[..n])){out.insert(entry.th32ProcessID);}
            ok=unsafe{Process32NextW(handle.0,&mut entry)};
        }
        Ok(out)
    }
    fn listeners(family:u32)->Result<Vec<(IpAddr,u16,u32)>>{
        let mut size=0u32;
        let first=unsafe{GetExtendedTcpTable(null_mut(),&mut size,0,family,TCP_TABLE_OWNER_PID_LISTENER,0)};
        ensure!(first==0 || first==122,"GetExtendedTcpTable: {first}");
        for _ in 0..4{
            ensure!(size<=64*1024*1024,"TCP owner table too large");
            let mut buffer=vec![0u32;(size as usize).max(4).div_ceil(4)];
            let status=unsafe{GetExtendedTcpTable(buffer.as_mut_ptr().cast(),&mut size,0,family,TCP_TABLE_OWNER_PID_LISTENER,0)};
            if status==122{continue;}
            ensure!(status==0,"GetExtendedTcpTable: {status}");
            let bytes=unsafe{std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(),buffer.len()*4)};
            let count=buffer[0] as usize;
            let v4=family==AF_INET as u32;
            let width=if v4{24}else{56};
            ensure!(count<=(bytes.len()-4)/width,"Invalid TCP owner table");
            let mut rows=Vec::new();
            let u32_at=|r:&[u8],i:usize|u32::from_le_bytes(r[i..i+4].try_into().unwrap());
            for row in bytes[4..4+count*width].chunks_exact(width){
                let (address,port,state,pid)=if v4{
                    (IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(&row[4..8]).unwrap())),
                        u32_at(row,8),u32_at(row,0),u32_at(row,20))
                }else{
                    (IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(&row[..16]).unwrap())),
                        u32_at(row,20),u32_at(row,48),u32_at(row,52))
                };
                if state==2 && pid!=0{rows.push((address,u16::from_be(port as u16),pid));}
            }
            return Ok(rows);
        }
        anyhow::bail!("TCP owner table changed repeatedly")
    }

    pub fn controller_pids(endpoint:&str)->Result<BTreeSet<u32>>{
        let url=url::Url::parse(&controller::normalize_url(endpoint)?)?;
        let port=url.port_or_known_default().context("Missing Controller port")?;
        let addresses=match url.host().context("Missing Controller host")?{
            url::Host::Ipv4(ip)=>vec![IpAddr::V4(ip)],
            url::Host::Ipv6(ip)=>vec![IpAddr::V6(ip)],
            url::Host::Domain(host)=>(host,port).to_socket_addrs()?.map(|a|a.ip()).collect(),
        };
        if addresses.is_empty() || !addresses.iter().all(IpAddr::is_loopback){return Ok(BTreeSet::new());}
        let mut pids=BTreeSet::new();
        for (family,v4) in [(AF_INET as u32,true),(AF_INET6 as u32,false)]{
            if !addresses.iter().any(|a|a.is_ipv4()==v4){continue;}
            for (address,p,pid) in listeners(family)?{
                if p==port && (address.is_unspecified() || addresses.contains(&address)){pids.insert(pid);}
            }
        }
        Ok(pids)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn executable_names(){
        for v in ["mihomo.exe","mihomo-alpha.exe","Clash-Meta.1.exe"]{assert!(known_name(v));}
        for v in ["mihomo-other","mihomo-.exe","other-mihomo.exe","mihomo.exe.bak"]{assert!(!known_name(v));}
    }
    #[cfg(windows)]
    #[test]
    fn native_listener_and_image()->Result<()>{
        let listener=std::net::TcpListener::bind("127.0.0.1:0")?;
        let port=listener.local_addr()?.port();
        let pid=std::process::id();
        assert!(native::controller_pids(&format!("https://127.0.0.1:{port}"))?.contains(&pid));
        assert_eq!(dunce::canonicalize(native::process_image(pid).context("Missing process image")?)?,dunce::canonicalize(std::env::current_exe()?)?);
        Ok(())
    }
}
