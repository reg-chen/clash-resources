use anyhow::{ensure,Context,Result};
use std::collections::BTreeSet;
use super::Installed;

#[cfg(not(windows))]
pub fn enabled()->Result<BTreeSet<String>>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn installed()->Result<Vec<Installed>>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn add(_: &str)->Result<()>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn user_context()->Result<(String,bool)>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn elevated()->Result<bool>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn login_matches()->Result<bool>{anyhow::bail!("UWP Loopback 僅支援 Windows")}

#[cfg(windows)]
pub use win::*;

#[cfg(windows)]
mod win{
    use super::*;
    use crate::windows::powershell;
    use super::super::{Identity,valid_sid};
    use serde_json::Value;
    use std::{collections::BTreeMap,ffi::c_void,io,ptr::{null,null_mut},time::Duration};
    type Handle=*mut c_void;
    #[repr(C)]struct SidAttr{sid:*mut c_void,attributes:u32}
    #[repr(C)]struct SidCollection{count:u32,entries:*mut SidAttr}
    #[repr(C)]struct BinaryCollection{count:u32,entries:*mut *mut u16}
    #[repr(C)]struct Container{sid:*mut c_void,user_sid:*mut c_void,name:*const u16,display_name:*const u16,description:*const u16,capabilities:SidCollection,binaries:BinaryCollection,working_directory:*const u16,package_full_name:*const u16}
    #[link(name="firewallapi")]
    extern "system"{
        fn NetworkIsolationGetAppContainerConfig(count:*mut u32,entries:*mut *mut SidAttr)->u32;
        fn NetworkIsolationEnumAppContainers(flags:u32,count:*mut u32,entries:*mut *mut Container)->u32;
        fn NetworkIsolationFreeAppContainers(entries:*mut Container)->u32;
    }
    #[link(name="advapi32")]
    extern "system"{
        fn ConvertSidToStringSidW(sid:*mut c_void,text:*mut *mut u16)->i32;
        fn OpenProcessToken(process:Handle,access:u32,token:*mut Handle)->i32;
        fn GetTokenInformation(token:Handle,class:u32,buffer:*mut c_void,size:u32,required:*mut u32)->i32;
    }
    #[link(name="kernel32")]
    extern "system"{
        fn LocalFree(ptr:*mut c_void)->*mut c_void;
        fn GetProcessHeap()->Handle;
        fn HeapFree(heap:Handle,flags:u32,ptr:*mut c_void)->i32;
        fn GetCurrentProcess()->Handle;
        fn OpenProcess(access:u32,inherit:i32,pid:u32)->Handle;
        fn CloseHandle(handle:Handle)->i32;
    }
    #[link(name="shell32")]
    extern "system"{fn IsUserAnAdmin()->i32;}
    #[link(name="user32")]
    extern "system"{
        fn GetShellWindow()->Handle;
        fn GetWindowThreadProcessId(window:Handle,pid:*mut u32)->u32;
    }
    struct Owned(Handle);
    impl Drop for Owned{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
    fn win(ok:i32)->Result<()>{if ok==0{Err(io::Error::last_os_error().into())}else{Ok(())}}
    fn status(code:u32)->Result<()>{if code!=0{Err(io::Error::from_raw_os_error(code as i32).into())}else{Ok(())}}
    unsafe fn wide(ptr:*const u16)->String{
        if ptr.is_null(){return String::new();}
        let mut n=0;while *ptr.add(n)!=0{n+=1;}
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr,n))
    }
    fn sid_string(sid:*mut c_void)->Result<String>{
        ensure!(!sid.is_null(),"Empty Windows SID");
        let mut text=null_mut();
        unsafe{win(ConvertSidToStringSidW(sid,&mut text))?;let result=wide(text);LocalFree(text.cast());Ok(result.to_ascii_uppercase())}
    }
    struct Config{count:u32,entries:*mut SidAttr}
    impl Drop for Config{fn drop(&mut self){unsafe{
        if !self.entries.is_null(){
            let heap=GetProcessHeap();
            for i in 0..self.count as usize{let p=(*self.entries.add(i)).sid;if !p.is_null(){HeapFree(heap,0,p);}}
            HeapFree(heap,0,self.entries.cast());
        }
    }}}
    pub fn enabled()->Result<BTreeSet<String>>{
        let mut config=Config{count:0,entries:null_mut()};
        unsafe{status(NetworkIsolationGetAppContainerConfig(&mut config.count,&mut config.entries))?;}
        ensure!(config.count<=10_000,"Loopback exemption count too large");
        ensure!(config.count==0||!config.entries.is_null(),"Invalid Loopback allocation");
        let mut result=BTreeSet::new();
        for i in 0..config.count as usize{
            let sid=sid_string(unsafe{(*config.entries.add(i)).sid})?;
            ensure!(valid_sid(&sid),"Invalid AppContainer SID");
            result.insert(sid);
        }
        Ok(result)
    }
    struct Containers(*mut Container);
    impl Drop for Containers{fn drop(&mut self){if !self.0.is_null(){unsafe{NetworkIsolationFreeAppContainers(self.0);}}}}
    pub fn installed()->Result<Vec<Installed>>{
        let raw=powershell::run(r#"$ErrorActionPreference='Stop'
ConvertTo-Json -InputObject @(Get-AppxPackage -ErrorAction Stop | Select-Object PackageFullName,PackageFamilyName) -Compress"#,&[],Duration::from_secs(60))?;
        let packages:Vec<Value>=serde_json::from_str(&raw)?;
        let mut full=BTreeMap::new();let mut families=BTreeSet::new();
        for p in packages{
            if let Some(family)=p["PackageFamilyName"].as_str().filter(|s|!s.is_empty()){
                families.insert(family.to_ascii_lowercase());
                if let Some(name)=p["PackageFullName"].as_str(){full.insert(name.to_ascii_lowercase(),family.to_owned());}
            }
        }
        let mut count=0;let mut entries=Containers(null_mut());
        unsafe{status(NetworkIsolationEnumAppContainers(0,&mut count,&mut entries.0))?;}
        ensure!(count<=100_000&&(count==0||!entries.0.is_null()),"Invalid AppContainer allocation");
        let mut result=Vec::new();
        for i in 0..count as usize{
            let e=unsafe{&*entries.0.add(i)};
            if e.sid.is_null(){continue;}
            let (name,package,display)=unsafe{(wide(e.name),wide(e.package_full_name),wide(e.display_name))};
            let family=full.get(&package.to_ascii_lowercase()).cloned().or_else(||families.contains(&name.to_ascii_lowercase()).then(||name.clone()));
            if let Some(family)=family{
                let sid=sid_string(e.sid)?;ensure!(valid_sid(&sid),"Invalid AppContainer SID");
                result.push(Installed{sid,identity:Identity{package_family_name:family,app_container_name:name,display_name:display,package_full_name:package}});
            }
        }
        Ok(result)
    }
    fn context(process:Handle)->Result<(String,u32)>{
        let mut token=null_mut();unsafe{win(OpenProcessToken(process,8,&mut token))?;}let token=Owned(token);
        let mut required=0;
        unsafe{GetTokenInformation(token.0,1,null_mut(),0,&mut required);}
        ensure!((std::mem::size_of::<SidAttr>() as u32..=65536).contains(&required),"Invalid Windows token buffer");
        let mut buffer=vec![0usize;(required as usize).div_ceil(std::mem::size_of::<usize>())];
        unsafe{win(GetTokenInformation(token.0,1,buffer.as_mut_ptr().cast(),required,&mut required))?;}
        let sid=sid_string(unsafe{(*buffer.as_ptr().cast::<SidAttr>()).sid})?;
        let mut kind=0u32;
        unsafe{win(GetTokenInformation(token.0,18,(&mut kind as *mut u32).cast(),4,&mut required))?;}
        Ok((sid,kind))
    }
    pub fn elevated()->Result<bool>{Ok(unsafe{IsUserAnAdmin()!=0})}
    pub fn user_context()->Result<(String,bool)>{
        let (sid,kind)=context(unsafe{GetCurrentProcess()})?;
        Ok((sid,matches!(kind,2|3)||elevated()?))
    }
    pub fn login_matches()->Result<bool>{
        let window=unsafe{GetShellWindow()};ensure!(!window.is_null(),"找不到 Windows Shell");
        let mut pid=0;ensure!(unsafe{GetWindowThreadProcessId(window,&mut pid)}!=0&&pid!=0,"無法確認 Windows Shell 身分");
        let process=unsafe{OpenProcess(0x1000,0,pid)};ensure!(!process.is_null(),"無法讀取 Windows Shell 程序");
        let process=Owned(process);Ok(context(process.0)?.0==user_context()?.0)
    }
    pub fn add(sid:&str)->Result<()>{
        ensure!(valid_sid(sid),"Invalid AppContainer SID");
        let vars=[("TOOLKIT_UWP_SID".into(),sid.into())];
        powershell::run(r#"$ErrorActionPreference='Stop'
& (Join-Path $env:SystemRoot 'System32\CheckNetIsolation.exe') LoopbackExempt -a ('-p='+$env:TOOLKIT_UWP_SID)
exit $LASTEXITCODE"#,&vars,Duration::from_secs(30))?;
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn current_user_token()->Result<()>{
        let (sid,_)=user_context()?;assert!(sid.starts_with("S-"));Ok(())
    }
}
