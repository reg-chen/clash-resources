use anyhow::{ensure,Context,Result};
use std::collections::BTreeSet;
use super::Installed;

#[cfg(not(windows))]
pub fn enabled()->Result<BTreeSet<String>>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn installed()->Result<Vec<Installed>>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn inventory()->Result<(Vec<Installed>,Vec<Installed>,Option<String>)>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
#[cfg(not(windows))]
pub fn remove(_: &str)->Result<()>{anyhow::bail!("UWP Loopback 僅支援 Windows")}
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
    use std::{collections::BTreeMap,ffi::c_void,io,ptr::null_mut,time::Duration};
    type Handle=*mut c_void;
    #[repr(C)]struct SidAttr{sid:*mut c_void,attributes:u32}
    #[repr(C)]struct SidCollection{count:u32,entries:*mut SidAttr}
    #[repr(C)]struct BinaryCollection{count:u32,entries:*mut *mut u16}
    #[repr(C)]struct Container{sid:*mut c_void,user_sid:*mut c_void,name:*const u16,display_name:*const u16,description:*const u16,capabilities:SidCollection,binaries:BinaryCollection,working_directory:*const u16,package_full_name:*const u16}
    // FirewallAPI exposes these functions through DLL exports rather than
    // a required SDK import library. Restrict loading to the system directory.
    type GetConfig=unsafe extern "system" fn(*mut u32,*mut *mut SidAttr)->u32;
    type EnumContainers=unsafe extern "system" fn(u32,*mut u32,*mut *mut Container)->u32;
    type FreeContainers=unsafe extern "system" fn(*mut Container)->u32;
    #[link(name="kernel32")]
    extern "system"{
        fn LoadLibraryExW(name:*const u16,file:Handle,flags:u32)->Handle;
        fn GetProcAddress(module:Handle,name:*const u8)->Option<unsafe extern "system" fn()->isize>;
        fn FreeLibrary(module:Handle)->i32;
    }
    struct Module(Handle);
    impl Drop for Module{fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    struct FirewallApi{
        _module:Module,
        get_config:GetConfig,
        enumerate:EnumContainers,
        free:FreeContainers,
    }
    impl FirewallApi{
        fn load()->Result<Self>{
            const LOAD_LIBRARY_SEARCH_SYSTEM32:u32=0x00000800;
            let name:Vec<u16>="FirewallAPI.dll".encode_utf16().chain(Some(0)).collect();
            let handle=unsafe{LoadLibraryExW(name.as_ptr(),null_mut(),LOAD_LIBRARY_SEARCH_SYSTEM32)};
            if handle.is_null(){return Err(io::Error::last_os_error()).context("Unable to load system FirewallAPI.dll");}
            let module=Module(handle);
            let symbol=|name:&[u8]|->Result<unsafe extern "system" fn()->isize>{
                unsafe{GetProcAddress(module.0,name.as_ptr())}.ok_or_else(||io::Error::last_os_error().into())
            };
            let get_config=unsafe{std::mem::transmute::<_,GetConfig>(symbol(b"NetworkIsolationGetAppContainerConfig\0")?)};
            let enumerate=unsafe{std::mem::transmute::<_,EnumContainers>(symbol(b"NetworkIsolationEnumAppContainers\0")?)};
            let free=unsafe{std::mem::transmute::<_,FreeContainers>(symbol(b"NetworkIsolationFreeAppContainers\0")?)};
            Ok(Self{_module:module,get_config,enumerate,free})
        }
    }
    #[link(name="advapi32")]
    extern "system"{
        fn ConvertSidToStringSidW(sid:*mut c_void,text:*mut *mut u16)->i32;
        fn FreeSid(sid:*mut c_void)->*mut c_void;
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
    #[link(name="userenv")]
    extern "system"{fn DeriveAppContainerSidFromAppContainerName(name:*const u16,sid:*mut *mut c_void)->i32;}
    #[link(name="shlwapi")]
    extern "system"{fn SHLoadIndirectString(source:*const u16,out:*mut u16,size:u32,reserved:*mut c_void)->i32;}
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
        let api=FirewallApi::load()?;
        let mut config=Config{count:0,entries:null_mut()};
        unsafe{status((api.get_config)(&mut config.count,&mut config.entries))?;}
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
    struct Containers<'a>(*mut Container,&'a FirewallApi);
    impl Drop for Containers<'_>{fn drop(&mut self){if !self.0.is_null(){unsafe{(self.1.free)(self.0);}}}}
    fn derive_sid(family:&str)->Option<String>{
        if family.is_empty()||family.len()>2048||family.contains('\0'){return None;}
        let name:Vec<u16>=family.encode_utf16().chain(Some(0)).collect();
        let mut sid=null_mut();
        let hr=unsafe{DeriveAppContainerSidFromAppContainerName(name.as_ptr(),&mut sid)};
        if hr<0||sid.is_null(){return None;}
        let value=sid_string(sid).ok();
        unsafe{FreeSid(sid);}
        value.filter(|s|valid_sid(s))
    }
    // Never pass imported or registry-supplied paths to the resource loader.
    // Only package-qualified PRI references from the native enumeration, with
    // an installed package full name, are eligible in the unelevated process.
    fn package_resource(text:&str,package:&str)->bool{
        if package.is_empty()||text.len()>2048||text.chars().any(char::is_control){return false;}
        let Some((owner,resource))=text.strip_prefix("@{").and_then(|s|s.strip_suffix('}')).and_then(|s|s.split_once('?')) else{return false;};
        owner.eq_ignore_ascii_case(package)&&resource.trim_start().starts_with("ms-resource://")
            &&!resource.contains(['\\','?','{','}'])
    }
    fn plain_name(text:&str)->String{
        if text.len()>8192||text.chars().count()>2048||text.chars().any(char::is_control)||text.starts_with('@')||text.starts_with("ms-resource:"){String::new()}else{text.to_owned()}
    }
    fn display_name(text:&str,verified_package:&str,resolve:bool)->String{
        if resolve&&package_resource(text,verified_package){
            let source:Vec<u16>=text.encode_utf16().chain(Some(0)).collect();
            let mut output=[0u16;2049];
            let hr=unsafe{SHLoadIndirectString(source.as_ptr(),output.as_mut_ptr(),output.len() as u32,null_mut())};
            if hr>=0{
                if let Some(end)=output.iter().position(|c|*c==0){
                    return plain_name(&String::from_utf16_lossy(&output[..end]));
                }
            }
        }
        plain_name(text)
    }
    pub fn installed()->Result<Vec<Installed>>{Ok(collect(false)?.0)}
    pub fn inventory()->Result<(Vec<Installed>,Vec<Installed>,Option<String>)>{collect(true)}
    fn collect(include_labels:bool)->Result<(Vec<Installed>,Vec<Installed>,Option<String>)>{
        let raw=powershell::run(r#"$ErrorActionPreference='Stop'
ConvertTo-Json -InputObject @(Get-AppxPackage -ErrorAction Stop | Select-Object PackageFullName,PackageFamilyName) -Compress"#,&[],Duration::from_secs(60))?;
        let packages:Vec<Value>=serde_json::from_str(&raw)?;
        let mut full=BTreeMap::new();let mut families=BTreeMap::new();
        for p in packages{
            if let Some(family)=p["PackageFamilyName"].as_str().filter(|s|!s.is_empty()){
                families.insert(family.to_ascii_lowercase(),family.to_owned());
                if let Some(name)=p["PackageFullName"].as_str(){full.insert(name.to_ascii_lowercase(),family.to_owned());}
            }
        }
        let mut derived:BTreeMap<String,Option<String>>=BTreeMap::new();
        for family in families.values(){
            if let Some(sid)=derive_sid(family){
                derived.entry(sid).and_modify(|old|*old=None).or_insert_with(||Some(family.clone()));
            }
        }
        let api=FirewallApi::load()?;
        let mut count=0;let mut entries=Containers(null_mut(),&api);
        unsafe{status((api.enumerate)(0,&mut count,&mut entries.0))?;}
        ensure!(count<=100_000&&(count==0||!entries.0.is_null()),"Invalid AppContainer allocation");
        let resolve=!elevated()?;
        let mut result=Vec::new();let mut labels:BTreeMap<String,Identity>=BTreeMap::new();
        for i in 0..count as usize{
            let e=unsafe{&*entries.0.add(i)};
            if e.sid.is_null(){continue;}
            let sid=sid_string(e.sid)?;ensure!(valid_sid(&sid),"Invalid AppContainer SID");
            let (name,package,display,description)=unsafe{(wide(e.name),wide(e.package_full_name),wide(e.display_name),wide(e.description))};
            let exact=full.get(&package.to_ascii_lowercase());
            let family=exact.cloned().or_else(||families.get(&name.to_ascii_lowercase()).cloned())
                .or_else(||derived.get(&sid).and_then(|f|f.as_ref()).filter(|f|name.is_empty()||name.eq_ignore_ascii_case(f)).cloned());
            let verified_package=if exact.is_some(){&package[..]}else{""};
            let mut display=display_name(&display,verified_package,resolve);
            // Description is only a secondary label, never an identity.
            if display.is_empty(){display=display_name(&description,verified_package,resolve);}
            let identity=Identity{package_family_name:family.clone().unwrap_or_default(),
                app_container_name:if name.is_empty(){family.clone().unwrap_or_default()}else{name},
                display_name:display,package_full_name:package,..Default::default()};
            if family.is_some(){result.push(Installed{sid:sid.clone(),identity:identity.clone()});}
            if include_labels{labels.insert(sid,identity);}
        }
        let mut warning=None;
        if include_labels{
            // A derived package SID or a registry mapping alone is useful for
            // display but cannot establish the native+installed restore identity.
            for (sid,family) in derived{
                if let Some(family)=family{
                    let id=labels.entry(sid).or_default();
                    if id.package_family_name.is_empty(){id.package_family_name=family.clone();}
                    if id.app_container_name.is_empty(){id.app_container_name=family;}
                }
            }
            let registry=(||->Result<Vec<Value>>{
                let raw=powershell::run(r#"$ErrorActionPreference='Stop'
$root='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
$rows=@()
if (Test-Path -LiteralPath $root) {
  $rows=@(Get-ChildItem -LiteralPath $root -ErrorAction Stop | ForEach-Object {
    if ($_.PSChildName -match '^S-1-15-(2|7)-[0-9-]+$') {
      $moniker=$_.GetValue('Moniker',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      $display=$_.GetValue('DisplayName',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      [PSCustomObject]@{SID=$_.PSChildName;Moniker=if($moniker -is [string] -and $moniker.Length -le 2048){$moniker}else{''};DisplayName=if($display -is [string] -and $display.Length -le 2048){$display}else{''}}
    }
  })
}
ConvertTo-Json -InputObject $rows -Compress"#,&[],Duration::from_secs(30))?;
                Ok(serde_json::from_str(&raw)?)
            })();
            match registry{
                Ok(rows)=>for row in rows{
                    let Some(sid)=row["SID"].as_str().filter(|s|valid_sid(s)) else{continue;};
                    let id=labels.entry(sid.to_ascii_uppercase()).or_default();
                    if id.app_container_name.is_empty(){id.app_container_name=plain_name(row["Moniker"].as_str().unwrap_or_default());}
                    if id.display_name.is_empty(){id.display_name=plain_name(row["DisplayName"].as_str().unwrap_or_default());}
                },
                Err(e)=>warning=Some(format!("AppContainer Registry 身分補充失敗：{e}"))
            }
        }
        Ok((result,labels.into_iter().map(|(sid,identity)|Installed{sid,identity}).collect(),warning))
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
    pub fn remove(sid:&str)->Result<()>{
        ensure!(valid_sid(sid),"Invalid AppContainer SID");
        let vars=[("TOOLKIT_UWP_SID".into(),sid.into())];
        powershell::run(r#"$ErrorActionPreference='Stop'
& (Join-Path $env:SystemRoot 'System32\CheckNetIsolation.exe') LoopbackExempt -d ('-p='+$env:TOOLKIT_UWP_SID)
exit $LASTEXITCODE"#,&vars,Duration::from_secs(30))?;
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn indirect_resources_are_package_scoped(){
        let package="Example_1.0.0.0_x64__publisher";
        assert!(package_resource("@{Example_1.0.0.0_x64__publisher? ms-resource://Example/Name}",package));
        assert!(!package_resource("@{Other? ms-resource://Example/Name}",package));
        assert!(!package_resource(r"@\\server\share\evil.dll,-1",package));
        assert!(!package_resource(r"@{Example_1.0.0.0_x64__publisher? ms-resource://Example/\Name}",package));
        assert_eq!(plain_name("@evil.dll,-1"),"");
    }
    #[cfg(test)]
    #[test]
    fn firewall_api_exports_available()->Result<()>{
        // Read-only: confirm all required symbols exist without changing
        // exemptions or requiring the runner's interactive user context.
        let _api=FirewallApi::load()?;
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn current_user_token()->Result<()>{
        let (sid,_)=user_context()?;assert!(sid.starts_with("S-"));Ok(())
    }
}
