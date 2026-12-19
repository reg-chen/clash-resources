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
    use crate::windows::registry::Key;
    use super::super::{Identity,valid_sid};
    use std::{collections::BTreeMap,ffi::c_void,io,ptr::null_mut};
    type Handle=*mut c_void;
    #[repr(C)]struct SidAttr{sid:*mut c_void,attributes:u32}
    #[repr(C)]struct SidCollection{count:u32,entries:*mut SidAttr}
    #[repr(C)]struct BinaryCollection{count:u32,entries:*mut *mut u16}
    #[repr(C)]struct Container{sid:*mut c_void,user_sid:*mut c_void,name:*const u16,display_name:*const u16,description:*const u16,capabilities:SidCollection,binaries:BinaryCollection,working_directory:*const u16,package_full_name:*const u16}
    // FirewallAPI exposes these functions through DLL exports rather than
    // a required SDK import library. Restrict loading to the system directory.
    type SetConfig=unsafe extern "system" fn(u32,*mut SidAttr)->u32;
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
        set_config:SetConfig,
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
            let set_config=unsafe{std::mem::transmute::<_,SetConfig>(symbol(b"NetworkIsolationSetAppContainerConfig\0")?)};
            let enumerate=unsafe{std::mem::transmute::<_,EnumContainers>(symbol(b"NetworkIsolationEnumAppContainers\0")?)};
            let free=unsafe{std::mem::transmute::<_,FreeContainers>(symbol(b"NetworkIsolationFreeAppContainers\0")?)};
            Ok(Self{_module:module,get_config,set_config,enumerate,free})
        }
    }
    #[link(name="advapi32")]
    extern "system"{
        fn ConvertStringSidToSidW(text:*const u16,sid:*mut *mut c_void)->i32;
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
    impl Config{
        fn read(api:&FirewallApi)->Result<Self>{
            let mut config=Config{count:0,entries:null_mut()};
            unsafe{status((api.get_config)(&mut config.count,&mut config.entries))?;}
            ensure!(config.count<=10_000,"Loopback exemption count too large");
            ensure!(config.count==0||!config.entries.is_null(),"Invalid Loopback allocation");
            Ok(config)
        }
        fn rows(&self)->Result<Vec<(String,SidAttr)>>{
            let mut result=Vec::new();
            let mut unique=BTreeSet::new();
            for i in 0..self.count as usize{
                let row=unsafe{&*self.entries.add(i)};
                let sid=sid_string(row.sid)?;
                ensure!(valid_sid(&sid) && unique.insert(sid.clone()),"Invalid or duplicate AppContainer SID");
                result.push((sid,SidAttr{sid:row.sid,attributes:row.attributes}));
            }
            Ok(result)
        }
    }
    pub fn enabled()->Result<BTreeSet<String>>{
        let api=FirewallApi::load()?;
        let config=Config::read(&api)?;
        Ok(config.rows()?.into_iter().map(|(sid,_)|sid).collect())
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
    fn package_pairs()->Result<Vec<(String,String)>>{
        // A dedicated WinRT apartment avoids inheriting a Tauri worker's COM mode.
        std::thread::spawn(||->Result<Vec<(String,String)>>{
            use windows::{
                core::HSTRING,
                Management::Deployment::{PackageManager,PackageTypes},
                Win32::System::WinRT::{RoInitialize,RoUninitialize,RO_INIT_MULTITHREADED},
            };
            struct Runtime;
            impl Drop for Runtime{fn drop(&mut self){unsafe{RoUninitialize();}}}
            unsafe{RoInitialize(RO_INIT_MULTITHREADED)?;}
            let _runtime=Runtime;
            let manager=PackageManager::new()?;
            // Match Get-AppxPackage's current-user Main and Framework defaults.
            let packages=manager.FindPackagesByUserSecurityIdWithPackageTypes(&HSTRING::new(),PackageTypes::Main|PackageTypes::Framework)?;
            let mut result=Vec::new();
            let iterator=packages.First()?;
            while iterator.HasCurrent()?{
                ensure!(result.len()<100_000,"App package inventory too large");
                let id=iterator.Current()?.Id()?;
                result.push((id.FullName()?.to_string(),id.FamilyName()?.to_string()));
                iterator.MoveNext()?;
            }
            Ok(result)
        }).join().map_err(|_|anyhow::anyhow!("Package inventory thread failed"))?
    }
    fn registry_labels()->Result<Vec<(String,String,String)>>{
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER,KEY_ENUMERATE_SUB_KEYS,KEY_QUERY_VALUE};
        let Some(root)=Key::open(HKEY_CURRENT_USER,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings",
            KEY_ENUMERATE_SUB_KEYS)? else{return Ok(Vec::new());};
        let read=|key:&Key,name:&str|->String{
            key.string(name).ok().flatten().map(|(s,_)|s).filter(|s|s.encode_utf16().count()<=2048).unwrap_or_default()
        };
        let mut rows=Vec::new();
        for sid in root.subkeys()?{
            if !valid_sid(&sid){continue;}
            if let Some(key)=root.subkey(&sid,KEY_QUERY_VALUE)?{
                rows.push((sid,read(&key,"Moniker"),read(&key,"DisplayName")));
            }
        }
        Ok(rows)
    }
    fn collect(include_labels:bool)->Result<(Vec<Installed>,Vec<Installed>,Option<String>)>{
        let mut full=BTreeMap::new();let mut families=BTreeMap::new();
        for (name,family) in package_pairs()?{
            if !family.is_empty(){
                families.insert(family.to_ascii_lowercase(),family.clone());
                if !name.is_empty(){full.insert(name.to_ascii_lowercase(),family);}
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
            match registry_labels(){
                Ok(rows)=>for (sid,moniker,display) in rows{
                    let id=labels.entry(sid.to_ascii_uppercase()).or_default();
                    if id.app_container_name.is_empty(){id.app_container_name=plain_name(&moniker);}
                    if id.display_name.is_empty(){id.display_name=plain_name(&display);}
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
    struct ParsedSid(*mut c_void);
    impl Drop for ParsedSid{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
    fn update(sid:&str,add:bool)->Result<()>{
        use fs2::FileExt;
        use std::fs::{self,OpenOptions};
        ensure!(valid_sid(sid) && sid.len()<=184,"Invalid AppContainer SID");
        ensure!(elevated()? && login_matches()?,"Loopback 變更需要目前登入帳號的管理員授權");
        let sid=sid.to_ascii_uppercase();
        let root=crate::logging::local_data_root()?;
        fs::create_dir_all(&root)?;
        let lock=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(root.join("uwp-loopback.lock"))?;
        FileExt::try_lock_exclusive(&lock).context("其他 Toolkit Loopback 操作正在執行")?;
        let api=FirewallApi::load()?;
        // SetAppContainerConfig replaces the entire list. Preserve every other
        // SID and its original attributes, and keep their allocations alive.
        let current=Config::read(&api)?;
        let mut rows=current.rows()?;
        let before:BTreeMap<_,_>=rows.iter().map(|(name,row)|(name.clone(),row.attributes)).collect();
        let mut expected=before.clone();
        if expected.contains_key(&sid)==add{return Ok(());}
        let mut parsed=ParsedSid(null_mut());
        if add{
            let text:Vec<u16>=sid.encode_utf16().chain(Some(0)).collect();
            unsafe{win(ConvertStringSidToSidW(text.as_ptr(),&mut parsed.0))?;}
            ensure!(!parsed.0.is_null(),"Invalid AppContainer SID conversion");
            expected.insert(sid.clone(),0);
            rows.push((sid.clone(),SidAttr{sid:parsed.0,attributes:0}));
        }else{
            expected.remove(&sid);
            rows.retain(|(name,_)|name!=&sid);
        }
        ensure!(rows.len()<=10_000,"Loopback exemption count too large");
        let mut entries:Vec<_>=rows.into_iter().map(|(_,row)|row).collect();
        let entries_ptr=if entries.is_empty(){null_mut()}else{entries.as_mut_ptr()};
        let latest:BTreeMap<_,_>=Config::read(&api)?.rows()?.into_iter()
            .map(|(name,row)|(name,row.attributes)).collect();
        ensure!(latest==before,"Loopback 豁免在寫入前已被其他程式修改，未寫入");
        unsafe{status((api.set_config)(entries.len() as u32,entries_ptr))?;}
        let mut verified:BTreeMap<_,_>=Config::read(&api)?.rows()?.into_iter()
            .map(|(name,row)|(name,row.attributes)).collect();
        // The API may normalize attributes of a newly added SID; all existing
        // unrelated entries must retain both their identity and attributes.
        if add{
            ensure!(verified.remove(&sid).is_some(),"Windows 未保留新增的 Loopback 豁免");
            expected.remove(&sid);
        }
        ensure!(verified==expected,"Loopback 豁免回讀不符；可能有其他程式同時修改");
        // Do not retry or overwrite another program's concurrent change.
        Ok(())
    }
    pub fn add(sid:&str)->Result<()>{update(sid,true)}
    pub fn remove(sid:&str)->Result<()>{update(sid,false)}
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
    fn winrt_current_user_inventory_is_read_only()->Result<()>{
        let packages=package_pairs()?;
        assert!(packages.iter().all(|(full,family)|!full.is_empty()&&!family.is_empty()));
        Ok(())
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
