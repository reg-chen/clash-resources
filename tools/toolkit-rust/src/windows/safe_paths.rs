//! Opt-in HKLM SAFE_PATHS append; preserve existing values and registry type.
use anyhow::{ensure,Context,Result};
use std::path::{Path,PathBuf};
use super::elevation;

fn identity(value:&str)->String{
    let value=value.trim().trim_matches('"').replace('/',"\\").to_lowercase();
    #[cfg(windows)]
    {
        // Match .NET GetFullPath lexically, without resolving mapped drives
        // or symlinks. The original path spelling is still what gets stored.
        use crate::windows::native::wide;
        use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
        if let Ok(input)=wide(&value){
            let mut output=vec![0u16;32768];
            let len=unsafe{GetFullPathNameW(input.as_ptr(),output.len() as u32,output.as_mut_ptr(),std::ptr::null_mut())};
            if len>0 && (len as usize)<output.len(){
                if let Ok(normalized)=String::from_utf16(&output[..len as usize]){
                    return normalized.trim_end_matches('\\').to_lowercase();
                }
            }
        }
    }
    let unc=value.starts_with("\\\\");
    let mut pieces:Vec<&str>=Vec::new();
    for p in value.split('\\'){
        match p{
            ""|"."=>{},
            ".." if pieces.last().is_some_and(|v|*v!=".."&&!v.ends_with(':'))=>{pieces.pop();},
            _=>pieces.push(p)
        }
    }
    format!("{}{}",if unc{"\\\\"}else{""},pieces.join("\\"))
}
pub fn append_value(current:&str,directory:&str)->Result<(String,bool)>{
    let target=directory.trim();
    ensure!(!target.is_empty()&&!target.contains([';','\0','\r','\n']),"SAFE_PATHS 目錄不得為空或包含分號。");
    if current.split(';').filter(|s|!s.trim().is_empty()).any(|s|identity(s)==identity(target)){
        return Ok((current.into(),false));
    }
    let prefix=current.trim_end_matches(';');
    Ok((if prefix.is_empty(){target.into()}else{format!("{prefix};{target}")},true))
}
fn subdir(root:&Path,name:&str)->Result<PathBuf>{
    ensure!(root.is_absolute(),"輸出目錄必須是絕對路徑。");
    // Preserve the drive-letter spelling, do not canonicalize mapped drives.
    Ok(root.join(name))
}
pub fn provider_directory(root:&Path)->Result<PathBuf>{subdir(root,"providers")}
pub fn certificate_directory(root:&Path)->Result<PathBuf>{subdir(root,"certs")}

fn validate(directory:&str)->Result<&str>{
    let directory=directory.trim();
    append_value("",directory)?;
    ensure!(Path::new(directory).is_absolute(),"SAFE_PATHS 必須為絕對路徑");
    Ok(directory)
}

#[cfg(windows)]
mod win{
    use super::*;
    use crate::windows::{native::wide,registry::Key};
    use windows_sys::Win32::{
        System::Registry::{HKEY_LOCAL_MACHINE,KEY_QUERY_VALUE,KEY_SET_VALUE,REG_EXPAND_SZ},
        UI::WindowsAndMessaging::{FindWindowW,SendMessageTimeoutW,SMTO_ABORTIFHUNG,WM_SETTINGCHANGE},
    };
    const KEY:&str=r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    fn notify_shell(){
        // Preserve the existing Explorer-only notification (no desktop-wide broadcast).
        let Ok(class)=wide("Shell_TrayWnd") else{return;};
        let Ok(name)=wide("Environment") else{return;};
        unsafe{
            let hwnd=FindWindowW(class.as_ptr(),std::ptr::null());
            if !hwnd.is_null(){
                let mut result=0usize;
                SendMessageTimeoutW(hwnd,WM_SETTINGCHANGE,0,name.as_ptr() as isize,SMTO_ABORTIFHUNG,1000,&mut result);
            }
        }
    }
    pub(super) fn operation(directory:&str,write:bool)->Result<bool>{
        let directory=validate(directory)?;
        let access=if write{KEY_QUERY_VALUE|KEY_SET_VALUE}else{KEY_QUERY_VALUE};
        let key=Key::open(HKEY_LOCAL_MACHINE,KEY,access)?.context("找不到系統環境變數登錄機碼")?;
        let _lock=if write{
            use fs2::FileExt;
            use std::fs::{self,OpenOptions};
            let root=crate::logging::local_data_root()?;
            fs::create_dir_all(&root)?;
            let file=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(root.join("safe-paths.lock"))?;
            FileExt::try_lock_exclusive(&file).context("其他 Toolkit SAFE_PATHS 操作正在執行")?;
            Some(file)
        }else{None};
        let original=key.string("SAFE_PATHS")?;
        let (current,kind)=original.clone().unwrap_or((String::new(),REG_EXPAND_SZ));
        let (updated,changed)=append_value(&current,directory)?;
        if write && changed{
            // Do not overwrite a change observed since the initial read.
            ensure!(key.string("SAFE_PATHS")?==original,"SAFE_PATHS 同時被其他程式修改，未寫入");
            key.set_string("SAFE_PATHS",&updated,kind)?;
            let (written,written_kind)=key.string("SAFE_PATHS")?.context("SAFE_PATHS 回讀失敗")?;
            ensure!(written_kind==kind && written==updated,"SAFE_PATHS 寫入後驗證不符");
            notify_shell();
        }
        Ok(if write{changed}else{!changed})
    }
}
#[cfg(not(windows))]
fn operation(directory:&str,_write:bool)->Result<bool>{
    validate(directory)?;
    anyhow::bail!("SAFE_PATHS 僅支援 Windows")
}
#[cfg(windows)]
use win::operation;
pub fn present(directory:&str)->Result<bool>{operation(directory,false)}
pub fn append_machine(directory:&str)->Result<bool>{operation(directory,true)}
pub fn ensure_machine(directory:&str)->Result<bool>{
    if present(directory)?{return Ok(false);}
    match append_machine(directory){
        Ok(changed)=>Ok(changed),
        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::PermissionDenied)=>{
            elevation::run_self(&["--safe-paths-append",directory]).context("SAFE_PATHS 更新未完成")?;
            ensure!(present(directory)?,"更新程序已返回，但 SAFE_PATHS 未包含指定目錄。");
            Ok(true)
        }
        Err(e)=>Err(e)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[cfg(windows)]
    #[test]
    fn machine_registry_read_only()->Result<()>{
        // This test does not require elevation or mutate system state.
        let _=present(r"C:\VPN-Network-Toolkit-Test\providers")?;
        Ok(())
    }
    #[test]
    fn preserve_values_and_order()->Result<()>{
        assert_eq!(append_value(r"P:\Clash\providers;C:\Other;",r"p:/clash/providers/")?,(r"P:\Clash\providers;C:\Other;".into(),false));
        assert_eq!(append_value(r"P:\One;C:\Two;",r"P:\Clash\certs")?,(r"P:\One;C:\Two;P:\Clash\certs".into(),true));
        assert!(append_value("","x;y").is_err());
        Ok(())
    }
}
