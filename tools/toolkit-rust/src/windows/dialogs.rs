//! Shell Common Item Dialog, on its own STA, without a script or .NET dependency.
use anyhow::{ensure,Result};
use std::path::PathBuf;

pub fn pick(kind:&str,initial:&str)->Result<Option<PathBuf>>{
    ensure!(matches!(kind,"directory"|"zip"|"exe"|"json-open"|"json-save"),"Unsupported file dialog");
    #[cfg(not(windows))]
    {
        let _=(kind,initial);
        anyhow::bail!("Windows 檔案選擇器僅支援 Windows")
    }
    #[cfg(windows)]
    {
        let (kind,initial)=(kind.to_owned(),initial.to_owned());
        std::thread::spawn(move||win::pick(&kind,&initial)).join()
            .map_err(|_|anyhow::anyhow!("檔案選擇器執行緒異常"))?
    }
}

#[cfg(windows)]
mod win{
    use super::*;
    use crate::windows::native::{Apartment,from_wide,wide};
    use std::path::Path;
    use windows::{
        core::{PCWSTR,PWSTR,w},
        Win32::{
            System::Com::{CoCreateInstance,CoTaskMemFree,CLSCTX_INPROC_SERVER,COINIT_APARTMENTTHREADED},
            UI::Shell::{IFileDialog,IShellItem,FileOpenDialog,FileSaveDialog,SHCreateItemFromParsingName,
                Common::COMDLG_FILTERSPEC,FOS_FORCEFILESYSTEM,FOS_NOCHANGEDIR,FOS_PICKFOLDERS,FOS_FILEMUSTEXIST,
                FOS_PATHMUSTEXIST,FOS_OVERWRITEPROMPT,SIGDN_FILESYSPATH},
        },
    };
    struct ShellString(PWSTR);
    impl Drop for ShellString{
        fn drop(&mut self){if !self.0.0.is_null(){unsafe{CoTaskMemFree(Some(self.0.0.cast()));}}}
    }
    pub(super) fn pick(kind:&str,initial:&str)->Result<Option<PathBuf>>{
        let _apartment=Apartment::new(COINIT_APARTMENTTHREADED)?;
        unsafe{
            let dialog:IFileDialog=CoCreateInstance(if kind=="json-save"{&FileSaveDialog}else{&FileOpenDialog},None,CLSCTX_INPROC_SERVER)?;
            let mut flags=dialog.GetOptions()?|FOS_FORCEFILESYSTEM|FOS_NOCHANGEDIR|FOS_PATHMUSTEXIST;
            if kind=="directory"{
                flags|=FOS_PICKFOLDERS;
                dialog.SetTitle(w!("選擇輸出目錄"))?;
            }else{
                let filter=match kind{
                    "zip"=>COMDLG_FILTERSPEC{pszName:w!("ZIP (*.zip)"),pszSpec:w!("*.zip")},
                    "exe"=>COMDLG_FILTERSPEC{pszName:w!("EXE (*.exe)"),pszSpec:w!("*.exe")},
                    _=>COMDLG_FILTERSPEC{pszName:w!("JSON (*.json)"),pszSpec:w!("*.json")},
                };
                dialog.SetFileTypes(&[filter])?;
                if kind=="json-save"{flags|=FOS_OVERWRITEPROMPT;dialog.SetDefaultExtension(w!("json"))?;}
                else{flags|=FOS_FILEMUSTEXIST;}
            }
            dialog.SetOptions(flags)?;
            let path=Path::new(initial);
            let folder=if path.is_dir(){Some(path)}else if kind!="directory" && path.is_absolute(){path.parent().filter(|p|p.is_dir())}else{None};
            if let Some(folder)=folder{
                let name=wide(folder.as_os_str())?;
                let item:IShellItem=SHCreateItemFromParsingName(PCWSTR(name.as_ptr()),None)?;
                dialog.SetFolder(&item)?;
            }
            if kind!="directory" && path.is_absolute() && !path.is_dir(){
                if let Some(file)=path.file_name(){
                    let name=wide(file)?;
                    dialog.SetFileName(PCWSTR(name.as_ptr()))?;
                }
            }
            match dialog.Show(None){
                Ok(())=>{},
                Err(e) if e.code().0 as u32==0x800704c7=>return Ok(None),
                Err(e)=>return Err(e.into()),
            }
            let result=dialog.GetResult()?;
            let name=ShellString(result.GetDisplayName(SIGDN_FILESYSPATH)?);
            ensure!(!name.0.0.is_null(),"檔案選擇器未回傳路徑");
            let len=name.0.len();
            ensure!(len>0 && len<=32767,"檔案選擇器回傳無效路徑");
            Ok(Some(PathBuf::from(from_wide(std::slice::from_raw_parts(name.0.0,len)))))
        }
    }
}
