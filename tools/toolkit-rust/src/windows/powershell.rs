//! Execute trusted, embedded PowerShell scripts; data is passed as environment
//! variables, never interpolated into script text.
use anyhow::{ensure, Context, Result};
use std::{ffi::OsString,time::Duration};

pub fn run(script:&str,variables:&[(OsString,OsString)],timeout:Duration)->Result<String>{
    #[cfg(not(windows))]
    {
        let _=(script,variables,timeout);
        anyhow::bail!("Windows 系統功能僅支援 Windows。")
    }
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD,Engine};
        use std::{fs,io::{Read,Seek,SeekFrom},os::windows::process::CommandExt,path::PathBuf,process::{Command,Stdio}};
        use wait_timeout::ChildExt;
        let system=PathBuf::from(std::env::var_os("SystemRoot").context("Missing SystemRoot")?);
        ensure!(system.is_absolute(),"Invalid SystemRoot");
        let executable=system.join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        ensure!(executable.is_file(),"找不到 Windows PowerShell");
        let work=crate::logging::local_data_root()?.join("process");
        fs::create_dir_all(&work)?;
        let mut stdout=tempfile::tempfile_in(&work)?;
        let mut stderr=tempfile::tempfile_in(&work)?;
        let script=format!("[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)\n{script}");
        let bytes:Vec<u8>=script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut child=Command::new(executable)
            .args(["-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",&STANDARD.encode(bytes)])
            .envs(variables.iter().map(|(k,v)|(k,v)))
            .stdin(Stdio::null()).stdout(Stdio::from(stdout.try_clone()?)).stderr(Stdio::from(stderr.try_clone()?))
            .creation_flags(0x08000000).spawn().context("無法啟動 Windows PowerShell")?;
        let status=match child.wait_timeout(timeout){
            Ok(Some(status))=>status,
            Ok(None)=>{let _=child.kill();let _=child.wait();anyhow::bail!("Windows PowerShell 操作逾時");}
            Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.into());}
        };
        fn read(file:&mut std::fs::File)->Result<String>{
            file.seek(SeekFrom::Start(0))?;
            let mut bytes=Vec::new();
            file.take(4*1024*1024+1).read_to_end(&mut bytes)?;
            ensure!(bytes.len()<=4*1024*1024,"PowerShell response too large");
            Ok(String::from_utf8_lossy(&bytes).trim_start_matches('\u{feff}').trim().to_owned())
        }
        let out=read(&mut stdout)?;
        let err=read(&mut stderr)?;
        ensure!(status.success(),"{}",if !err.is_empty(){err}else if !out.is_empty(){out.clone()}else{format!("Windows PowerShell failed: {status}")});
        Ok(out)
    }
}
