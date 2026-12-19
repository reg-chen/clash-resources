//! Shared, explicit UAC adapter. Never elevates the GUI itself.
use anyhow::{ensure,Context,Result};
use std::path::Path;

pub fn quote_arg(value:&str)->String{
    let mut out=String::from("\"");
    let mut slashes=0usize;
    for c in value.chars(){
        if c=='\\'{slashes+=1;continue;}
        if c=='"'{out.push_str(&"\\".repeat(slashes*2+1));}
        else{out.push_str(&"\\".repeat(slashes));}
        out.push(c);slashes=0;
    }
    out.push_str(&"\\".repeat(slashes*2));out.push('"');out
}

pub fn run_self(args:&[&str])->Result<()>{
    ensure!(!args.iter().any(|s|s.contains('\0')),"Invalid elevation argument");
    #[cfg(not(windows))]
    {
        let _=args;
        anyhow::bail!("UAC 僅支援 Windows")
    }
    #[cfg(windows)]
    {
        let args=args.iter().map(|s|s.to_string()).collect::<Vec<_>>();
        std::thread::spawn(move||run_windows(&args)).join()
            .map_err(|_|anyhow::anyhow!("UAC 執行緒異常"))?
    }
}
#[cfg(windows)]
fn run_windows(args:&[String])->Result<()>{
        use super::native::{wide,Handle,win,Apartment};
        use windows::Win32::System::Com::COINIT_APARTMENTTHREADED;
        use std::{io,mem::{size_of,zeroed}};
        use windows_sys::Win32::{
            Foundation::{WAIT_OBJECT_0,WAIT_TIMEOUT},
            System::Threading::{WaitForSingleObject,GetExitCodeProcess},
            UI::{Shell::{ShellExecuteExW,SHELLEXECUTEINFOW,SEE_MASK_NOCLOSEPROCESS,SEE_MASK_NOASYNC},WindowsAndMessaging::SW_SHOWNORMAL},
        };
        let _apartment=Apartment::new(COINIT_APARTMENTTHREADED)?;
        let exe=wide(std::env::current_exe()?)?;
        let arguments=wide(args.iter().map(|s|quote_arg(s)).collect::<Vec<_>>().join(" "))?;
        let verb=wide("runas")?;
        let mut info:SHELLEXECUTEINFOW=unsafe{zeroed()};
        info.cbSize=size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;
        info.lpVerb=verb.as_ptr();
        info.lpFile=exe.as_ptr();
        info.lpParameters=arguments.as_ptr();
        info.nShow=SW_SHOWNORMAL;
        // The shell owns the standard UAC consent/credential prompt.
        win(unsafe{ShellExecuteExW(&mut info)}).context("管理員權限操作未啟動")?;
        ensure!(!info.hProcess.is_null(),"提權程序未回傳控制代碼");
        let process=Handle(info.hProcess);
        match unsafe{WaitForSingleObject(process.0,300_000)}{
            WAIT_OBJECT_0=>{},
            WAIT_TIMEOUT=>anyhow::bail!("提權程序尚未結束；操作逾時"),
            _=>return Err(io::Error::last_os_error()).context("等待提權程序失敗"),
        }
        let mut code=0;
        win(unsafe{GetExitCodeProcess(process.0,&mut code)})?;
        ensure!(code==0,"提權程序失敗（退出碼 {code}）");
        Ok(())
}
pub fn path_arg(path:&Path)->Result<&str>{path.to_str().context("Invalid Windows path encoding")}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn windows_quoting(){
        assert_eq!(quote_arg(r"C:\some folder\"),r#""C:\some folder\\""#);
        assert_eq!(quote_arg("a\"b"),r#""a\"b""#);
        assert_eq!(quote_arg(""),"\"\"");
    }
}
