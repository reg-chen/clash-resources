//! Shared, explicit UAC adapter. Never elevates the GUI itself.
use anyhow::{ensure,Context,Result};
use std::{ffi::OsString,path::Path,time::Duration};
use super::powershell;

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
    let exe=std::env::current_exe()?;
    let arguments=args.iter().map(|s|quote_arg(s)).collect::<Vec<_>>().join(" ");
    let variables=vec![
        (OsString::from("TOOLKIT_ELEVATED_EXE"),exe.into_os_string()),
        (OsString::from("TOOLKIT_ELEVATED_ARGS"),arguments.into()),
    ];
    powershell::run(r#"$ErrorActionPreference='Stop'
$p = Start-Process -FilePath $env:TOOLKIT_ELEVATED_EXE -ArgumentList $env:TOOLKIT_ELEVATED_ARGS -Verb RunAs -Wait -PassThru
exit $p.ExitCode"#,&variables,Duration::from_secs(300))?;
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
