//! Opt-in HKLM SAFE_PATHS append; preserve existing values and registry type.
use anyhow::{ensure,Context,Result};
use std::{ffi::OsString,path::{Path,PathBuf},time::Duration};
use super::{elevation,powershell};
const SCRIPT:&str=include_str!("safe_paths.ps1");

fn identity(value:&str)->String{
    let value=value.trim().trim_matches('"').replace('/',"\\").to_lowercase();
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

fn operation(directory:&str,op:&str)->Result<String>{
    append_value("",directory)?;
    ensure!(Path::new(directory).is_absolute(),"SAFE_PATHS 必須為絕對路徑");
    let vars=[(OsString::from("TOOLKIT_SAFE_PATH"),directory.into()),(OsString::from("TOOLKIT_SAFE_OP"),op.into())];
    powershell::run(SCRIPT,&vars,Duration::from_secs(30))
}
pub fn present(directory:&str)->Result<bool>{
    match operation(directory,"read")?.as_str(){
        "PRESENT"=>Ok(true),"MISSING"=>Ok(false),_=>anyhow::bail!("Invalid SAFE_PATHS query result")
    }
}
pub fn append_machine(directory:&str)->Result<bool>{
    match operation(directory,"append")?.as_str(){
        "PRESENT"=>Ok(false),"ADDED"=>Ok(true),"DENIED"=>Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
        _=>anyhow::bail!("Invalid SAFE_PATHS update result")
    }
}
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
    #[test]
    fn preserve_values_and_order()->Result<()>{
        assert_eq!(append_value(r"P:\Clash\providers;C:\Other;",r"p:/clash/providers/")?,(r"P:\Clash\providers;C:\Other;".into(),false));
        assert_eq!(append_value(r"P:\One;C:\Two;",r"P:\Clash\certs")?,(r"P:\One;C:\Two;P:\Clash\certs".into(),true));
        assert!(append_value("","x;y").is_err());
        Ok(())
    }
}
