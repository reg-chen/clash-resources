//! Canonical Toolkit data locations, shared by GUI and headless operations.
use anyhow::{Context, Result, ensure};
use std::{fs, path::{Component, Path, PathBuf}};

fn appdata_base(variable: &str, fallback: &str) -> Result<PathBuf> {
    std::env::var_os(variable).filter(|v| !v.is_empty()).map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|p| p.join("AppData").join(fallback)))
        .with_context(|| format!("Cannot resolve {variable}"))
}
pub fn toolkit_root(base: &Path) -> PathBuf {
    base.join("reg-chen").join("VPN-Network-Toolkit")
}
pub fn local_root() -> Result<PathBuf> {
    Ok(toolkit_root(&appdata_base("LOCALAPPDATA", "Local")?))
}
pub fn roaming_base() -> Result<PathBuf> {
    appdata_base("APPDATA", "Roaming")
}
pub fn roaming_root() -> Result<PathBuf> {
    Ok(toolkit_root(&roaming_base()?))
}
pub(crate) fn resolve_output_root(path:&Path)->Result<PathBuf>{
    ensure!(path.is_absolute(),"請使用絕對輸出目錄。");
    // Resolve existing ancestors before creating anything; do not follow an
    // unresolved parent traversal or reinterpret a drive root.
    ensure!(!path.components().any(|c|matches!(c,Component::ParentDir)),"輸出目錄不可包含上層路徑");
    #[cfg(windows)]
    for component in path.components(){
        if let Component::Normal(name)=component{
            let name=name.to_string_lossy();
            let stem=name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
            let reserved=matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")
                || ["COM","LPT"].iter().any(|prefix|stem.strip_prefix(*prefix).is_some_and(|n|matches!(n,"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³")));
            ensure!(!reserved && !name.ends_with(['.',' ']) && !name.chars().any(|c|c.is_control()||r#"<>:"/\|?*"#.contains(c)),"不合法的 Windows 目錄名稱：{name}");
        }
    }
    let mut ancestor=path;
    let mut suffix=Vec::new();
    loop{
        match fs::symlink_metadata(ancestor){
            Ok(_)=>break,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                suffix.push(ancestor.file_name().context("磁碟或網路根目錄不存在")?.to_owned());
                ancestor=ancestor.parent().context("磁碟或網路根目錄不存在")?;
            }
            Err(e)=>return Err(e.into()),
        }
    }
    let mut root=dunce::canonicalize(ancestor)?;
    ensure!(root.is_dir(),"輸出目錄不是資料夾");
    for part in suffix.into_iter().rev(){root.push(part);}
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output_root_requires_an_existing_directory_ancestor() -> Result<()> {
        let dir=tempfile::tempdir()?;
        let missing=dir.path().join("new").join("child");
        assert!(resolve_output_root(&missing).is_ok());
        assert!(!missing.exists());
        let file=dir.path().join("file");
        fs::write(&file,b"test")?;
        assert!(resolve_output_root(&file).is_err());
        assert!(resolve_output_root(&file.join("child")).is_err());
        assert!(resolve_output_root(Path::new("relative")).is_err());
        assert!(resolve_output_root(&dir.path().join("..").join("child")).is_err());
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn invalid_windows_paths_are_rejected() -> Result<()> {
        let dir=tempfile::tempdir()?;
        for invalid in ["bad?name","NUL.txt","bad.","bad "]{
            assert!(resolve_output_root(&dir.path().join(invalid)).is_err());
        }
        if let Some(root)=('D'..='Z').map(|letter|PathBuf::from(format!("{letter}:\\"))).find(|root|!root.exists()){
            assert!(resolve_output_root(&root.join("Clash")).is_err());
        }
        Ok(())
    }
    #[test]
    fn root_has_single_product_identity() {
        let base = Path::new("base");
        assert_eq!(toolkit_root(base), base.join("reg-chen").join("VPN-Network-Toolkit"));
    }
}
