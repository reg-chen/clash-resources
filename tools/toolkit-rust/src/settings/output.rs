//! Output directory contract shared by the GUI and the headless CLI.
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use std::{fs,path::{Component,Path,PathBuf}};
use crate::settings;

fn resolve_output_root(path:&Path)->Result<PathBuf>{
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

pub(crate) fn resolve_mrs_root(path:&Path)->Result<PathBuf>{
    let root=resolve_output_root(path)?;
    ensure!(root.parent().is_some() && !root.ancestors().any(|p|p.join(".git").exists()),"本機輸出不可位於 Git 工作樹或磁碟根目錄內。");
    Ok(root)
}

#[derive(Clone,Debug,PartialEq,Eq,Deserialize,Serialize)]
pub struct OutputDirectories{pia:String,surfshark:String,warp:String,mrs:String,doh:String}
pub(crate) fn path_value(value:Option<&Value>)->String{
    value.and_then(Value::as_str).unwrap_or_default().trim().to_owned()
}
fn output_values(profile:&Map<String,Value>,config:&Map<String,Value>)->OutputDirectories{
    let provider=|name:&str|path_value(config.get("providers").and_then(|p|p.get(name)).and_then(|p|p.get("out_dir")));
    OutputDirectories{
        pia:provider("pia"),surfshark:provider("surfshark"),warp:provider("warp"),
        mrs:path_value(profile.get("directory")),
        doh:path_value(config.get("doh").and_then(|d|d.get("cert_root"))),
    }
}
impl OutputDirectories{
    fn incomplete(&self)->bool{
        [&self.pia,&self.surfshark,&self.warp,&self.mrs,&self.doh].iter().any(|path|path.is_empty())
    }
}
/// An absent field means preserve its stored value. GUI submits all five;
/// headless callers may explicitly configure only the directories they need.
#[derive(Clone,Debug,Default)]
pub struct OutputDirectoryUpdate{
    pub pia:Option<String>,pub surfshark:Option<String>,pub warp:Option<String>,pub mrs:Option<String>,pub doh:Option<String>
}
impl From<OutputDirectories> for OutputDirectoryUpdate{
    fn from(paths:OutputDirectories)->Self{
        Self{pia:Some(paths.pia),surfshark:Some(paths.surfshark),warp:Some(paths.warp),mrs:Some(paths.mrs),doh:Some(paths.doh)}
    }
}
impl OutputDirectoryUpdate{
    pub fn unified(root:String)->Self{
        Self{pia:Some(root.clone()),surfshark:Some(root.clone()),warp:Some(root.clone()),mrs:Some(root.clone()),doh:Some(root)}
    }
    fn fields(&self)->[(&str,Option<&str>);5]{
        [("PIA",self.pia.as_deref()),("Surfshark",self.surfshark.as_deref()),("WARP",self.warp.as_deref()),("MRS",self.mrs.as_deref()),("DNS / TLS",self.doh.as_deref())]
    }
    fn validate(&self)->Result<()>{
        let fields=self.fields();
        ensure!(fields.iter().any(|(_,path)|path.is_some()),"請至少指定一個目錄。");
        for (label,root) in fields{
            let Some(root)=root else{continue;};
            let path=Path::new(root.trim());
            let resolved=if label=="MRS"{resolve_mrs_root(path)}else{resolve_output_root(path)};
            resolved.with_context(||format!("{label}：目錄無效（{root}）"))?;
        }
        Ok(())
    }
}
pub(crate) fn output_setup(profile:&Map<String,Value>,config:&Map<String,Value>)->Option<OutputDirectories>{
    let paths=output_values(profile,config);
    paths.incomplete().then_some(paths)
}
fn apply_output_paths(profile:&mut Map<String,Value>,config:&mut Map<String,Value>,paths:&OutputDirectoryUpdate)->Result<()>{
    if let Some(root)=paths.mrs.as_deref(){
        if path_value(profile.get("directory"))!=root.trim(){profile.remove("takeover_root");}
        profile.insert("directory".into(),json!(root.trim()));
    }
    for (name,root) in [("pia",paths.pia.as_deref()),("surfshark",paths.surfshark.as_deref()),("warp",paths.warp.as_deref())]{
        if let Some(root)=root{settings::provider_entry(config,name)?.insert("out_dir".into(),json!(root.trim()));}
    }
    if let Some(root)=paths.doh.as_deref(){
        config.entry("doh").or_insert_with(||json!({})).as_object_mut().context("Invalid DNS / TLS settings")?
            .insert("cert_root".into(),json!(root.trim()));
    }
    Ok(())
}
/// Read only; the defaults in the form are never persisted before validation.
pub fn pending_setup()->Result<Option<OutputDirectories>>{
    let profile=settings::load_profile(&settings::profile_path()?)?;
    let config=settings::load_settings()?;
    Ok(output_setup(&profile,&config))
}
pub fn save(paths:OutputDirectories)->Result<OutputDirectories>{save_update(paths.into())}
pub fn save_update(paths:OutputDirectoryUpdate)->Result<OutputDirectories>{
    paths.validate()?;
    let profile_path=settings::profile_path()?;
    let mut profile=settings::load_profile(&profile_path)?;
    let mut config=settings::load_settings()?;
    let original=profile.clone();
    apply_output_paths(&mut profile,&mut config,&paths)?;
    if profile!=original{settings::write_json(&profile_path,&profile)?;}
    if [&paths.pia,&paths.surfshark,&paths.warp,&paths.doh].iter().any(|path|path.is_some()){
        if let Err(error)=settings::save_settings(&config){
            if profile!=original{settings::write_json(&profile_path,&original).context("儲存失敗，且無法回復 MRS 設定")?;}
            return Err(error);
        }
    }
    Ok(output_values(&profile,&config))
}
#[cfg(test)]
mod output_setup_tests{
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

    #[test]fn any_missing_directory_requires_setup()->Result<()>{
        let mut profile=Map::new();
        let mut config=Map::new();
        assert!(output_setup(&profile,&config).is_some());
        let paths=OutputDirectories{pia:"pia".into(),surfshark:"ss".into(),warp:"warp".into(),mrs:"mrs".into(),doh:"cert".into()};
        config.insert("doh".into(),json!({"host":"example.test"}));
        settings::provider_entry(&mut config,"pia")?.insert("remember_credentials".into(),json!(true));
        profile.insert("directory".into(),json!("old"));
        profile.insert("takeover_root".into(),json!("old"));
        apply_output_paths(&mut profile,&mut config,&paths.clone().into())?;
        assert_eq!(output_values(&profile,&config),paths);
        assert!(output_setup(&profile,&config).is_none());
        assert_eq!(config["doh"]["host"],"example.test");
        assert_eq!(config["providers"]["pia"]["remember_credentials"],true);
        assert!(!profile.contains_key("takeover_root"));
        for name in ["pia","surfshark","warp"]{
            let mut missing=config.clone();
            settings::provider_entry(&mut missing,name)?.remove("out_dir");
            assert!(output_setup(&profile,&missing).is_some());
        }
        let mut missing=config.clone();missing.remove("doh");
        assert!(output_setup(&profile,&missing).is_some());
        profile.insert("directory".into(),json!(" "));
        assert!(output_setup(&profile,&config).is_some());
        Ok(())
    }
    #[test]fn individual_settings_preserve_other_fields()->Result<()>{
        let mut profile=Map::new();
        let mut config=Map::new();
        profile.insert("directory".into(),json!("existing"));
        let update=OutputDirectoryUpdate{warp:Some("new".into()),..Default::default()};
        apply_output_paths(&mut profile,&mut config,&update)?;
        let paths=output_values(&profile,&config);
        assert_eq!(paths.mrs,"existing");
        assert_eq!(paths.warp,"new");
        assert!(paths.pia.is_empty());
        assert!(output_setup(&profile,&config).is_some());
        Ok(())
    }
    #[test]fn validate_all_before_writing()->Result<()>{
        let temp=tempfile::tempdir()?;
        let root=temp.path().join("new").to_string_lossy().into_owned();
        let mut paths=OutputDirectoryUpdate::unified(root.clone());
        paths.validate()?;
        paths.doh=Some("relative".into());
        assert!(paths.validate().is_err());
        assert!(!temp.path().join("new").exists());
        Ok(())
    }
}
