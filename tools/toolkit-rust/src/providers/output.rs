//! Local provider payload publication and optional explicit source-tree topology sync.
use anyhow::{ensure,Context,Result};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Write,path::{Path,PathBuf}};
use crate::logging::Sink;
use super::location;

pub fn atomic_write(path:&Path,bytes:&[u8])->Result<()>{
    let parent=path.parent().context("Missing output parent")?;
    fs::create_dir_all(parent)?;
    let mut pending=tempfile::NamedTempFile::new_in(parent)?;
    pending.write_all(bytes)?;
    pending.as_file().sync_all()?;
    pending.persist(path).map_err(|e|e.error)?;
    Ok(())
}
pub(crate) fn managed_paths(root:&Path,filename:&str,paths:&mut Vec<PathBuf>)->Result<()>{
    if !root.is_dir(){return Ok(());}
    for entry in fs::read_dir(root)?{
        let entry=entry?;
        let meta=fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink(){continue;}
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes()&0x400!=0{continue;}
        }
        if meta.is_dir(){managed_paths(&entry.path(),filename,paths)?;}
        else if meta.is_file() && entry.file_name()==filename{paths.push(entry.path());}
    }
    Ok(())
}
/// Write new payloads first, then remove stale files belonging only to this vendor.
pub fn publish(root:&Path,filename:&str,docs:&BTreeMap<PathBuf,String>,clean_stale:bool,sink:&mut impl Sink)->Result<Vec<PathBuf>>{
    ensure!(!docs.is_empty(),"No provider payloads");
    for relative in docs.keys(){
        ensure!(!relative.is_absolute() && relative.components().all(|c|matches!(c,std::path::Component::Normal(_))),"Unsafe provider output path");
        let mut path=root.to_owned();
        for part in relative.components(){
            path.push(part);
            if let Ok(meta)=fs::symlink_metadata(&path){
                ensure!(!meta.file_type().is_symlink(),"Symlink in provider output path");
                #[cfg(windows)]{
                    use std::os::windows::fs::MetadataExt;
                    ensure!(meta.file_attributes()&0x400==0,"Reparse point in provider output path");
                }
            }
        }
    }
    let mut existing=Vec::new();
    if clean_stale{managed_paths(root,filename,&mut existing)?;}
    let mut written=Vec::new();
    for (relative,doc) in docs{
        let target=root.join(relative);
        atomic_write(&target,doc.as_bytes())?;
        sink.emit(&format!("[WRITE] {}",target.display()))?;
        written.push(target);
    }
    let active:BTreeSet<_>=written.iter().collect();
    for stale in existing{
        if active.contains(&stale){continue;}
        fs::remove_file(&stale)?;
        sink.emit(&format!("[REMOVE] {}",stale.display()))?;
        let mut parent=stale.parent();
        while let Some(dir)=parent{
            if dir==root || fs::remove_dir(dir).is_err(){break;}
            parent=dir.parent();
        }
    }
    Ok(written)
}

fn replace_block(text:&str,marker:&str,block:&str)->Result<String>{
    let begin=format!("// BEGIN GENERATED {marker}");
    let end=format!("// END GENERATED {marker}");
    let start=text.find(&begin).context("Missing generated block")?;
    let finish=text[start+begin.len()..].find(&end).context("Missing generated block end")?+start+begin.len()+end.len();
    Ok(format!("{}{block}{}",&text[..start],&text[finish..]))
}
/// Packaged tools do not implicitly modify a repository. Source tooling can pass
/// an explicit checked-out override file, retaining both generated blocks.
pub fn sync_topology(path:&Path,marker:&str,const_name:&str,values:&[String],source:&str,generator:&str)->Result<()>{
    let original=fs::read_to_string(path)?;
    let mut block=format!("// BEGIN GENERATED {marker}\n// AUTO-GENERATED from {source}.\n// Do not edit this block by hand; regenerate it with {generator}.\nconst {const_name} = [\n");
    for value in values{block.push_str(&format!("  {},\n",serde_json::to_string(value)?));}
    block.push_str(&format!("];\n// END GENERATED {marker}"));
    let updated=replace_block(&original,marker,&block)?;
    let labels=serde_json::to_string_pretty(&location::labels())?;
    let block=format!("// BEGIN GENERATED VPN LOCATION LABELS\n// AUTO-GENERATED from the shared VPN generator location catalog.\n// Do not edit this block by hand; regenerate it with {generator}.\nconst VPN_LOCATION_LABELS = {labels};\n// END GENERATED VPN LOCATION LABELS");
    let updated=replace_block(&updated,"VPN LOCATION LABELS",&block)?;
    if updated!=original{atomic_write(path,updated.as_bytes())?;}
    Ok(())
}
