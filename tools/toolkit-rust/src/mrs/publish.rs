//! Private workspace lock and recoverable publication transaction.
use anyhow::{ensure, Context, Result};
use fs2::FileExt;
use rand_core::{OsRng,RngCore};
use serde::{Deserialize,Serialize};
use std::{collections::HashSet,fs::{self,File,OpenOptions},io::{self,Write},path::{Path,PathBuf}};
use super::{merge::OUTPUTS,provenance::{self,MANIFEST,HASHES,STATE},source};
use crate::logging::Sink;

pub struct BuildLock(#[allow(dead_code)] File);
impl BuildLock{
    pub fn acquire(path:&Path)->Result<Self>{
        fs::create_dir_all(path.parent().context("Missing lock parent")?)?;
        let file=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        FileExt::try_lock_exclusive(&file)?;
        Ok(Self(file))
    }
}
fn remove_file(path:&Path)->Result<()>{
    match fs::remove_file(path){Ok(())=>Ok(()),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())}
}
fn reparse(meta:&fs::Metadata)->bool{
    if meta.file_type().is_symlink(){return true;}
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 !=0{return true;}
    }
    false
}
pub fn allowed(relative:&str)->bool{
    if OUTPUTS.contains(&relative) || [MANIFEST,HASHES,STATE,"local-mrs.yaml","mrs-overlap.md","mrs-skipped.md",".local-mrs"].contains(&relative){return true;}
    let Some(name)=relative.strip_prefix("sources/mrs/") else{return false;};
    let Some((stem,ext))=name.rsplit_once('.') else{return false;};
    let format=match ext{"txt"=>"text","yaml"=>"yaml","mrs"=>"mrs","json"=>"json","jsonl"=>"jsonl",_=>return false};
    provenance::snapshot_relative(stem,format).is_ok_and(|path|path==relative)
}

/// Refuse junctions and symlinks underneath the canonical output root.
pub fn checked_target(root:&Path,relative:&str)->Result<PathBuf>{
    ensure!(allowed(relative),"Unexpected publication path: {relative}");
    let mut path=root.to_owned();
    for part in relative.split('/'){
        path.push(part);
        match fs::symlink_metadata(&path){
            Ok(meta)=>ensure!(!reparse(&meta),"Reparse point in publication path: {}",path.display()),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
    }
    Ok(path)
}

fn token()->String{
    let mut bytes=[0u8;16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b|format!("{b:02x}")).collect()
}
fn pending_name(name:&str)->bool{
    name.strip_prefix(".local-mrs-publish-").and_then(|s|s.strip_suffix(".tmp"))
        .is_some_and(|s|s.len()==32 && s.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}
fn clean_pending(work:&Path)->Result<()>{
    let journal=work.join("publish-journal");
    if !journal.is_dir(){return Ok(());}
    for record in fs::read_dir(&journal)?{
        let record=record?.path();
        if record.extension().and_then(|s|s.to_str())!=Some("json"){continue;}
        let pending:PathBuf=match serde_json::from_slice(&fs::read(&record)?){
            Ok(p)=>p,
            Err(_)=>{remove_file(&record)?;continue;}
        };
        ensure!(pending.is_absolute() && pending.file_name().and_then(|s|s.to_str()).is_some_and(pending_name),"Invalid local MRS cleanup record");
        remove_file(&pending)?;
        remove_file(&record)?;
    }
    Ok(())
}

#[cfg(windows)]
fn atomic_replace(source:&Path,target:&Path)->Result<()>{
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW,MOVEFILE_REPLACE_EXISTING,MOVEFILE_WRITE_THROUGH};
    let a:Vec<u16>=source.as_os_str().encode_wide().chain(Some(0)).collect();
    let b:Vec<u16>=target.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe{MoveFileExW(a.as_ptr(),b.as_ptr(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)}==0{
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(not(windows))]
fn atomic_replace(source:&Path,target:&Path)->Result<()>{fs::rename(source,target)?;Ok(())}

fn replace(source:&Path,target:&Path,work:&Path)->Result<()>{
    let parent=target.parent().context("Missing publication parent")?;
    fs::create_dir_all(parent)?;
    let key=token();
    let pending=parent.join(format!(".local-mrs-publish-{key}.tmp"));
    let journal=work.join("publish-journal");
    fs::create_dir_all(&journal)?;
    let record=journal.join(format!("{key}.json"));
    let mut entry=OpenOptions::new().create_new(true).write(true).open(&record)?;
    serde_json::to_writer(&mut entry,&pending)?;
    entry.flush()?;
    entry.sync_all()?;
    drop(entry);
    let result=(||->Result<()>{
        let mut dest=OpenOptions::new().create_new(true).write(true).open(&pending)?;
        io::copy(&mut File::open(source)?,&mut dest)?;
        dest.sync_all()?;
        drop(dest);
        atomic_replace(&pending,target)
    })();
    // Retain the journal if cleanup fails, so recovery can retry.
    remove_file(&pending)?;
    remove_file(&record)?;
    result
}

#[derive(Serialize,Deserialize)]
struct Entry{relative:String,existed:bool}
#[derive(Serialize,Deserialize)]
struct Transaction{root:PathBuf,entries:Vec<Entry>}
fn rollback(tx:&Transaction,folder:&Path,work:&Path)->Result<()>{
    ensure!(tx.root.is_absolute() && tx.root.parent().is_some(),"Invalid transaction root");
    ensure!(!tx.root.ancestors().any(|p|p.join(".git").exists()),"Transaction root is a Git work tree");
    ensure!(dunce::canonicalize(&tx.root)?==tx.root,"Transaction root has changed");
    let mut seen=HashSet::new();
    for e in &tx.entries{
        ensure!(seen.insert(&e.relative),"Duplicate transaction path");
        checked_target(&tx.root,&e.relative)?;
        if e.existed{ensure!(folder.join("backup").join(&e.relative).is_file(),"Missing rollback backup");}
    }
    for e in tx.entries.iter().rev(){
        let target=checked_target(&tx.root,&e.relative)?;
        if e.existed{replace(&folder.join("backup").join(&e.relative),&target,work)?;}
        else{remove_file(&target)?;}
    }
    Ok(())
}

/// Recover a previous interrupted publication before clearing the workspace.
/// A failed recovery keeps all backups and blocks a new build.
pub fn cleanup_workspace(work:&Path,sink:&mut impl Sink)->Result<()>{
    if !work.exists(){return Ok(());}
    clean_pending(work)?;
    let folder=work.join("transaction");
    let record=folder.join("transaction.json");
    if record.is_file() && !folder.join("committed").is_file(){
        let tx:Transaction=serde_json::from_slice(&fs::read(&record)?)?;
        rollback(&tx,&folder,work)?;
        sink.emit("Local MRS: recovered interrupted publication")?;
    }
    if folder.join("committed").is_file(){remove_file(&record)?;}
    fs::remove_dir_all(work)?;
    Ok(())
}

pub fn cleanup_legacy(root:&Path)->Result<()>{
    let lock=root.join(".build.lock");
    if !lock.is_file(){return Ok(());}
    {
        let _guard=BuildLock::acquire(&lock)?;
        for entry in fs::read_dir(root)?{
            let entry=entry?;
            let name=entry.file_name();
            let name=name.to_string_lossy();
            let suffix=name.strip_prefix(".build-").or_else(||name.strip_prefix(".rollback-"));
            if suffix.is_some_and(|s|s.len()==8 && s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_')){
                let meta=fs::symlink_metadata(entry.path())?;
                if meta.is_dir() && !reparse(&meta){fs::remove_dir_all(entry.path())?;}
            }
        }
    }
    remove_file(&lock)
}

fn publish_with(stage:&Path,root:&Path,paths:&[String],work:&Path,mut apply:impl FnMut(&Path,&Path,&Path)->Result<()>)->Result<Vec<(String,bool)>>{
    let mut changed=Vec::new();
    let mut seen=HashSet::new();
    for relative in paths{
        ensure!(seen.insert(relative),"Duplicate publication path");
        let target=checked_target(root,relative)?;
        let source=stage.join(relative);
        ensure!(source.is_file(),"Missing publication candidate: {relative}");
        if target.exists(){
            ensure!(target.is_file(),"Output target is not a file: {relative}");
            if target.metadata()?.len()==source.metadata()?.len() && provenance::file_digest(&target)?==provenance::file_digest(&source)?{continue;}
        }
        changed.push(Entry{relative:relative.clone(),existed:target.is_file()});
    }
    let folder=work.join("transaction");
    fs::create_dir(&folder)?;
    for entry in &changed{
        if entry.existed{
            let backup=folder.join("backup").join(&entry.relative);
            fs::create_dir_all(backup.parent().unwrap())?;
            fs::copy(checked_target(root,&entry.relative)?,&backup)?;
            OpenOptions::new().write(true).open(&backup)?.sync_all()?;
        }
    }
    let tx=Transaction{root:root.to_owned(),entries:changed};
    provenance::write_json(&folder.join("transaction.json"),&tx)?;
    let result=(||->Result<()>{
        for entry in &tx.entries{
            apply(&stage.join(&entry.relative),&checked_target(root,&entry.relative)?,work)?;
        }
        source::atomic_write(&folder.join("committed"),b"")?;
        Ok(())
    })();
    if let Err(error)=result{
        // The backup remains intact if rollback itself fails.
        rollback(&tx,&folder,work).with_context(||format!("Publication failed ({error:#}); rollback failed, backups retained"))?;
        remove_file(&folder.join("transaction.json"))?;
        fs::remove_dir_all(&folder)?;
        return Err(error);
    }
    // Only committed entries are exposed; backups remain available until
    // workspace cleanup, allowing summaries to compare the actual old bytes.
    Ok(tx.entries.into_iter().map(|e|(e.relative,e.existed)).collect())
}

pub fn publish(stage:&Path,root:&Path,paths:&[String],work:&Path)->Result<Vec<(String,bool)>>{
    ensure!(paths.iter().all(|p|OUTPUTS.contains(&p.as_str())||["local-mrs.yaml","mrs-overlap.md","mrs-skipped.md",".local-mrs"].contains(&p.as_str())),"Private MRS metadata must not be published to output directory");
    publish_with(stage,root,paths,work,replace)
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Log;
    impl Sink for Log{fn emit(&mut self,_:&str)->Result<()>{Ok(())}}
    #[test]
    fn lock_excludes_other_runs()->Result<()>{
        let d=tempfile::tempdir()?;let path=d.path().join("build.lock");
        let first=BuildLock::acquire(&path)?;
        assert!(BuildLock::acquire(&path).is_err());
        drop(first);BuildLock::acquire(&path)?;Ok(())
    }
    #[test]
    fn rollback_and_crash_recovery()->Result<()>{
        let d=tempfile::tempdir()?;
        let root=d.path().join("live");let stage=d.path().join("stage");let work=d.path().join("work");
        for path in [&root,&stage,&work]{fs::create_dir(path)?;}
        let root=dunce::canonicalize(root)?;
        let paths=vec!["mrs-overlap.md".to_owned(),"mrs-skipped.md".to_owned()];
        fs::write(root.join(&paths[0]),b"old")?;
        for p in &paths{fs::write(stage.join(p),b"new")?;}
        let mut count=0;
        assert!(publish_with(&stage,&root,&paths,&work,|s,t,w|{
            count+=1;if count==2{anyhow::bail!("injected error");}replace(s,t,w)
        }).is_err());
        assert_eq!(fs::read(root.join(&paths[0]))?,b"old");
        assert!(!root.join(&paths[1]).exists());
        let folder=work.join("transaction");
        fs::create_dir_all(folder.join("backup"))?;
        fs::write(folder.join("backup").join(&paths[0]),b"old")?;
        provenance::write_json(&folder.join("transaction.json"),&Transaction{root:root.clone(),entries:vec![
            Entry{relative:paths[0].clone(),existed:true},Entry{relative:paths[1].clone(),existed:false}]})?;
        for p in &paths{fs::write(root.join(p),b"interrupted")?;}
        cleanup_workspace(&work,&mut Log)?;
        assert_eq!(fs::read(root.join(&paths[0]))?,b"old");
        assert!(!root.join(&paths[1]).exists());
        assert!(!work.exists());
        assert!(!allowed("sources/mrs/../../unsafe.txt"));
        Ok(())
    }
}
