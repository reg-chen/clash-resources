//! Bounded, private history of committed local MRS builds.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::HashSet,fs::{self,File},io::{BufRead,BufReader,Read},path::{Path,PathBuf}};
use crate::logging::{self,LogKind,Sink};
use super::{merge::{Converter,OUTPUTS},source};

const KEEP:usize=200;
const HISTORY_LIMIT:u64=2*1024*1024;
const DECODE_LIMIT:u64=256*1024*1024;

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct Counts{pub added:usize,pub removed:usize,pub total:usize}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub struct Change{pub path:String,pub counts:Option<Counts>}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub struct Record{
    pub started:String,pub duration_secs:u64,pub trigger:String,
    pub root:Option<PathBuf>,pub sources:Option<usize>,pub status:String,
    pub phase:String,pub pending:usize,pub changes:Vec<Change>,
}

fn history_path()->Result<PathBuf>{logging::log_path(LogKind::MrsSummary)}
fn read_at(path:&Path)->Result<Vec<Record>>{
    let file=match File::open(path){
        Ok(f)=>f,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),
        Err(e)=>return Err(e.into()),
    };
    let mut raw=Vec::new();
    file.take(HISTORY_LIMIT+1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64<=HISTORY_LIMIT,"MRS summary history too large");
    let records:Vec<Record>=serde_json::from_slice(&raw).context("Invalid MRS summary history")?;
    ensure!(records.len()<=KEEP,"Unexpected MRS history length");
    Ok(records)
}
pub fn history()->Result<Vec<Record>>{read_at(&history_path()?)}
/// The existing local build lock serializes all writers. Readers see the
/// complete old or new history through atomic replacement.
pub fn append(record:Record)->Result<()>{append_at(&history_path()?,record)}
fn append_at(path:&Path,record:Record)->Result<()>{
    let mut records=read_at(path)?;
    records.insert(0,record);
    records.truncate(KEEP);
    let mut raw=serde_json::to_vec(&records)?;
    while raw.len() as u64>HISTORY_LIMIT && records.len()>1{
        records.pop();raw=serde_json::to_vec(&records)?;
    }
    ensure!(raw.len() as u64<=HISTORY_LIMIT,"MRS summary record too large");
    source::atomic_write(path,&raw)
}

struct Quiet;
impl Sink for Quiet{fn emit(&mut self,_:&str)->Result<()>{Ok(())}}
fn decoded(converter:&impl Converter,behavior:&str,input:Option<&Path>,target:&Path)->Result<HashSet<String>>{
    let Some(input)=input else{return Ok(HashSet::new())};
    converter.decode(behavior,input,target,&mut Quiet)?;
    let file=File::open(target)?;
    ensure!(file.metadata()?.len()<=DECODE_LIMIT,"Decoded MRS exceeds size limit");
    let mut set=HashSet::new();
    for line in BufReader::new(file).lines(){
        let line=line?;
        let rule=line.trim();
        if !rule.is_empty(){set.insert(rule.to_owned());}
    }
    Ok(set)
}
fn compare(converter:&impl Converter,path:&str,before:Option<&Path>,after:&Path,work:&Path)->Result<Counts>{
    let temp=tempfile::Builder::new().prefix("summary-").tempdir_in(work)?;
    let behavior=if path.ends_with("/combined-ip.mrs"){"ipcidr"}else{"domain"};
    let old=decoded(converter,behavior,before,&temp.path().join("before.txt"))?;
    let new=decoded(converter,behavior,Some(after),&temp.path().join("after.txt"))?;
    Ok(Counts{added:new.difference(&old).count(),removed:old.difference(&new).count(),total:new.len()})
}
/// Compare only files in the committed transaction. Each file is decoded
/// separately; no historical rule sets are retained in memory or on disk.
pub fn changes(committed:&[(String,bool)],stage:&Path,work:&Path,converter:&impl Converter,sink:&mut impl Sink)->Vec<Change>{
    let mut result=Vec::new();
    for (path,existed) in committed{
        if !OUTPUTS.contains(&path.as_str()){continue;}
        let backup=work.join("transaction").join("backup").join(path);
        let counts=match compare(converter,path,existed.then_some(backup.as_path()),&stage.join(path),work){
            Ok(counts)=>Some(counts),
            Err(_)=>{
                let _=sink.emit(&format!("[WARN] MRS summary counts unavailable: {path}"));
                None
            }
        };
        result.push(Change{path:path.clone(),counts});
    }
    result
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Mock;
    impl Converter for Mock{
        fn convert(&self,_:&str,_:&Path,_:&Path,_:&mut dyn Sink)->Result<()>{unreachable!()}
        fn decode(&self,_:&str,input:&Path,target:&Path,_:&mut dyn Sink)->Result<()>{
            fs::copy(input,target)?;Ok(())
        }
    }
    #[test]
    fn exact_differences_and_first_build()->Result<()>{
        let d=tempfile::tempdir()?;
        let old=d.path().join("old");let new=d.path().join("new");
        fs::write(&old,b"a.example\nb.example\n")?;
        fs::write(&new,b"b.example\nc.example\nc.example\n")?;
        assert_eq!(compare(&Mock,OUTPUTS[0],Some(&old),&new,d.path())?,Counts{added:1,removed:1,total:2});
        assert_eq!(compare(&Mock,OUTPUTS[0],None,&new,d.path())?,Counts{added:2,removed:0,total:2});
        assert!(compare(&Mock,OUTPUTS[0],Some(&d.path().join("missing")),&new,d.path()).is_err());
        assert_eq!(fs::read_dir(d.path())?.count(),2);
        Ok(())
    }
    #[test]
    fn only_committed_combined_outputs()->Result<()>{
        let d=tempfile::tempdir()?;let stage=d.path().join("stage");let work=d.path().join("work");
        fs::create_dir_all(&work)?;
        let path=OUTPUTS[0].to_owned();let new=stage.join(&path);
        fs::create_dir_all(new.parent().unwrap())?;fs::write(&new,b"a.example\n")?;
        let changes=changes(&[(path.clone(),false),("mrs-overlap.md".into(),false)],&stage,&work,&Mock,&mut Quiet);
        assert_eq!(changes.len(),1);
        assert_eq!(changes[0].counts,Some(Counts{added:1,removed:0,total:1}));
        Ok(())
    }
    #[test]
    fn bounded_history_newest_first()->Result<()>{
        let d=tempfile::tempdir()?;let path=d.path().join("history.json");
        assert!(read_at(&path)?.is_empty());
        for i in 0..=KEEP{
            append_at(&path,Record{started:i.to_string(),duration_secs:0,trigger:"cli".into(),root:None,sources:None,status:"unchanged".into(),phase:"done".into(),pending:0,changes:vec![]})?;
        }
        let history=read_at(&path)?;
        assert_eq!(history.len(),KEEP);
        assert_eq!(history[0].started,KEEP.to_string());
        assert_eq!(history.last().unwrap().started,"1");
        fs::write(&path,b"invalid")?;
        assert!(append_at(&path,history[0].clone()).is_err());
        assert_eq!(fs::read(&path)?,b"invalid");
        Ok(())
    }
}
