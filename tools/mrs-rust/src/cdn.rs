//! Shared CDN purge and SHA256 convergence check for rules and icons.
use anyhow::{ensure,Context,Result};
use reqwest::blocking::Client;
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Read,path::Path,process::Command,time::Duration};
use crate::provenance::file_digest;

fn path_ok(path:&str)->bool{
    (path.starts_with("rules/")||path.starts_with("icons/"))
        && !path.contains(['\\','\0','\r','\n'])
        && path.split('/').all(|p|!p.is_empty() && p!="." && p!="..")
}
fn encode_path(path:&str)->String{
    let mut out=String::new();
    for b in path.bytes(){if b.is_ascii_alphanumeric()||b"/-._~".contains(&b){out.push(b as char)}else{out.push_str(&format!("%{b:02X}"));}}
    out
}
fn git(args:&[&str])->Result<String>{
    let result=Command::new("git").args(args).output()?;
    ensure!(result.status.success(),"git {} failed: {}",args[0],String::from_utf8_lossy(&result.stderr));
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}
fn refresh()->Result<String>{
    let local=git(&["rev-parse","HEAD"])?;
    let remote=git(&["ls-remote","origin","refs/heads/main"])?;
    let remote=remote.split_whitespace().next().context("Missing main ref")?;
    if local!=remote{
        git(&["fetch","--quiet","origin","main"])?;
        // Match the original checkout refresh contract; only run on a clean CI checkout.
        ensure!(git(&["status","--porcelain","--untracked-files=no"])?.is_empty(),"Refusing to reset modified tracked files");
        git(&["reset","--hard","FETCH_HEAD"])?;
    }
    git(&["rev-parse","HEAD"])
}
fn client()->Result<Client>{
    Ok(Client::builder().https_only(true).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).user_agent("clash-resources-cdn-verifier").build()?)
}
fn purge(c:&Client,repo:&str,path:&str)->Result<()>{
    let key=format!("/gh/{repo}@main/{path}");
    let url=format!("https://purge.jsdelivr.net/gh/{repo}@main/{}",encode_path(path));
    println!("Purge: {url}");
    let response=c.get(url).send()?.error_for_status()?;
    let mut bytes=Vec::new();response.take(1024*1024+1).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=1024*1024,"Oversized purge response");
    let v:Value=serde_json::from_slice(&bytes)?;
    let entry=&v["paths"][&key];
    ensure!(v["status"]=="finished" && entry.is_object(),"Invalid purge response");
    ensure!(entry["throttled"]!=true,"Purge throttled; reset {}s",entry["throttlingReset"]);
    let providers=entry["providers"].as_object().context("Missing purge providers")?;
    ensure!(!providers.is_empty() && providers.values().all(|v|v==true),"Purge provider failure");
    Ok(())
}
fn verify(c:&Client,url:&str,expected:Option<&str>)->Result<String>{
    let response=c.get(url).send()?;
    let status=response.status();
    if expected.is_none(){
        ensure!(matches!(status.as_u16(),404|410),"Expected deleted path; HTTP {status}");
        return Ok(format!("HTTP {status} deleted"))
    }
    ensure!(status.is_success(),"HTTP {status}");
    let mut hash=Sha256::new();let mut size=0u64;
    let mut reader=response;let mut buffer=[0u8;65536];
    loop{let n=reader.read(&mut buffer)?;if n==0{break;}size+=n as u64;ensure!(size<=256*1024*1024,"Oversized CDN response");hash.update(&buffer[..n]);}
    let actual=format!("{:x}",hash.finalize());
    ensure!(Some(actual.as_str())==expected,"HTTP {status}; SHA256={actual}");
    Ok(format!("HTTP {status} SHA256={actual}"))
}
pub fn run(paths_file:&Path,repo:&str,own_domain:bool)->Result<()>{
    let parts:Vec<_>=repo.split('/').collect();
    ensure!(parts.len()==2 && parts.iter().all(|p|!p.is_empty()&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))),"Invalid repository");
    let paths:BTreeSet<_>=fs::read_to_string(paths_file)?.lines().filter(|l|!l.trim().is_empty()).map(str::trim).map(str::to_owned).collect();
    ensure!(paths.iter().all(|p|path_ok(p)),"Invalid purge path");
    if paths.is_empty(){println!("No paths to purge.");return Ok(())}
    println!("Verify @main revision {}",refresh()?);
    let c=client()?;
    let mut pending=BTreeMap::new();
    let mut outcomes=BTreeMap::new();
    for path in &paths{
        let local=Path::new(path);
        let expected=if local.is_file(){Some(file_digest(local)?)}else{None};
        println!("Expected {path}: {}",expected.as_deref().unwrap_or("<deleted>"));
        outcomes.insert(path.clone(),purge(&c,repo,path).err().map(|e|format!("{e:#}")));
        let encoded=encode_path(path);
        pending.insert((path.clone(),format!("https://cdn.jsdelivr.net/gh/{repo}@main/{encoded}")),expected.clone());
        if own_domain && path.starts_with("rules/"){
            pending.insert((path.clone(),format!("https://rules.reginald.win/{}",encode_path(&path[6..]))),expected);
        }
    }
    let mut last=BTreeMap::new();
    for attempt in 1..=16{
        if pending.is_empty(){break}
        let tasks:Vec<_>=pending.iter().map(|(k,v)|(k.clone(),v.clone())).collect();
        for chunk in tasks.chunks(6){
            let results=std::thread::scope(|scope|{
                let handles:Vec<_>=chunk.iter().map(|(key,expected)|{
                    let c=&c;
                    scope.spawn(move||(key.clone(),verify(c,&key.1,expected.as_deref())))
                }).collect();
                handles.into_iter().map(|h|h.join().expect("CDN worker panicked")).collect::<Vec<_>>()
            });
            for (key,result) in results{
                match result{
                    Ok(message)=>{println!("OK {}: {} {message}",key.0,key.1);pending.remove(&key);},
                    Err(e)=>{let message=format!("{e:#}");if attempt==1||attempt==16{println!("Pending {} ({attempt}/16): {} {message}",key.0,key.1);}last.insert(key,message);}
                }
            }
        }
        if !pending.is_empty() && attempt<16{std::thread::sleep(Duration::from_secs(8));}
    }
    for ((path,url),expected) in &pending{
        eprintln!("::error::{path}: {url}; purge={:?}; expected={expected:?}; issue={:?}",outcomes.get(path),last.get(&(path.clone(),url.clone())));
    }
    ensure!(pending.is_empty(),"CDN verification incomplete");
    for (path,issue) in outcomes{if let Some(issue)=issue{println!("::notice::{path}: converged despite {issue}");}}
    println!("All {} paths match current repository content.",paths.len());Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn paths(){assert!(path_ok("rules/ads/mrs/antiad.mrs"));assert!(!path_ok("rules/../secret"));assert!(!path_ok("tools/a"));assert_eq!(encode_path("icons/a b#.svg"),"icons/a%20b%23.svg");}
}
