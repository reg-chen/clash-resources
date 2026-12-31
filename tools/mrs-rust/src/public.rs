//! Public Git publication: immutable upstream sources, exact archived bytes,
//! separate standalone iOS output, and the existing schema-2 manifest.
//! The checkout is a candidate tree. Git commits only after complete validation.
use anyhow::{ensure,Context,Result};
use reqwest::{blocking::Client,StatusCode};
use serde_json::{json,Map,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Read,path::{Path,PathBuf},process::Command,time::Duration};
use crate::{build,logging::Sink,merge::{CATEGORIES,OUTPUTS,ExternalConverter},source::{self,Fetcher,Source},provenance::{self,Input,MANIFEST,HASHES}};

const STANDALONE:&str="rules/ads/mrs/antiad.mrs";
const CATALOG:&str="tools/third-party-mrs-sources.json";
const PROFILE_NAMES:[&str;4]=["desktop","android-firewall-only","windows-firewall-only","ios-firewall-only"];
#[derive(Clone)]
struct Entry{source:Source,original:Map<String,Value>,target:Option<String>}
fn entries(root:&Path)->Result<Vec<Entry>>{
    let rows:Vec<Map<String,Value>>=serde_json::from_slice(&fs::read(root.join(CATALOG))?)?;
    let mut seen=BTreeSet::new();
    let mut result=Vec::new();
    for mut original in rows{
        // Legal metadata is not a build input or part of the output fingerprint.
        original.remove("license");
        original.remove("license_text");
        let mut entry=original.clone();
        let target=entry.remove("target").map(|v|v.as_str().map(str::to_owned).context("Invalid standalone target")).transpose()?;
        let s=Source{entry};
        s.validate(!s.local_only())?;
        ensure!(seen.insert(s.name().to_owned()),"Duplicate source");
        if let Some(t)=&target{
            ensure!(!s.local_only() && !s.live() && s.name()=="ads-antiad" && t==STANDALONE && s.format()=="yaml" && s.behavior().is_empty(),"Unsupported standalone publication target");
        }
        if !s.local_only(){result.push(Entry{source:s,original,target});}
    }
    ensure!(result.iter().filter(|e|e.target.is_some()).count()==1,"Missing standalone iOS source");
    Ok(result)
}
fn raw_parts(url:&str)->Result<[&str;4]>{
    let rest=url.strip_prefix("https://raw.githubusercontent.com/").context("Unsupported Raw URL")?;
    let p:Vec<_>=rest.splitn(4,'/').collect();
    ensure!(p.len()==4 && p[..3].iter().all(|v|!v.is_empty() && *v!="." && *v!=".." && v.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))),"Unsafe Raw URL");
    ensure!(p[3].split('/').all(|v|!v.is_empty() && v!="." && v!=".." && v.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-~".contains(&b))),"Unsafe Raw path");
    Ok([p[0],p[1],p[2],p[3]])
}
fn sha40(s:&str)->bool{s.len()==40 && s.bytes().all(|b|b.is_ascii_digit()||b'a'<=b&&b<=b'f')}
fn pinned(s:&Source,sha:&str)->Result<(String,String)>{
    ensure!(sha40(sha),"Invalid upstream commit SHA");
    let [owner,repo,_,path]=raw_parts(s.url())?;
    Ok((format!("https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}"),format!("https://github.com/{owner}/{repo}/commit/{sha}")))
}
fn revision(client:&Client,s:&Source,cache:&mut BTreeMap<String,Option<String>>)->Result<String>{
    let [owner,repo,branch,_]=raw_parts(s.url())?;
    let key=format!("{owner}/{repo}/{branch}");
    if let Some(v)=cache.get(&key){
        return v.clone().ok_or_else(||source::UpstreamHttpStatus::new(s.name(),StatusCode::NOT_FOUND).into());
    }
    let url=format!("https://api.github.com/repos/{owner}/{repo}/commits/{branch}");
    let mut request=client.get(url).header("Accept","application/vnd.github+json");
    if let Ok(token)=std::env::var("GH_TOKEN"){if !token.is_empty(){request=request.bearer_auth(token);}}
    let resp=request.send()?;
    if resp.status()==StatusCode::NOT_FOUND{
        cache.insert(key,None);
        return Err(source::UpstreamHttpStatus::new(s.name(),StatusCode::NOT_FOUND).into());
    }
    let resp=resp.error_for_status()?;
    let mut raw=Vec::new();resp.take(2*1024*1024+1).read_to_end(&mut raw)?;
    ensure!(raw.len()<=2*1024*1024,"Oversized revision response");
    let v:Value=serde_json::from_slice(&raw)?;
    let sha=v["sha"].as_str().filter(|v|sha40(v)).context("Invalid GitHub revision response")?.to_owned();
    cache.insert(key,Some(sha.clone()));Ok(sha)
}
fn read_manifest(root:&Path)->Result<Value>{
    let v:Value=serde_json::from_slice(&fs::read(root.join(MANIFEST))?)?;
    ensure!(v["schema"]==2 && v["inputs"].is_array() && v["outputs"].is_array(),"Invalid public manifest");
    Ok(v)
}
fn previous_input<'a>(manifest:&'a Value,name:&str)->Option<&'a Value>{
    manifest["inputs"].as_array()?.iter().find(|v|v["name"].as_str()==Some(name))
}
fn output_paths(entry:&Entry)->Vec<String>{
    let s=&entry.source;
    let mut p=Vec::new();
    if s.behavior()!="ipcidr"{p.push(format!("rules/{}/mrs/combined.mrs",s.category()));}
    if matches!(s.behavior(),"ipcidr"|"domain-ipcidr"){p.push(OUTPUTS[3].into());}
    if let Some(t)=&entry.target{p.push(t.clone());}
    p.sort();p
}
fn archived_source(s:&Source,v:&Value,allow_legacy:bool)->Result<Source>{
    let url=v["source_url"].as_str().context("Missing archived source URL")?;
    ensure!(url==s.url() || (allow_legacy && s.matches_archived_url(url)),"Source identity differs: {}",s.name());
    let mut archived=s.clone();
    archived.entry.insert("source".into(),json!(url));
    Ok(archived)
}
fn verify_record(root:&Path,e:&Entry,v:&Value,allow_legacy:bool)->Result<()>{
    let archived=archived_source(&e.source,v,allow_legacy)?;
    let s=&archived;
    ensure!(v["name"]==s.name() && v["format"]==s.format(),"Source identity differs: {}",s.name());
    let rel=provenance::snapshot_relative(s.name(),s.format())?;
    ensure!(v["source_snapshot_path"]==rel && v["output_paths"]==json!(output_paths(e)),"Invalid source mapping: {}",s.name());
    if s.live(){
        ensure!(v["source_type"]=="live" && v["source_commit_sha"].is_null() && v["pinned_source_url"].is_null() && v["source_commit_url"].is_null(),"Invalid live provenance");
    }else{
        let sha=v["source_commit_sha"].as_str().context("Missing upstream commit")?;
        let (url,page)=pinned(s,sha)?;
        ensure!(v["pinned_source_url"]==url && v["source_commit_url"]==page,"Invalid pinned provenance");
    }
    let f=checked(root,&rel)?;
    ensure!(f.is_file() && v["source_size_bytes"].as_u64()==Some(f.metadata()?.len()) && v["source_sha256"]==provenance::file_digest(&f)?,"Source hash/size mismatch: {rel}");
    Ok(())
}
fn checked(root:&Path,relative:&str)->Result<PathBuf>{
    let mut path=root.to_owned();
    for part in relative.split('/'){
        ensure!(!part.is_empty() && part!="." && part!=".." && !part.contains('\\'),"Unsafe path");
        path.push(part);
        if let Ok(m)=fs::symlink_metadata(&path){ensure!(!m.file_type().is_symlink(),"Symlink rejected: {}",path.display());}
    }
    Ok(path)
}
fn output_record(root:&Path,path:&str)->Result<Value>{
    ensure!(OUTPUTS.contains(&path)||path==STANDALONE,"Unexpected output");
    let file=checked(root,path)?;
    let size=file.metadata()?.len();
    ensure!(file.is_file() && size>=8,"Missing MRS output");
    Ok(json!({"path":path,"size_bytes":size,"sha256":provenance::file_digest(&file)?}))
}
fn security_ip_follows_domains(text:&str)->bool{
    let lines:Vec<_>=text.lines().map(str::trim)
        .filter(|line|!line.is_empty() && !line.starts_with('#')).collect();
    lines.windows(2).any(|v|v==["- RULE-SET,combined-security,REJECT","- RULE-SET,combined-security-ip,REJECT,no-resolve"])
}
fn verify_profiles(root:&Path)->Result<()>{
    for profile in PROFILE_NAMES{
        let text=fs::read_to_string(root.join(format!("configs/{profile}.yaml")))?;
        let ios=profile=="ios-firewall-only";
        let expected:BTreeSet<_>=if ios{[STANDALONE].into_iter().collect()}else{OUTPUTS.into_iter().collect()};
        let found:BTreeSet<_>=text.split_whitespace().filter_map(|s|{
            let s=s.trim_matches(['\'','"']);
            let rel=s.strip_prefix("https://rules.reginald.win/")?;
            rel.ends_with(".mrs").then(||format!("rules/{rel}"))
        }).collect();
        ensure!(found==expected.iter().map(|s|s.to_string()).collect(),"Unexpected MRS profile URLs: {profile}");
        let ids:Vec<_>=if ios{vec!["ads-antiad"]}else{vec!["combined-security","combined-security-ip","combined-privacy","combined-ads"]};
        for id in ids{
            ensure!(text.lines().filter(|line|*line==format!("  {id}:")).count()==1,"Missing/duplicate provider {id}: {profile}");
            let rule=if id=="combined-security-ip"{format!("- RULE-SET,{id},REJECT,no-resolve")}else{format!("- RULE-SET,{id},REJECT")};
            ensure!(text.lines().filter(|line|line.trim()==rule).count()==1,"Missing/duplicate rule {id}: {profile}");
        }
        if !ios{
            ensure!(security_ip_follows_domains(&text),"Security IP ordering differs: {profile}");
        }
    }
    Ok(())
}
fn validate_manifest(root:&Path,registry:&[Entry],manifest:&Value,current:bool,allow_legacy:bool)->Result<()>{
    let mut names=BTreeSet::new();
    let mut hashes=BTreeMap::new();
    for v in manifest["inputs"].as_array().context("Invalid manifest inputs")?{
        let name=v["name"].as_str().context("Missing source name")?;
        ensure!(names.insert(name),"Duplicate source");
        let e=registry.iter().find(|e|e.source.name()==name).context("Unregistered/publication-forbidden source")?;
        verify_record(root,e,v,allow_legacy)?;
        hashes.insert(name.to_owned(),v["source_sha256"].as_str().context("Missing hash")?.to_owned());
    }
    ensure!(!names.is_empty() && (!current || names.len()==registry.len()),"Incomplete published sources");
    let stored:BTreeMap<String,String>=serde_json::from_slice(&fs::read(root.join(HASHES))?)?;
    ensure!(stored==hashes,"Published SHA256 map differs");
    let expected:BTreeSet<_>=OUTPUTS.into_iter().chain([STANDALONE]).collect();
    let mut paths=BTreeSet::new();
    for v in manifest["outputs"].as_array().context("Invalid manifest outputs")?{
        let path=v["path"].as_str().context("Missing output path")?;
        ensure!(paths.insert(path),"Duplicate output");
        let actual=output_record(root,path)?;
        ensure!(v["sha256"]==actual["sha256"] && v["size_bytes"]==actual["size_bytes"],"Output hash/size mismatch: {path}");
    }
    ensure!(paths==expected,"Incomplete published outputs");
    for category in CATEGORIES{
        for item in fs::read_dir(root.join(format!("rules/{category}/mrs")))?{
            let path=item?.path();
            if path.extension().and_then(|s|s.to_str())==Some("mrs"){
                let rel=path.strip_prefix(root)?.to_str().context("Invalid path encoding")?;
                ensure!(expected.contains(rel),"Unexpected published MRS: {rel}");
            }
        }
    }
    Ok(())
}
pub fn verify(root:&Path,current:bool)->Result<()>{
    let registry=entries(root)?;
    validate_manifest(root,&registry,&read_manifest(root)?,current,true)?;
    verify_profiles(root)
}
fn compile_standalone(compiler:&Path,stage:&Path,entry:&Entry,input:&Value,old:&Value,root:&Path,offline:bool,sink:&mut impl Sink)->Result<Value>{
    let target=entry.target.as_deref().context("Missing standalone target")?;
    let source=input["source_snapshot_path"].as_str().context("Missing source snapshot")?;
    let fingerprint=json!({"schema":1,"entry":entry.original,"source":input["source_sha256"],"compiler":provenance::file_digest(compiler)?,"builder":provenance::file_digest(&std::env::current_exe()?)?});
    let output=checked(stage,target)?;
    fs::create_dir_all(output.parent().unwrap())?;
    let prior=old["outputs"].as_array().and_then(|v|v.iter().find(|v|v["path"]==target));
    let same=!offline && prior.is_some_and(|v|v["build_fingerprint"]==fingerprint && output_record(root,target).is_ok_and(|actual|actual["sha256"]==v["sha256"]&&actual["size_bytes"]==v["size_bytes"]));
    if same{fs::copy(checked(root,target)?,&output)?;}else{
        let r=Command::new(compiler).args(["convert-ruleset","domain",entry.source.format()]).arg(checked(stage,source)?).arg(&output).output()?;
        for bytes in [&r.stdout,&r.stderr]{for line in String::from_utf8_lossy(bytes).lines(){sink.emit(line)?;}}
        ensure!(r.status.success(),"Standalone MRS conversion failed");
    }
    let mut record=output_record(stage,target)?;
    record["build_fingerprint"]=fingerprint;
    Ok(record)
}
/// A 404 is an availability failure, not a new empty feed. Reuse only the
/// previously published snapshot whose exact registered identity and hashes
/// have been verified; never relabel archived bytes with the current revision.
fn prepare_input(root:&Path,stage:&Path,entry:&Entry,prior:Option<&Value>,offline:bool,
    sink:&mut dyn Sink,fetch:impl FnOnce(&mut dyn Sink)->Result<(Vec<u8>,Option<String>)>)->Result<Input>{
    let s=&entry.source;
    let (raw,sha,record_source,reused)=if offline{
        let p=prior.context("Missing published input for offline check")?;
        (read_prior(root,entry,p,true)?,p["source_commit_sha"].as_str().map(str::to_owned),archived_source(s,p,true)?,true)
    }else{
        match fetch(sink){
            Ok((raw,sha))=>(raw,sha,s.clone(),false),
            Err(error) if source::UpstreamHttpStatus::is_not_found(&error)=>{
                let p=prior.with_context(||format!("{}: HTTP 404; no verified previous snapshot",s.name()))?;
                let raw=read_prior(root,entry,p,false)
                    .with_context(||format!("{}: HTTP 404; previous snapshot cannot be reused",s.name()))?;
                let sha=p["source_commit_sha"].as_str().map(str::to_owned);
                sink.emit(&format!("::warning::{}: upstream HTTP 404; retaining last verified snapshot (SHA256 {}). Not refreshed.",
                    s.name(),p["source_sha256"].as_str().unwrap_or("unknown")))?;
                (raw,sha,s.clone(),true)
            }
            Err(error)=>return Err(error),
        }
    };
    ensure!(raw.len()>=10,"Empty source: {}",s.name());
    let mut input=Input::record(&record_source,&raw,stage)?;
    input.output_paths=output_paths(entry);
    if let Some(mut sha)=sha{
        if !reused{
            if let Some(p)=prior{
                if p["source_sha256"]==input.source_sha256 && p["source_size_bytes"]==input.source_size_bytes && p["source_url"]==s.url(){
                    if let Some(previous)=p["source_commit_sha"].as_str(){sha=previous.to_owned();}
                }
            }
        }
        let (url,page)=pinned(&record_source,&sha)?;
        input.source_commit_sha=Some(sha);input.pinned_source_url=Some(url);input.source_commit_url=Some(page);
    }
    if reused{
        let p=prior.context("Missing previous source provenance")?;
        ensure!(p["source_sha256"]==input.source_sha256 && p["source_size_bytes"]==input.source_size_bytes,
            "Previous snapshot changed while reading: {}",s.name());
    }
    Ok(input)
}
fn read_prior(root:&Path,entry:&Entry,p:&Value,allow_legacy:bool)->Result<Vec<u8>>{
    verify_record(root,entry,p,allow_legacy)?;
    let rel=p["source_snapshot_path"].as_str().context("Missing snapshot path")?;
    Ok(fs::read(checked(root,rel)?)?)
}
pub fn build_public(root:&Path,compiler:&Path,offline:bool,sink:&mut impl Sink)->Result<()>{
    let registry=entries(root)?;
    verify_profiles(root)?;
    let old=read_manifest(root)?;
    validate_manifest(root,&registry,&old,offline,true)?;
    let workspace=tempfile::tempdir()?;
    let stage=tempfile::tempdir_in(workspace.path())?;
    let api=Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(40)).user_agent("clash-resources-mrs-provenance").build()?;
    let fetcher=source::HttpFetcher::new()?;
    let mut revisions=BTreeMap::new();
    let mut inputs=Vec::new();
    for entry in &registry{
        let s=&entry.source;
        let prior=previous_input(&old,s.name());
        let input=prepare_input(root,stage.path(),entry,prior,offline,sink,|sink|{
            if s.live(){return Ok((fetcher.fetch(s,3,sink)?,None));}
            let sha=revision(&api,s,&mut revisions)?;
            let (url,_)=pinned(s,&sha)?;
            let mut pinned_source=s.clone();pinned_source.entry.insert("source".into(),json!(url));
            Ok((source::fetch_payload(&pinned_source,&fetcher,3,sink)?,Some(sha)))
        })?;
        inputs.push(input);
    }
    let mut prepared=build::Prepared{stage,inputs,pending_cache:Vec::new()};
    let sources:Vec<_>=registry.iter().map(|e|e.source.clone()).collect();
    let mut custom=BTreeMap::new();
    for category in CATEGORIES{
        let path=format!("rules/{category}/custom.txt");
        custom.insert(path.clone(),fs::read(checked(root,&path)?)?);
    }
    let manifest=build::compile(&mut prepared,&sources,&custom,root,workspace.path(),&ExternalConverter{executable:compiler},sink)?;
    let dir=prepared.stage.path();
    let mut inputs=Vec::new();
    let mut hashes=BTreeMap::new();
    for i in &manifest.inputs{
        let mut v=serde_json::to_value(i)?;
        // Keep existing public schema: source_type is only present for live feeds.
        if i.source_type!="live"{v.as_object_mut().unwrap().remove("source_type");}
        hashes.insert(i.name.clone(),i.source_sha256.clone());
        inputs.push(v);
    }
    let mut outputs:Vec<Value>=manifest.outputs.iter().map(serde_json::to_value).collect::<std::result::Result<_,_>>()?;
    for entry in registry.iter().filter(|e|e.target.is_some()){
        let input=inputs.iter().find(|v|v["name"]==entry.source.name()).context("Missing standalone input")?;
        outputs.push(compile_standalone(compiler,dir,entry,input,&old,root,offline,sink)?);
    }
    outputs.sort_by(|a,b|a["path"].as_str().cmp(&b["path"].as_str()));
    let candidate=json!({"schema":2,"inputs":inputs,"outputs":outputs});
    provenance::write_json(&dir.join(HASHES),&hashes)?;
    provenance::write_json(&dir.join(MANIFEST),&candidate)?;
    validate_manifest(dir,&registry,&candidate,true,offline)?;
    if offline{
        for v in candidate["outputs"].as_array().unwrap(){
            let prior=old["outputs"].as_array().unwrap().iter().find(|p|p["path"]==v["path"]).context("Missing prior output")?;
            ensure!(prior["sha256"]==v["sha256"],"Offline parity mismatch for {} (compiler {})",v["path"],provenance::file_digest(compiler)?);
            sink.emit(&format!("PARITY OK {}",v["path"]))?;
        }
        return Ok(())
    }
    // All candidate bytes were verified first. The Action commits only on
    // complete success, so a failed copy cannot publish a partial Git tree.
    for rel in candidate["inputs"].as_array().unwrap().iter().map(|v|v["source_snapshot_path"].as_str().unwrap())
        .chain(candidate["outputs"].as_array().unwrap().iter().map(|v|v["path"].as_str().unwrap()))
        .chain([HASHES,MANIFEST]){
        let from=checked(dir,rel)?;
        let to=checked(root,rel)?;
        if to.is_file() && provenance::file_digest(&from)?==provenance::file_digest(&to)?{continue;}
        source::atomic_write(&to,&fs::read(from)?)?;
    }
    verify(root,true)?;
    for name in ["mrs-overlap.md","mrs-skipped.md"]{
        if let Err(e)=fs::copy(dir.join(name),std::env::temp_dir().join(name)){sink.emit(&format!("WARNING: report copy: {e}"))?;}
    }
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn security_ip_order_ignores_only_blank_and_comment_lines(){
        let domains="- RULE-SET,combined-security,REJECT";
        let ip="- RULE-SET,combined-security-ip,REJECT,no-resolve";
        assert!(security_ip_follows_domains(&format!("{domains}\n{ip}")));
        assert!(security_ip_follows_domains(&format!("  {domains}\n\n  # Security IP\n  {ip}")));
        assert!(security_ip_follows_domains(&format!("{domains}\n# Security IP\n{ip}")));
        assert!(!security_ip_follows_domains(&format!("{domains}\n# Security IP\n- DOMAIN,example.invalid,DIRECT\n{ip}")));
        assert!(!security_ip_follows_domains(&format!("{ip}\n# Security IP\n{domains}")));
    }
    #[test]fn archived_manifest_migration()->Result<()>{
        let s=Source{entry:json!({"name":"security-test","source":"https://raw.githubusercontent.com/a/b/main/feed/feed.manifest.txt","format":"text"}).as_object().unwrap().clone()};
        let prior=json!({"source_url":"https://raw.githubusercontent.com/a/b/main/feed.txt"});
        assert!(archived_source(&s,&prior,false).is_err());
        let archived=archived_source(&s,&prior,true)?;
        assert!(!archived.multipart());
        assert!(pinned(&archived,&"a".repeat(40))?.0.ends_with("/feed.txt"));
        assert!(archived_source(&s,&json!({"source_url":"https://raw.githubusercontent.com/a/b/main/other.txt"}),true).is_err());
        Ok(())
    }
    #[derive(Default)]
    struct Log(Vec<String>);
    impl Sink for Log {
        fn emit(&mut self,message:&str)->Result<()> { self.0.push(message.into());Ok(()) }
    }
    fn test_entry(name:&str,path:&str)->Entry{
        let original=json!({"name":name,"source":format!("https://raw.githubusercontent.com/a/b/main/{path}"),"format":"text"}).as_object().unwrap().clone();
        Entry{source:Source{entry:original.clone()},original,target:None}
    }
    fn previous(root:&Path,e:&Entry,raw:&[u8])->Result<Value>{
        let mut i=Input::record(&e.source,raw,root)?;
        let sha="a".repeat(40);
        let (url,page)=pinned(&e.source,&sha)?;
        i.source_commit_sha=Some(sha);
        i.pinned_source_url=Some(url);
        i.source_commit_url=Some(page);
        Ok(serde_json::to_value(i)?)
    }
    #[test]fn http_404_reuses_verified_snapshot_and_other_sources_continue()->Result<()>{
        let root=tempfile::tempdir()?;
        let stage=tempfile::tempdir()?;
        let e=test_entry("security-test","feed.txt");
        let old=previous(root.path(),&e,b"example.com\n")?;
        let mut sink=Log::default();
        let i=prepare_input(root.path(),stage.path(),&e,Some(&old),false,&mut sink,|_|{
            Err(source::UpstreamHttpStatus::new("security-test",StatusCode::NOT_FOUND).into())
        })?;
        assert_eq!(serde_json::to_value(&i)?,old);
        assert_eq!(fs::read(stage.path().join(i.snapshot_path()?))?,b"example.com\n");
        assert!(sink.0[0].starts_with("::warning::") && sink.0[0].contains("Not refreshed"));
        let sibling=test_entry("security-other","other.txt");
        let fresh=prepare_input(root.path(),stage.path(),&sibling,None,false,&mut sink,|_|Ok((b"new.example.com\n".to_vec(),Some("b".repeat(40)))))?;
        assert_eq!(fresh.source_commit_sha.as_deref(),Some("b".repeat(40).as_str()));
        assert_ne!(fresh.source_sha256,i.source_sha256);
        assert_eq!(sink.0.len(),1);
        Ok(())
    }
    #[test]fn http_404_missing_or_corrupt_or_changed_identity_fails_closed()->Result<()>{
        let root=tempfile::tempdir()?;
        let stage=tempfile::tempdir()?;
        let e=test_entry("security-test","feed.txt");
        let old=previous(root.path(),&e,b"example.com\n")?;
        let mut sink=Log::default();
        let not_found=|_:&mut dyn Sink|Err(source::UpstreamHttpStatus::new("security-test",StatusCode::NOT_FOUND).into());
        assert!(prepare_input(root.path(),stage.path(),&e,None,false,&mut sink,not_found).is_err());
        let other=test_entry("security-test","different.txt");
        assert!(prepare_input(root.path(),stage.path(),&other,Some(&old),false,&mut sink,not_found).is_err());
        fs::write(root.path().join("sources/mrs/security-test.txt"),b"different.example.com\n")?;
        assert!(prepare_input(root.path(),stage.path(),&e,Some(&old),false,&mut sink,not_found).is_err());
        assert!(sink.0.is_empty());
        Ok(())
    }
    #[test]fn only_typed_not_found_allows_fallback()->Result<()>{
        let root=tempfile::tempdir()?;
        let stage=tempfile::tempdir()?;
        let e=test_entry("security-test","feed.txt");
        let old=previous(root.path(),&e,b"example.com\n")?;
        let mut sink=Log::default();
        for status in [StatusCode::FORBIDDEN,StatusCode::TOO_MANY_REQUESTS,StatusCode::BAD_GATEWAY]{
            let result=prepare_input(root.path(),stage.path(),&e,Some(&old),false,&mut sink,|_|Err(source::UpstreamHttpStatus::new("security-test",status).into()));
            assert!(result.is_err());
        }
        assert!(prepare_input(root.path(),stage.path(),&e,Some(&old),false,&mut sink,|_|Err(anyhow::anyhow!("404 in validation error"))).is_err());
        assert!(sink.0.is_empty());
        Ok(())
    }
    #[test]fn cached_repository_404_is_reused_without_network()->Result<()>{
        let e=test_entry("security-test","feed.txt");
        let client=Client::new();
        let mut cache=BTreeMap::from([("a/b/main".into(),None)]);
        let error=revision(&client,&e.source,&mut cache).unwrap_err();
        assert!(source::UpstreamHttpStatus::is_not_found(&error));
        let other=test_entry("security-other","other.txt");
        let error=revision(&client,&other.source,&mut cache).unwrap_err();
        assert!(source::UpstreamHttpStatus::is_not_found(&error));
        assert_eq!(cache.len(),1);
        assert!(source::UpstreamHttpStatus::is_not_found(&anyhow::Error::new(source::UpstreamHttpStatus::new("security-test",StatusCode::NOT_FOUND)).context("multipart member")));
        Ok(())
    }
    #[test]fn public_pinning()->Result<()>{
        let s=Source{entry:json!({"name":"ads-test","source":"https://raw.githubusercontent.com/a/b/main/file.txt","format":"text"}).as_object().unwrap().clone()};
        let sha="a".repeat(40);
        assert_eq!(pinned(&s,&sha)?.0,format!("https://raw.githubusercontent.com/a/b/{sha}/file.txt"));
        assert!(pinned(&s,"main").is_err());
        assert!(raw_parts("https://raw.githubusercontent.com/a/b/main/../x").is_err());
        Ok(())
    }
}
