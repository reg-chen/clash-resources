//! Prepare verified local candidates, without modifying the live output tree.
//! The caller owns locking, cleanup and the publication transaction.
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeMap, fs, path::Path};
use crate::logging::Sink;
use super::{domain::{self, Format}, ip, merge::{self, Converter, Groups, CATEGORIES, OUTPUTS},
    provenance::{self, Input, Manifest, Output}, report, source::{self, Fetcher, Source}};

pub struct Prepared {
    pub stage: tempfile::TempDir,
    pub inputs: Vec<Input>,
    pub pending_cache: Vec<(source::CacheWrite,String)>,
}

impl Prepared {
    pub fn save_cache(&mut self,sink:&mut dyn Sink){
        for (pending,path) in self.pending_cache.drain(..){
            if let Err(e)=fs::read(self.stage.path().join(path)).map_err(anyhow::Error::from).and_then(|raw|pending.persist(&raw)){
                let _=sink.emit(&format!("WARNING: validated source cache not saved: {e}"));
            }
        }
    }
}
/// Fetch each source once, persist its exact bytes, then release the buffer.
pub fn fetch(entries:&[Source],workspace:&Path,cache:&Path,fetcher:&impl Fetcher,sink:&mut dyn Sink)->Result<Prepared>{
    fs::create_dir_all(workspace)?;
    let stage=tempfile::Builder::new().prefix("build-").tempdir_in(workspace)?;
    let mut inputs=Vec::new();
    let mut pending_cache=Vec::new();
    for entry in entries{
        let (raw,pending)=source::fetch_prepared(entry,cache,fetcher,sink)?;
        ensure!(raw.len()>=10,"Empty or suspicious source: {}",entry.name());
        let input=Input::record(entry,&raw,stage.path())?;
        if let Some(p)=pending{pending_cache.push((p,input.snapshot_path()?.into()));}
        inputs.push(input);
    }
    Ok(Prepared{stage,inputs,pending_cache})
}

pub fn compile(prepared:&mut Prepared,entries:&[Source],custom:&BTreeMap<String,Vec<u8>>,
    root:&Path,workspace:&Path,converter:&impl Converter,sink:&mut impl Sink)->Result<Manifest>{
    let mut groups=Groups::default();
    let mut domains=report::DomainSets::new();
    let mut ips=report::IpSets::new();
    let mut excluded=BTreeMap::new();
    let mut skipped=Vec::new();
    let mut notes=Vec::new();
    for entry in entries{
        let name=entry.name();
        let input=prepared.inputs.iter().find(|i|i.name==name).context("Missing input")?;
        let snapshot=prepared.stage.path().join(input.snapshot_path()?);
        let raw=fs::read(&snapshot)?;
        ensure!(provenance::digest(&raw)==input.source_sha256 && raw.len() as u64==input.source_size_bytes,"Changed staged source");
        let (raw,format)=if entry.format()=="mrs" {
            let decoded=tempfile::tempdir_in(workspace)?;
            let target=decoded.path().join("decoded.txt");
            converter.decode(if entry.behavior()=="ipcidr"{"ipcidr"}else{"domain"},&snapshot,&target,sink)?;
            ensure!(target.metadata()?.len()<=256*1024*1024,"Decoded MRS exceeds size limit");
            (fs::read(target)?,"text")
        }else{(raw,entry.format())};
        if entry.behavior()=="ipcidr"{
            let p=if format=="jsonl"{ip::parse_spamhaus(&raw,entry.spamhaus_ipv6())?}
                else if entry.entry.get("source_type").and_then(serde_json::Value::as_str)==Some("custom") && entry.url()!=source::FEODO {
                    ip::parse_networks(&raw,format=="yaml")?
                }else{ip::parse_hosts(&raw,entry.url()==source::FEODO)?};
            sink.emit(&format!("IP {name}: {} public IP CIDR entries; excluded {} non-global",p.rules.len(),p.excluded.len()))?;
            if !p.excluded.is_empty(){skipped.push(format!("{name}: excluded {} non-global IP: {}",p.excluded.len(),p.excluded.iter().take(5).cloned().collect::<Vec<_>>().join(", ")));}
            excluded.insert(name.into(),p.excluded.len());
            groups.add_ips(p.rules.clone());
            ips.insert(name.into(),p.rules);
        }else if entry.format()=="json"{
            let p=domain::parse_metamask(&raw)?;
            sink.emit(&format!("JSON {name}: {} explicit domains; {} public IP; excluded {} IP; skipped {} unsupported entries",p.domains.len(),p.ips.len(),p.excluded.len(),p.skipped.len()))?;
            if !p.skipped.is_empty(){skipped.push(format!("{name}: skipped {} unsupported entries",p.skipped.len()));}
            if !p.excluded.is_empty(){skipped.push(format!("{name}: excluded {} allowlisted/non-global IP",p.excluded.len()));}
            notes.push(format!("{name}: 網域與公網 IP 分開統計；各自套用來源自身 allowlist，不納入 fuzzylist。IP 排除數包含允許清單及非公網位址。"));
            excluded.insert(name.into(),p.excluded.len());
            groups.add_ips(p.ips.clone());
            groups.add_domains(name,p.domains.clone())?;
            domains.insert(name.into(),p.domains);
            ips.insert(name.into(),p.ips);
        }else{
            let format=match format{"text"=>Format::Text,"yaml"=>Format::Yaml,_=>anyhow::bail!("Unsupported domain format")};
            let p=domain::parse(&raw,format,false,format==Format::Text)?;
            if !p.skipped.is_empty(){
                let examples=p.skipped.iter().take(3).map(|s|format!("line {}: {}",s.row,s.reason)).collect::<Vec<_>>().join("; ");
                let message=format!("{name}: skipped {}/{} non-domain entries; examples: {examples}",p.skipped.len(),p.rules.len()+p.skipped.len());
                sink.emit(&format!("WARNING: {message}"))?;
                skipped.push(message);
            }
            let keys=report::keys(&raw);
            if keys.is_empty(){notes.push(format!("{name}: 未解析出可比較的網域鍵；已略過。"));}
            else{domains.insert(name.into(),keys);}
            groups.add_domains(name,p.rules)?;
        }
    }
    for category in CATEGORIES{
        let relative=format!("rules/{category}/custom.txt");
        let raw=custom.get(&relative).context("Missing custom source")?;
        let name=format!("{category}-custom");
        let p=domain::parse(raw,Format::Text,true,false)?;
        sink.emit(&format!("CUSTOM {name} {} rules",p.rules.len()))?;
        groups.add_domains(&name,p.rules)?;
        domains.insert(name,report::keys(raw));
    }
    // Render before compilation and release report-only sets to minimize peak memory.
    let overlap=report::render(&domains,&ips,&excluded,&notes);
    drop(domains);drop(ips);drop(excluded);
    let candidates=merge::compile(&groups,workspace,converter,sink)?;
    drop(groups);
    let stage=prepared.stage.path();
    let mut outputs=Vec::new();
    for relative in OUTPUTS{
        let target=stage.join(relative);
        fs::create_dir_all(target.parent().unwrap())?;
        fs::rename(candidates.path().join(relative),&target)?;
        outputs.push(Output::record(stage,relative)?);
    }
    outputs.sort_by(|a,b|a.path.cmp(&b.path));
    let mut inputs=std::mem::take(&mut prepared.inputs);
    inputs.sort_by(|a,b|a.name.cmp(&b.name));
    let manifest=Manifest{schema:2,inputs,outputs};
    manifest.verify(stage)?;
    source::atomic_write(&stage.join("mrs-overlap.md"),overlap.as_bytes())?;
    source::atomic_write(&stage.join("mrs-skipped.md"),report::skipped(&skipped).as_bytes())?;
    source::atomic_write(&stage.join("local-mrs.yaml"),provenance::override_yaml(root)?.as_bytes())?;
    Ok(manifest)
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Log;
    impl Sink for Log{fn emit(&mut self,_:&str)->Result<()>{Ok(())}}
    struct Mock;
    impl Fetcher for Mock{
        fn fetch(&self,s:&Source,_:u32,_:&mut dyn Sink)->Result<Vec<u8>>{
            Ok(if s.behavior()=="ipcidr"{b"8.8.8.8\n1.1.1.1\n".to_vec()}else{format!("{}.example\nshared.example\n",s.name()).into_bytes()})
        }
    }
    impl Converter for Mock{
        fn convert(&self,_:&str,_:&Path,target:&Path,_:&mut dyn Sink)->Result<()>{fs::write(target,b"MOCK-MRS")?;Ok(())}
    }
    #[test]
    fn staged_build_and_tamper_detection()->Result<()>{
        let entries=source::select(&["security-threat".into(),"security-ip-hagezi".into(),"privacy-native-apple".into(),"ads-popup".into()])?;
        let d=tempfile::tempdir()?;
        let workspace=d.path().join("workspace");
        let root=d.path().join("live");
        let mut prepared=fetch(&entries,&workspace,&d.path().join("cache"),&Mock,&mut Log)?;
        let custom:BTreeMap<_,_>=CATEGORIES.into_iter().map(|c|(format!("rules/{c}/custom.txt"),Vec::new())).collect();
        let manifest=compile(&mut prepared,&entries,&custom,&root,&workspace,&Mock,&mut Log)?;
        assert!(!root.exists());
        manifest.verify(prepared.stage.path())?;
        assert_eq!(manifest.outputs.len(),4);
        fs::write(prepared.stage.path().join(manifest.inputs[0].snapshot_path()?),b"tampered")?;
        assert!(manifest.verify(prepared.stage.path()).is_err());
        Ok(())
    }
}
