use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::{Read, BufReader}, path::{Path, PathBuf}};
use super::{source::{self, Source}, merge::OUTPUTS};

pub fn digest(raw: &[u8]) -> String { format!("{:x}", Sha256::digest(raw)) }

pub fn file_digest(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(fs::File::open(path)?);
    let mut hash = Sha256::new();
    let mut buf = [0u8;64*1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub fn snapshot_relative(name: &str, format: &str) -> Result<String> {
    ensure!(name.split('-').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())), "Unsafe MRS source name");
    let ext = match format {
        "text"=>"txt", "yaml"=>"yaml", "mrs"=>"mrs", "json"=>"json", "jsonl"=>"jsonl",
        _=>anyhow::bail!("Unsupported MRS format"),
    };
    Ok(format!("sources/mrs/{name}.{ext}"))
}

#[derive(Debug,Serialize,Deserialize)]
pub struct Input {
    pub name: String,
    pub output_paths: Vec<String>,
    pub format: String,
    pub source_url: String,
    pub source_commit_sha: Option<String>,
    pub pinned_source_url: Option<String>,
    pub source_sha256: String,
    pub source_size_bytes: u64,
    pub source_snapshot_path: String,
    pub source_commit_url: Option<String>,
    pub source_type: String,
}

impl Input {
    pub fn record(source: &Source, raw: &[u8], stage: &Path) -> Result<Self> {
        source.validate(false)?;
        let relative = snapshot_relative(source.name(),source.format())?;
        let mut output_paths = Vec::new();
        if source.behavior() != "ipcidr" {
            output_paths.push(format!("rules/{}/mrs/combined.mrs",source.category()));
        }
        if matches!(source.behavior(),"ipcidr"|"domain-ipcidr") {
            output_paths.push(OUTPUTS[3].to_owned());
        }
        output_paths.sort();
        let result = Self {
            name: source.name().into(), output_paths, format: source.format().into(),
            source_url: source.url().into(), source_commit_sha: None, pinned_source_url: None,
            source_sha256: digest(raw), source_size_bytes: raw.len() as u64, source_snapshot_path: relative,
            source_commit_url: None, source_type: if source.live() {"live"} else {"branch"}.into(),
        };
        source::atomic_write(&stage.join(&result.source_snapshot_path),raw)?;
        result.verify(stage)?;
        Ok(result)
    }

    pub fn verify(&self, root: &Path) -> Result<()> {
        ensure!(snapshot_relative(&self.name,&self.format)? == self.source_snapshot_path,"MRS snapshot path mismatch");
        let path = root.join(&self.source_snapshot_path);
        ensure!(path.is_file() && path.metadata()?.len()==self.source_size_bytes && file_digest(&path)?==self.source_sha256,
            "MRS snapshot hash/size mismatch: {}",self.name);
        Ok(())
    }
}

#[derive(Debug,Serialize,Deserialize)]
pub struct Output { pub path:String, pub sha256:String, pub size_bytes:u64 }
impl Output {
    pub fn record(root:&Path, relative:&str)->Result<Self>{
        ensure!(OUTPUTS.contains(&relative),"Unexpected MRS output");
        let path = root.join(relative);
        let size_bytes = path.metadata()?.len();
        ensure!(path.is_file() && size_bytes>=8,"Invalid MRS output");
        Ok(Self{path:relative.into(),sha256:file_digest(&path)?,size_bytes})
    }
    pub fn verify(&self,root:&Path)->Result<()>{
        ensure!(OUTPUTS.contains(&self.path.as_str()),"Unexpected MRS output");
        let path=root.join(&self.path);
        ensure!(path.is_file() && path.metadata()?.len()==self.size_bytes && self.size_bytes>=8 && file_digest(&path)?==self.sha256,"MRS output hash/size mismatch");
        Ok(())
    }
}

#[derive(Debug,Serialize,Deserialize)]
pub struct Manifest { pub schema:u32, pub inputs:Vec<Input>, pub outputs:Vec<Output> }
impl Manifest {
    pub fn verify(&self,root:&Path)->Result<()> {
        ensure!(self.schema==2,"Unsupported provenance schema");
        let mut names=std::collections::HashSet::new();
        for input in &self.inputs { ensure!(names.insert(&input.name),"Duplicate provenance input");input.verify(root)?; }
        let paths:std::collections::HashSet<_>=self.outputs.iter().map(|o|o.path.as_str()).collect();
        ensure!(self.outputs.len()==OUTPUTS.len() && OUTPUTS.iter().all(|p|paths.contains(p)),"Unexpected MRS outputs");
        for output in &self.outputs { output.verify(root)?; }
        Ok(())
    }
}

pub const MANIFEST:&str="tools/third-party-mrs-provenance.json";
pub const HASHES:&str="tools/third-party-mrs-sha256.json";
pub const STATE:&str="tools/local-mrs-build-state.json";

pub fn write_json(path:&Path,value:&impl Serialize)->Result<()>{
    let mut raw=serde_json::to_vec_pretty(value)?;
    raw.push(b'\n');
    source::atomic_write(path,&raw)
}

#[derive(Debug,Serialize,Deserialize,PartialEq)]
pub struct Fingerprint {
    pub schema:u32,
    pub entries:Vec<Map<String,Value>>,
    pub sources:BTreeMap<String,String>,
    pub custom:BTreeMap<String,String>,
    pub compiler:String,
    pub builder:String,
}

impl Fingerprint {
    pub fn from_inputs(entries:&[Source],inputs:&[Input],custom:&BTreeMap<String,Vec<u8>>,compiler:&Path,builder:&Path)->Result<Self>{
        ensure!(entries.len()==inputs.len(),"Missing source fingerprints");
        for source in entries { ensure!(inputs.iter().any(|i|i.name==source.name()),"Missing source fingerprint"); }
        Ok(Self{schema:1,entries:entries.iter().map(|s|s.entry.clone()).collect(),
            sources:inputs.iter().map(|i|(i.name.clone(),i.source_sha256.clone())).collect(),
            custom:custom.iter().map(|(name,raw)|(name.clone(),digest(raw))).collect(),
            compiler:file_digest(compiler)?,builder:file_digest(builder)?})
    }
}

pub fn override_yaml(root:&Path)->Result<String>{
    let mut lines=vec!["# Merge into the PC profile only; keep all existing RULE-SET entries.".to_owned(),"rule-providers:".into()];
    for (name,index) in [("combined-security",0),("combined-security-ip",3),("combined-privacy",1),("combined-ads",2)] {
        let path:PathBuf=OUTPUTS[index].split('/').fold(root.to_owned(), |p, part| p.join(part));
        lines.extend([format!("  {name}:"),"    type: file".into(),format!("    behavior: {}",if index==3{"ipcidr"}else{"domain"}),
            "    format: mrs".into(),format!("    path: {}",serde_json::to_string(path.to_str().context("Non-Unicode output path")?)?)]);
    }
    Ok(lines.join("\n")+"\n")
}

pub fn current_build(root:&Path,fingerprint:&Fingerprint,inputs:&[Input])->bool{
    let check=||->Result<()>{
        let old:Fingerprint=serde_json::from_slice(&fs::read(root.join(STATE))?)?;
        ensure!(&old==fingerprint,"Changed fingerprint");
        let manifest:Manifest=serde_json::from_slice(&fs::read(root.join(MANIFEST))?)?;
        manifest.verify(root)?;
        ensure!(manifest.inputs.len()==inputs.len(),"Changed inputs");
        for input in inputs {
            ensure!(manifest.inputs.iter().any(|old|old.name==input.name && old.source_sha256==input.source_sha256
                && old.source_size_bytes==input.source_size_bytes && old.source_snapshot_path==input.source_snapshot_path),"Changed input");
        }
        ensure!(fs::read_to_string(root.join("local-mrs.yaml"))?==override_yaml(root)?,"Changed override");
        ensure!([".local-mrs","mrs-overlap.md","mrs-skipped.md",HASHES].iter().all(|p|root.join(p).is_file()),"Missing local MRS metadata");
        Ok(())
    };
    check().is_ok()
}
