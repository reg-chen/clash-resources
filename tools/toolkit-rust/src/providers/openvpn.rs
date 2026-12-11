//! Shared OpenVPN bundle parsing and payload rendering. Vendor-specific source
//! identification and defaults belong in the provider modules.
use anyhow::{ensure,Context,Result};
use std::{collections::{BTreeMap,BTreeSet,HashSet},fs,io::Read,path::{Path,PathBuf}};
use crate::logging::Sink;
use super::{location,output};

pub struct Input{pub name:String,pub text:String}
pub fn read_zip(path:&Path,filter:impl Fn(&str)->bool)->Result<Vec<Input>>{
    let mut zip=zip::ZipArchive::new(fs::File::open(path)?)?;
    let mut entries=Vec::new();
    for i in 0..zip.len(){
        let entry=zip.by_index(i)?;
        if !entry.is_dir() && filter(entry.name()){entries.push((entry.name().to_owned(),i));}
    }
    entries.sort();
    let mut inputs=Vec::new();
    let mut total=0u64;
    for (name,index) in entries{
        let entry=zip.by_index(index)?;
        ensure!(entry.size()<=4*1024*1024,"OpenVPN profile too large");
        let mut raw=Vec::new();
        entry.take(4*1024*1024+1).read_to_end(&mut raw)?;
        ensure!(raw.len()<=4*1024*1024,"OpenVPN profile too large");
        total+=raw.len() as u64;
        ensure!(total<=128*1024*1024,"OpenVPN bundle too large");
        inputs.push(Input{name,text:String::from_utf8_lossy(&raw).into_owned()});
    }
    ensure!(!inputs.is_empty(),"ZIP 內找不到 OpenVPN profiles。");
    Ok(inputs)
}
pub fn basename(value:&str)->&str{value.rsplit(['/', '\\', ':']).next().unwrap_or(value)}
pub fn directive<'a>(text:&'a str,name:&str)->Option<Vec<&'a str>>{
    for line in text.lines(){
        let line=line.trim_start_matches([' ','\t']);
        let head=line.split([' ','\t','#',';']).next().unwrap_or("");
        if !head.eq_ignore_ascii_case(name){continue;}
        let value=line[head.len()..].split(['#',';']).next().unwrap_or("");
        return Some(value.split_whitespace().collect());
    }
    None
}
fn scalar(text:&str,name:&str)->Option<String>{
    directive(text,name).and_then(|v|v.first().map(|s|(*s).to_owned()))
}
pub fn inline(text:&str,tag:&str)->Option<String>{
    let lower=text.to_ascii_lowercase();
    let open=format!("<{tag}>");let close=format!("</{tag}>");
    let start=lower.find(&open)?+open.len();
    let end=lower[start..].find(&close)?+start;
    Some(text[start..end].trim().to_owned())
}

#[derive(Clone,Debug)]
pub struct Node{
    pub endpoint:String,pub country:String,pub name:String,
    pub server:String,pub port:u16,pub proto:String,
    pub scalars:BTreeMap<&'static str,String>,pub blocks:BTreeMap<&'static str,String>,
}
pub struct Defaults<'a>{pub proto:&'a str,pub port:u16,pub bare_compress:bool,pub client_cert:bool}
const SCALARS:[&str;5]=["dev","cipher","auth","comp-lzo","key-direction"];
const BLOCKS:[&str;5]=["ca","cert","key","tls-crypt","tls-auth"];

pub fn parse(input:&Input,endpoint:String,country:String,defaults:Defaults<'_>,sink:&mut impl Sink)->Result<Node>{
    let remote=directive(&input.text,"remote").filter(|v|!v.is_empty()).context("找不到 remote")?;
    let server=remote[0].to_owned();
    let port=match remote.get(1).filter(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit())){
        Some(value)=>value.parse::<u16>()?,None=>defaults.port
    };
    ensure!(port>0,"Invalid OpenVPN port");
    let proto=scalar(&input.text,"proto").unwrap_or_else(||defaults.proto.to_owned()).to_ascii_lowercase();
    let proto=if proto.starts_with("udp"){"udp"}else if proto.starts_with("tcp"){"tcp"}else{anyhow::bail!("不支援的 OpenVPN proto")};
    let mut scalars=BTreeMap::new();
    for key in SCALARS{if let Some(value)=scalar(&input.text,key){scalars.insert(key,value);}}
    scalars.entry("dev").or_insert_with(||"tun".into());
    if defaults.bare_compress && !scalars.contains_key("comp-lzo") && directive(&input.text,"compress").is_some(){
        scalars.insert("comp-lzo","yes".into());
    }
    let mut blocks=BTreeMap::new();
    for key in BLOCKS{
        if !defaults.client_cert && matches!(key,"cert"|"key"){continue;}
        if let Some(value)=inline(&input.text,key).filter(|s|!s.is_empty()){blocks.insert(key,value);}
    }
    ensure!(blocks.contains_key("ca"),"{}: 找不到 <ca>...</ca>",input.name);
    if defaults.client_cert && directive(&input.text,"auth-user-pass").is_none() && !(blocks.contains_key("cert")&&blocks.contains_key("key")){
        sink.emit(&format!("[WARN] {}: 找不到 auth-user-pass，也沒有 cert/key",input.name))?;
    }
    Ok(Node{endpoint,country,name:String::new(),server,port,proto:proto.into(),scalars,blocks})
}

#[derive(Clone,Copy)]
pub struct Vendor{
    pub label:&'static str,pub name_prefix:&'static str,pub anchor:&'static str,pub yaml_key:&'static str,
    pub filename:&'static str,pub aggregate:&'static str,
    pub all_node_anchor:bool,pub quote_numeric:bool,
}
pub fn quote(value:&str)->String{
    serde_json::to_string(value).expect("String serialization")
}
fn yaml_scalar(value:&str,quote_numeric:bool)->String{
    if value.is_empty() || value.chars().any(|c|c.is_whitespace()||":#{}[],&*?|-<>=!%@\x60\"'\\\\".contains(c))
        || (quote_numeric && value.bytes().all(|b|b.is_ascii_digit())){
        quote(value)
    }else{value.to_owned()}
}
fn kv(out:&mut String,key:&str,value:&str,indent:usize,quote_numeric:bool){
    out.push_str(&format!("{}{key}: {}\n"," ".repeat(indent),yaml_scalar(value,quote_numeric)));
}
fn block(out:&mut String,key:&str,value:&str,indent:usize){
    out.push_str(&format!("{}{key}: |\n"," ".repeat(indent)));
    for line in value.lines(){out.push_str(&format!("{}{line}\n"," ".repeat(indent+2)));}
}
fn same<'a>(nodes:&[&'a Node],key:&str,block:bool)->Option<&'a str>{
    let get=|n:&'a Node|if block{n.blocks.get(key)}else{n.scalars.get(key)};
    let first=get(nodes.first()?)?;
    nodes.iter().all(|n|get(n)==Some(first)).then_some(first.as_str())
}

pub fn render(vendor:Vendor,nodes:&[&Node],anchor_nodes:&[&Node],username:&str,password:&str,header:&str)->Result<String>{
    ensure!(!nodes.is_empty()&&!anchor_nodes.is_empty(),"Empty OpenVPN provider");
    let mut out=format!("# GENERATED FILE — edit the generator/source bundles, not this file.\n# {header}\n{}: &{}\n",vendor.yaml_key,vendor.anchor);
    kv(&mut out,"type","openvpn",2,false);
    // Credentials are always strings, even if they look like booleans/numbers.
    out.push_str(&format!("  username: {}\n  password: {}\n",quote(username),quote(password)));
    let mut common=BTreeSet::new();
    for key in SCALARS{if let Some(value)=same(anchor_nodes,key,false){kv(&mut out,key,value,2,vendor.quote_numeric);common.insert(key);}}
    out.push_str("  handshake-timeout: 30\n");
    for key in BLOCKS{if let Some(value)=same(anchor_nodes,key,true){block(&mut out,key,value,2);common.insert(key);}}
    out.push_str("\nproxies:\n");
    for node in nodes{
        out.push_str(&format!("  - name: {}\n",quote(&node.name)));
        kv(&mut out,"server",&node.server,4,vendor.quote_numeric);
        out.push_str(&format!("    port: {}\n",node.port));
        kv(&mut out,"proto",&node.proto,4,false);
        out.push_str(&format!("    udp: {}\n",node.proto=="udp"));
        for key in SCALARS{if !common.contains(key){if let Some(value)=node.scalars.get(key){kv(&mut out,key,value,4,vendor.quote_numeric);}}}
        for key in BLOCKS{if !common.contains(key){if let Some(value)=node.blocks.get(key){block(&mut out,key,value,4);}}}
        out.push_str(&format!("    <<: *{}\n",vendor.anchor));
    }
    Ok(out)
}

pub struct Generated{pub paths:Vec<PathBuf>,pub topology:Vec<String>,pub node_count:usize}
pub fn generate(vendor:Vendor,mut nodes:Vec<Node>,username:&str,password:&str,out_dir:&Path,single:bool,sink:&mut impl Sink)->Result<Generated>{
    let mut seen=HashSet::new();
    nodes.retain(|n|seen.insert((n.server.clone(),n.port,n.proto.clone())));
    ensure!(!nodes.is_empty(),"沒有任何 OpenVPN 節點可輸出。");
    let multi=location::multi_countries(nodes.iter().map(|n|(n.country.as_str(),n.endpoint.as_str())));
    let mut names=BTreeSet::new();
    for node in &mut nodes{
        let path=location::endpoint_path(&node.country,&node.endpoint,&multi)?;
        node.name=format!("{}-{}",location::vendor_name(vendor.name_prefix,&path),node.proto.to_ascii_uppercase());
        // Distinct source records must not silently create ambiguous proxy names.
        ensure!(names.insert(node.name.clone()),"Duplicate OpenVPN proxy name: {}",node.name);
    }
    nodes.sort_by(|a,b|(&a.country,&a.endpoint,a.proto!="udp",&a.server,a.port).cmp(&(&b.country,&b.endpoint,b.proto!="udp",&b.server,b.port)));
    let all:Vec<_>=nodes.iter().collect();
    let mut grouped:BTreeMap<(String,String),Vec<&Node>>=BTreeMap::new();
    for node in &nodes{grouped.entry((node.country.clone(),node.endpoint.clone())).or_default().push(node);}
    let mut topology=Vec::new();
    let mut docs=BTreeMap::new();
    if single{
        docs.insert(PathBuf::from(vendor.aggregate),render(vendor,&all,&all,username,password,&format!("Aggregate {} OpenVPN payload",vendor.label))?);
    }else{
        for ((country,endpoint),members) in grouped{
            let path=location::endpoint_path(&country,&endpoint,&multi)?;
            let relative=path.split('\\').fold(PathBuf::new(),|p,part|p.join(part)).join(vendor.filename);
            let anchor=if vendor.all_node_anchor{all.as_slice()}else{members.as_slice()};
            let doc=render(vendor,&members,anchor,username,password,&format!("Endpoint: {endpoint} | vendor: {} | transports: UDP + TCP\n# Source endpoint stem: {endpoint}",vendor.label))?;
            ensure!(docs.insert(relative,doc).is_none(),"Duplicate endpoint output path");
            topology.push(path);
        }
    }
    let paths=output::publish(&out_dir.join("providers"),vendor.filename,&docs,!single,sink)?;
    sink.emit(&format!("{} OpenVPN: {} nodes, {} payloads",vendor.label,nodes.len(),paths.len()))?;
    Ok(Generated{paths,topology,node_count:nodes.len()})
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn directives_are_line_scoped(){
        assert_eq!(directive("compress\nverb 3\n","compress"),Some(vec![]));
        assert_eq!(directive("  ReMoTe host 1197 #comment\n","remote"),Some(vec!["host","1197"]));
        assert_eq!(inline("<CA>\nABC\n</CA>","ca").as_deref(),Some("ABC"));
    }
}
