use anyhow::{ensure,Context,Result};
use std::path::Path;
use crate::logging::Sink;
use crate::providers::{location,openvpn::{self,Defaults,Generated,Vendor},output};

const VENDOR:Vendor=Vendor{label:"Surfshark",name_prefix:"OV-SS",anchor:"SURFSHARK-OV",yaml_key:"x-surfshark-ov",filename:"surfshark-ov.yaml",aggregate:"surfshark-ov-all.yaml",all_node_anchor:false,quote_numeric:true};
pub fn identity(name:&str)->Option<(String,String,String)>{
    let name=openvpn::basename(name).to_ascii_lowercase();
    let (endpoint,proto)=name.split_once(".prod.surfshark.com_")?;
    let proto=proto.strip_suffix(".ovpn")?;
    if !matches!(proto,"udp"|"tcp"){return None;}
    let (cc,location)=endpoint.split_once('-')?;
    if cc.len()!=2 || !cc.bytes().all(|b|b.is_ascii_lowercase()) || !location.split('-').all(|v|!v.is_empty()&&v.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit())){return None;}
    Some((endpoint.into(),cc.into(),proto.into()))
}
pub fn generate(bundle_zip:&Path,username:&str,password:&str,out_dir:&Path,single:bool,exclude_streaming:bool,override_path:Option<&Path>,sink:&mut impl Sink)->Result<Generated>{
    let inputs=openvpn::read_zip(bundle_zip,|name|identity(name).is_some())?;
    let mut nodes=Vec::new();
    for input in inputs{
        let (endpoint,country,proto)=identity(&input.name).context("未知 Surfshark 檔名格式")?;
        if exclude_streaming && location::normalized_stem(&endpoint).ends_with("_streaming_optimized"){continue;}
        let port=if proto=="udp"{1194}else{1443};
        nodes.push(openvpn::parse(&input,endpoint,country,Defaults{proto:&proto,port,bare_compress:false,client_cert:false},sink)?);
    }
    ensure!(!nodes.is_empty(),"沒有任何 Surfshark OpenVPN 節點可輸出。");
    let generated=openvpn::generate(VENDOR,nodes,username,password,out_dir,single,sink)?;
    if !single{if let Some(path)=override_path{
        output::sync_topology(path,"SURFSHARK OPENVPN PATHS","SURFSHARK_OV_PATHS",&generated.topology,"the official Surfshark OpenVPN bundle","tools/toolkit-rust")?;
    }}
    Ok(generated)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn surfshark_identity(){
        assert_eq!(identity("folder/us-den.prod.surfshark.com_udp.ovpn"),Some(("us-den".into(),"us".into(),"udp".into())));
        assert!(identity("fake.ovpn").is_none());
    }
}
