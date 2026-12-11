use anyhow::{ensure,Result};
use std::{collections::BTreeMap,path::Path,sync::OnceLock};
use crate::logging::Sink;
use crate::providers::{openvpn::{self,Defaults,Generated,Vendor},output};

const VENDOR:Vendor=Vendor{label:"PIA",name_prefix:"OV-PIA",anchor:"PIA-OV",yaml_key:"x-pia-ov",filename:"pia-ov.yaml",aggregate:"pia-ov-all.yaml",all_node_anchor:true,quote_numeric:false};
pub fn country_from_stem(stem:&str)->Result<String>{
    static MAP:OnceLock<BTreeMap<String,String>>=OnceLock::new();
    let map=MAP.get_or_init(||serde_json::from_str(include_str!("countries.json")).expect("embedded PIA country map"));
    if let Some(country)=map.get(stem){return Ok(country.clone());}
    if let Some((cc,rest))=stem.split_once('_'){
        if cc.len()==2 && cc.bytes().all(|b|b.is_ascii_lowercase()) && !rest.is_empty(){return Ok(cc.into());}
    }
    anyhow::bail!("未知 PIA 檔名位置格式：{stem}")
}
fn stem(name:&str)->String{
    openvpn::basename(name).to_ascii_lowercase().strip_suffix(".ovpn").unwrap_or("").to_owned()
}
pub fn generate(udp_zip:&Path,tcp_zip:&Path,username:&str,password:&str,out_dir:&Path,single:bool,exclude_streaming:bool,override_path:Option<&Path>,sink:&mut impl Sink)->Result<Generated>{
    let mut nodes=Vec::new();
    for path in [udp_zip,tcp_zip]{
        let inputs=openvpn::read_zip(path,|name|name.to_ascii_lowercase().ends_with(".ovpn"))?;
        for input in inputs{
            let stem=stem(&input.name);
            if exclude_streaming && stem.ends_with("_streaming_optimized"){continue;}
            let country=country_from_stem(&stem)?;
            nodes.push(openvpn::parse(&input,stem,country,Defaults{proto:"udp",port:1197,bare_compress:true,client_cert:true},sink)?);
        }
    }
    ensure!(!nodes.is_empty(),"沒有任何 PIA OpenVPN 節點可輸出。");
    let generated=openvpn::generate(VENDOR,nodes,username,password,out_dir,single,sink)?;
    if !single{if let Some(path)=override_path{
        output::sync_topology(path,"PIA OPENVPN PATHS","PIA_OV_PATHS",&generated.topology,"the official PIA OpenVPN bundles","tools/toolkit-rust")?;
    }}
    Ok(generated)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn pia_identity()->Result<()>{
        assert_eq!(country_from_stem("taiwan")?,"tw");
        assert_eq!(country_from_stem("us_denver")?,"us");
        assert!(country_from_stem("unknown").is_err());
        Ok(())
    }
}
