//! WARP network identity and local-only last successful generation state.
//! No raw public IPv4 is stored or logged.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs,io::Read,net::{IpAddr,Ipv4Addr},path::{Path,PathBuf},time::Duration};

#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub(super) struct Fingerprint{wan:String}
#[derive(Debug,Serialize,Deserialize)]
pub(super) struct State{pub output_id:String,pub fingerprint:Fingerprint,pub pending_controller:bool}
fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
pub(super) fn direct_ipv4_client(timeout:Duration)->reqwest::blocking::ClientBuilder{
    reqwest::blocking::Client::builder().no_proxy()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).timeout(timeout)
}
fn trace_ip(trace:&str)->Result<Ipv4Addr>{
    let ip=trace.lines().find_map(|line|line.strip_prefix("ip=")).context("Cloudflare trace 缺少 IPv4")?;
    let warp=trace.lines().find_map(|line|line.strip_prefix("warp=")).context("Cloudflare trace 缺少 WARP 狀態")?;
    ensure!(warp=="off","出口仍經 WARP，拒絕更新網路識別");
    ip.parse().context("Cloudflare trace 未回傳 IPv4")
}
pub(super) fn snapshot(timeout:Duration)->Result<Fingerprint>{
    let response=direct_ipv4_client(timeout).redirect(reqwest::redirect::Policy::none()).build()?
        .get("https://www.cloudflare.com/cdn-cgi/trace").send()?.error_for_status()?;
    let mut bytes=Vec::new();
    response.take(8193).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=8192,"Cloudflare trace 回應過大");
    let ip=trace_ip(std::str::from_utf8(&bytes)?)?;
    Ok(Fingerprint{wan:digest(ip.to_string().as_bytes())})
}
pub(super) fn output_id(out_dir:&Path)->Result<String>{
    // Match configured output paths before creation; no network identity in roaming settings.
    let absolute=std::path::absolute(out_dir)?;
    let key=absolute.to_string_lossy();
    #[cfg(windows)]
    let key=key.to_lowercase();
    Ok(digest(key.as_bytes()))
}
pub(super) fn state_path()->Result<PathBuf>{
    Ok(crate::paths::local_root()?.join("warp/network.json"))
}
pub(super) fn load(path:&Path)->Result<Option<State>>{
    match fs::read(path){
        Ok(raw)=>Ok(Some(serde_json::from_slice(&raw).context("無效的 WARP 網路狀態")?)),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),
        Err(e)=>Err(e.into()),
    }
}
pub(super) fn save(path:&Path,state:&State)->Result<()>{
    crate::settings::write_json(path,&serde_json::from_value(serde_json::to_value(state)?)?)
}
pub(super) fn needs_refresh(previous:Option<&State>,output_id:&str,now:&Fingerprint,target_exists:bool)->bool{
    !target_exists||previous.is_none_or(|p|p.output_id!=output_id||p.fingerprint!=*now)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fp(wan:&str)->Fingerprint{Fingerprint{wan:wan.into()}}
    #[test]fn change_policy(){
        let state=State{output_id:"root".into(),fingerprint:fp("1"),pending_controller:false};
        assert!(!needs_refresh(Some(&state),"root",&fp("1"),true));
        assert!(needs_refresh(Some(&state),"root",&fp("2"),true));
        assert!(needs_refresh(None,"root",&fp("1"),true));
        assert!(needs_refresh(Some(&state),"root",&fp("1"),false));
        assert!(needs_refresh(Some(&state),"other",&fp("1"),true));
    }
    #[test]fn previous_state_ignores_wifi_profile()->Result<()>{
        let previous:State=serde_json::from_str(r#"{"output_id":"root","fingerprint":{"wifi":"obsolete","wan":"1"},"pending_controller":true}"#)?;
        assert!(!needs_refresh(Some(&previous),"root",&fp("1"),true));
        assert!(previous.pending_controller);
        assert!(serde_json::to_value(&previous)?["fingerprint"].get("wifi").is_none());
        Ok(())
    }
    #[test]fn trace_validation()->Result<()>{
        assert_eq!(trace_ip("ip=192.0.2.1\nwarp=off\n")?,Ipv4Addr::new(192,0,2,1));
        assert!(trace_ip("ip=192.0.2.1\nwarp=on").is_err());
        assert!(trace_ip("ip=::1\nwarp=off").is_err());
        assert!(trace_ip("ip=192.0.2.1").is_err());
        Ok(())
    }
}
