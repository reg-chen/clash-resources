//! Local loopback DoH certificate management. Trust installation is explicit.
mod certificates;
pub use certificates::{generate_certificates,CertificateFiles};
use anyhow::{ensure,Context,Result};
use std::{net::IpAddr,path::{Path,PathBuf},time::Duration};
use crate::windows::powershell;

pub fn normalize_host(value:&str)->Result<String>{
    let text=value.trim();
    ensure!(!text.is_empty(),"請輸入 DoH 主機名稱。");
    let possible=text.strip_prefix('[').and_then(|v|v.strip_suffix(']')).unwrap_or(text);
    if let Ok(ip)=possible.parse::<IpAddr>(){
        ensure!(ip.is_loopback(),"DoH IP 必須是 loopback；自訂名稱請使用網域。");
        return Ok(ip.to_string());
    }
    ensure!(!text.contains(['/',':','*','@','\\','[',']']) && !text.chars().any(char::is_whitespace),"請輸入主機名稱，不要包含通訊協定、埠號或路徑。");
    let name=idna::Config::default().transitional_processing(true).to_ascii(text.trim_end_matches('.'))
        .map_err(|_|anyhow::anyhow!("無效的網域名稱。"))?.to_ascii_lowercase();
    ensure!(name.len()<=253 && name.split('.').all(|s|!s.is_empty()&&s.len()<=63
        && s.as_bytes()[0].is_ascii_alphanumeric()&&s.as_bytes()[s.len()-1].is_ascii_alphanumeric()
        && s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')),"無效的網域名稱。");
    // Reject alternative numeric IP spellings that URL parsers may interpret as IPs.
    if let Ok(url::Host::Ipv4(ip))=url::Host::parse(&name){
        ensure!(ip.is_loopback() && name==ip.to_string(),"無效的 DoH IP");
    }
    Ok(name)
}
pub fn doh_url(host:&str,port:u16)->Result<String>{
    ensure!(port!=0,"Invalid DoH port");
    let host=normalize_host(host)?;
    let address=if host.contains(':'){format!("[{host}]")}else{host};
    Ok(format!("https://{address}:{port}/dns-query"))
}
pub fn party_hosts_override(host:&str)->Result<String>{
    let host=normalize_host(host)?;
    if host=="localhost"||host.ends_with(".localhost")||host.parse::<IpAddr>().is_ok(){return Ok(String::new());}
    Ok(format!("'{host}': 127.0.0.1"))
}
fn ca_directory_in(local:&Path)->PathBuf{
    let base=local.join("reg-chen");
    let current=base.join("VPN-Network-Toolkit/doh-ca");
    let legacy=base.join("VPN-Mihomo-Generator/doh-ca");
    if current.exists()||!legacy.exists(){current}else{legacy}
}
pub fn ca_directory()->Result<PathBuf>{
    let local=std::env::var_os("LOCALAPPDATA").filter(|v|!v.is_empty()).context("找不到 LOCALAPPDATA")?;
    Ok(ca_directory_in(Path::new(&local)))
}
pub fn trust_ca_for_current_user(root:&Path)->Result<String>{
    // Only trust the public certificate matching the toolkit's validated CA.
    let expected=ca_directory()?.join("root-ca.crt");
    certificates::verify_trust_candidate(root,&expected)?;
    let variables=[("TOOLKIT_DOH_CA".into(),root.as_os_str().to_owned())];
    powershell::run(r#"$ErrorActionPreference='Stop'
& (Join-Path $env:SystemRoot 'System32\certutil.exe') -user -addstore Root $env:TOOLKIT_DOH_CA
exit $LASTEXITCODE"#,&variables,Duration::from_secs(30))
}
pub fn mihomo_yaml(files:&CertificateFiles)->Result<String>{
    let quote=|p:&Path|->Result<String>{Ok(serde_json::to_string(p.to_str().context("Invalid certificate path")?)?)};
    Ok(format!("external-controller-tls: 127.0.0.1:9443\nexternal-doh-server: /dns-query\ntls:\n  certificate: {}\n  private-key: {}\n",quote(&files.server_certificate)?,quote(&files.server_private_key)?))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn host_and_legacy_directory()->Result<()>{
        for value in ["https://dns.test","dns.test:9443","*.test","abc/def","8.8.8.8",""]{assert!(normalize_host(value).is_err(),"{value}");}
        assert_eq!(normalize_host(" MiHoMo.LocalHost. ")?, "mihomo.localhost");
        assert_eq!(doh_url("::1",9443)?,"https://[::1]:9443/dns-query");
        assert_eq!(party_hosts_override("dns.mihomo.test")?,"'dns.mihomo.test': 127.0.0.1");
        assert_eq!(party_hosts_override("mihomo.localhost")?,"");
        let d=tempfile::tempdir()?;
        let legacy=d.path().join("reg-chen/VPN-Mihomo-Generator/doh-ca");
        std::fs::create_dir_all(&legacy)?;
        assert_eq!(ca_directory_in(d.path()),legacy);
        let current=d.path().join("reg-chen/VPN-Network-Toolkit/doh-ca");
        std::fs::create_dir_all(&current)?;
        assert_eq!(ca_directory_in(d.path()),current);
        Ok(())
    }
}
