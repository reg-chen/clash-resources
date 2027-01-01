//! Local loopback DoH certificate management. Trust installation is explicit.
mod certificates;
#[cfg(windows)]
mod trust;
pub use certificates::{generate_certificates,CertificateFiles};
use anyhow::{ensure,Context,Result};
use std::{net::IpAddr,path::{Path,PathBuf}};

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
#[cfg(test)]
fn ca_directory_in(local:&Path)->PathBuf{
    crate::paths::toolkit_root(local).join("doh-ca")
}
pub fn ca_directory()->Result<PathBuf>{
    Ok(crate::paths::local_root()?.join("doh-ca"))
}
pub fn trust_ca_for_current_user(root:&Path)->Result<String>{
    // Only trust the public certificate matching the toolkit's validated CA.
    let expected=ca_directory()?.join("root-ca.crt");
    let der=certificates::verify_trust_candidate(root,&expected)?;
    #[cfg(not(windows))]
    {
        let _=der;
        anyhow::bail!("Windows 憑證存放區僅支援 Windows")
    }
    #[cfg(windows)]
    {
        trust::install_current_user(&der)?;
        Ok("CA 已加入 CurrentUser Root".into())
    }
}
pub fn mihomo_yaml(files:&CertificateFiles,port:u16)->Result<String>{
    ensure!(port!=0,"Invalid DoH port");
    let quote=|p:&Path|->Result<String>{Ok(serde_json::to_string(p.to_str().context("Invalid certificate path")?)?)};
    Ok(format!("external-controller-tls: 127.0.0.1:{port}\nexternal-doh-server: /dns-query\ntls:\n  certificate: {}\n  private-key: {}\n",quote(&files.server_certificate)?,quote(&files.server_private_key)?))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn controller_port_drives_both_yaml_and_url()->Result<()>{
        use serde_json::{json,Map,Value};
        let files=CertificateFiles{
            ca_certificate:"root-ca.crt".into(),
            server_certificate:"mihomo-localhost.crt".into(),
            server_private_key:"mihomo-localhost.key".into(),
            renewed:false,
        };
        for (profile,port) in [
            (Map::new(),19443),
            (serde_json::from_value(json!({"controller_url":"https://localhost:9443"}))?,9443),
            (serde_json::from_value(json!({"controller_url":"https://[::1]:28443"}))?,28443),
            (serde_json::from_value(json!({"controller_url":"https://localhost"}))?,443),
        ]{
            let profile:Map<String,Value>=profile;
            let configured=crate::controller::configured_port(&profile)?;
            assert_eq!(configured,port);
            assert_eq!(doh_url("mihomo.localhost",configured)?,format!("https://mihomo.localhost:{port}/dns-query"));
            assert!(mihomo_yaml(&files,configured)?.starts_with(&format!("external-controller-tls: 127.0.0.1:{port}\n")));
        }
        let malformed:Map<String,Value>=serde_json::from_value(json!({"controller_url":"https://localhost:0"}))?;
        assert!(crate::controller::configured_port(&malformed).is_err());
        assert!(mihomo_yaml(&files,0).is_err());
        Ok(())
    }
    #[test]
    fn host_and_current_directory()->Result<()>{
        for value in ["https://dns.test","dns.test:9443","*.test","abc/def","8.8.8.8",""]{assert!(normalize_host(value).is_err(),"{value}");}
        assert_eq!(normalize_host(" MiHoMo.LocalHost. ")?, "mihomo.localhost");
        assert_eq!(doh_url("::1",9443)?,"https://[::1]:9443/dns-query");
        assert_eq!(party_hosts_override("dns.mihomo.test")?,"'dns.mihomo.test': 127.0.0.1");
        assert_eq!(party_hosts_override("mihomo.localhost")?,"");
        let d=tempfile::tempdir()?;
        let current=d.path().join("reg-chen/VPN-Network-Toolkit/doh-ca");
        assert_eq!(ca_directory_in(d.path()),current);
        let legacy=d.path().join("reg-chen/VPN-Mihomo-Generator/doh-ca");
        std::fs::create_dir_all(&legacy)?;
        assert_eq!(ca_directory_in(d.path()),current);
        assert!(!current.exists());
        Ok(())
    }
}
