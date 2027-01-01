use anyhow::{ensure, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{fs, io::Write, net::Ipv4Addr, path::{Path, PathBuf}, time::Duration};

use crate::logging::Sink;
use super::super::wireguard::generate_keypair;
use super::WarpPort;

pub const API_URL: &str = "https://api.cloudflareclient.com/v0a737/reg";

#[derive(Deserialize)]
pub struct Registration {
    config: Config,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    account: Option<Account>,
}

#[derive(Deserialize)]
struct Config {
    peers: Vec<Peer>,
    interface: Interface,
}
#[derive(Deserialize)]
struct Peer {
    public_key: String,
    endpoint: Endpoint,
}
#[derive(Deserialize)]
struct Endpoint { host: String }
#[derive(Deserialize)]
struct Interface { addresses: Addresses }
#[derive(Deserialize)]
struct Addresses { v4: String }
#[derive(Deserialize)]
struct Account { ttl: Option<Value> }

pub fn register(public_key: &str, timeout: Duration) -> Result<Registration> {
    let client = super::network::direct_ipv4_client(timeout)
        .user_agent("curl/8.10.1")
        .build()?;
    let response = client.post(API_URL).json(&json!({
        "key": public_key,
        "install_id": "",
        "warp_enabled": true,
        "tos": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, false),
        "type": "Windows",
        "locale": "en_US"
    })).send().context("WARP API 連線失敗")?;
    let status = response.status();
    // Do not log the raw API body: it can contain account credentials.
    ensure!(status.is_success(), "WARP API HTTP {status}");
    response.json().map_err(|_| anyhow::anyhow!("WARP API 回傳格式不完整"))
}

pub fn split_endpoint(value: &str) -> Result<(&str, u16)> {
    let value = value.trim();
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        rest.rsplit_once("]:").context("Invalid WARP endpoint")?
    } else {
        value.rsplit_once(':').context("Invalid WARP endpoint")?
    };
    ensure!(!host.is_empty(), "Empty WARP endpoint");
    let port: u16 = port.parse().context("Invalid WARP port")?;
    ensure!(port != 0, "Invalid WARP port");
    Ok((host, port))
}

fn quote(value: &str) -> String {
    // JSON string quoting is valid for YAML double-quoted scalars.
    serde_json::to_string(value).expect("String serialization cannot fail")
}

pub fn build_provider_yaml(private_key: &str, registration: &Registration, port: WarpPort) -> Result<String> {
    let peer = registration.config.peers.first().context("Missing WARP peer")?;
    let (server, _) = split_endpoint(&peer.endpoint.host)?;
    let port = port.number();
    ensure!(!peer.public_key.is_empty(), "Missing WARP peer key");
    let ipv4 = registration.config.interface.addresses.v4.split('/').next().unwrap_or("").trim();
    let _: Ipv4Addr = ipv4.parse().context("Invalid WARP IPv4 address")?;
    let lines = [
        "# GENERATED FILE — Cloudflare WARP WireGuard provider payload for Mihomo.".into(),
        "# Contains a private key. Keep this file local; do not commit it.".into(),
        "proxies:".into(),
        "  - name: \"warp-01\"".into(),
        "    type: wireguard".into(),
        format!("    server: {}", quote(server)),
        format!("    port: {port}"),
        "    ip-version: ipv4".into(),
        "    refresh-server-ip-interval: 60".into(),
        format!("    ip: {}", quote(ipv4)),
        format!("    private-key: {}", quote(private_key)),
        format!("    public-key: {}", quote(&peer.public_key)),
        "    allowed-ips:".into(),
        "      - 0.0.0.0/0".into(),
        "    persistent-keepalive: 25".into(),
        "    udp: true".into(),
        "    mtu: 1280".into(),
        "".into(),
    ];
    Ok(lines.join("\n"))
}

pub fn generate(out_dir: &Path, timeout: Duration, port: WarpPort, sink: &mut impl Sink) -> Result<PathBuf> {
    generate_with(out_dir, timeout, port, sink, register)
}

fn generate_with(
    out_dir: &Path,
    timeout: Duration,
    port: WarpPort,
    sink: &mut impl Sink,
    registrar: impl FnOnce(&str, Duration) -> Result<Registration>,
) -> Result<PathBuf> {
    let providers = out_dir.join("providers");
    fs::create_dir_all(&providers)?;
    let target = providers.join("warp.yaml");
    sink.emit("[INFO] 產生 WARP WireGuard keypair...")?;
    let (private, public) = generate_keypair();
    sink.emit("[INFO] 向 Cloudflare WARP API 註冊 public key...")?;
    let registration = registrar(&public, timeout)?;
    let payload = build_provider_yaml(&private, &registration, port)?;
    sink.emit(&format!("[INFO] WARP WireGuard UDP port: {}",port.number()))?;
    // Unique same-directory temporary file: atomic replacement and RAII cleanup.
    let mut temporary = tempfile::NamedTempFile::new_in(&providers)?;
    temporary.write_all(payload.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary.persist(&target).map_err(|e| e.error)?;
    if let Some(id) = registration.id.as_deref().filter(|v| !v.is_empty()) {
        sink.emit(&format!("[INFO] WARP Device ID: {id}"))?;
    }
    if let Some(ttl) = registration.account.and_then(|a| a.ttl) {
        if !ttl.is_null() && ttl != json!(0) && ttl != json!("") && ttl != json!(false) {
            sink.emit(&format!("[INFO] WARP account TTL: {ttl}"))?;
        }
    }
    sink.emit(&format!("[WRITE] {}", target.display()))?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Silent;
    impl Sink for Silent {
        fn emit(&mut self, _: &str) -> Result<()> { Ok(()) }
    }
    fn sample() -> Registration {
        serde_json::from_value(json!({"config": {
            "peers": [{"public_key": "peer", "endpoint": {"host": "162.159.192.1:2408"}}],
            "interface": {"addresses": {"v4": "172.16.0.2/32", "v6": "2606:4700::1"}}
        }})).unwrap()
    }
    #[test]
    fn exact_provider_format() -> Result<()> {
        let expected = concat!(
            "# GENERATED FILE — Cloudflare WARP WireGuard provider payload for Mihomo.\n",
            "# Contains a private key. Keep this file local; do not commit it.\n",
            "proxies:\n  - name: \"warp-01\"\n    type: wireguard\n",
            "    server: \"162.159.192.1\"\n    port: 2408\n    ip-version: ipv4\n",
            "    refresh-server-ip-interval: 60\n    ip: \"172.16.0.2\"\n",
            "    private-key: \"test\"\n    public-key: \"peer\"\n",
            "    allowed-ips:\n      - 0.0.0.0/0\n    persistent-keepalive: 25\n",
            "    udp: true\n    mtu: 1280\n"
        );
        assert_eq!(build_provider_yaml("test", &sample(), WarpPort::default())?, expected);
        Ok(())
    }
    #[test]
    fn approved_port_changes_only_the_endpoint_port() -> Result<()> {
        let original=build_provider_yaml("test",&sample(),WarpPort::default())?;
        for number in super::super::PORTS {
            let port=WarpPort::try_from(number).map_err(anyhow::Error::msg)?;
            let yaml=build_provider_yaml("test",&sample(),port)?;
            assert_eq!(yaml,original.replace("    port: 2408
",&format!("    port: {number}
")));
            assert_eq!(yaml.matches("type: wireguard").count(),1);
        }
        assert!(WarpPort::try_from(53).is_err());
        Ok(())
    }
    #[test]
    fn endpoint_validation() -> Result<()> {
        assert_eq!(split_endpoint("[2606:4700::1]:2408")?, ("2606:4700::1", 2408));
        assert!(split_endpoint("bad").is_err());
        assert!(split_endpoint("host:65536").is_err());
        Ok(())
    }
    #[test]
    fn failed_registration_preserves_previous_provider() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("providers/warp.yaml");
        fs::create_dir_all(target.parent().unwrap())?;
        fs::write(&target, "previous")?;
        let result = generate_with(dir.path(), Duration::from_secs(15), WarpPort::default(), &mut Silent, |_, _| {
            anyhow::bail!("mock API failure")
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&target)?, "previous");
        assert_eq!(generate_with(dir.path(), Duration::from_secs(15), WarpPort::default(), &mut Silent, |_, _| Ok(sample()))?, target);
        assert!(fs::read_to_string(target)?.contains("    mtu: 1280"));
        Ok(())
    }
}
