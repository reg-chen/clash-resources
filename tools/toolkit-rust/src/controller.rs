//! Shared Controller transport: validated TLS, no proxy, no redirects, pinned loopback DNS.
use anyhow::{ensure, Context, Result};
use reqwest::{blocking::{Client, Response}, header::{HeaderValue, ACCEPT, AUTHORIZATION}, Method};
use serde_json::{Map, Value};
use std::{fs, io::Read, net::{IpAddr, SocketAddr, ToSocketAddrs}, path::PathBuf, time::Duration};
use url::{Host, Url};
use crate::{credentials, logging::Sink};

pub const DEFAULT_URL: &str = "https://127.0.0.1:19443";
const URL_ERROR: &str = "Controller URL 必須是有效的 HTTPS 位址";
const MAX_RESPONSE: u64 = 2 * 1024 * 1024;

pub fn normalize_url(value: &str) -> Result<String> {
    let value = value.trim();
    ensure!(!value.chars().any(|c| c <= ' ' || c == '\u{7f}' || c == '\\' || c == '?' || c == '#'), "{URL_ERROR}");
    let authority_path = value.split_once("://").context(URL_ERROR)?.1;
    let authority = authority_path.split('/').next().unwrap_or("");
    ensure!(!authority.is_empty() && !authority.contains('@') && !authority.ends_with(':'), "{URL_ERROR}");
    ensure!(authority_path == authority || authority_path.strip_suffix('/') == Some(authority), "{URL_ERROR}");
    let url = Url::parse(value).context(URL_ERROR)?;
    ensure!(url.scheme() == "https" && url.path() == "/" && url.username().is_empty() && url.password().is_none(), "{URL_ERROR}");
    let host = match url.host().context(URL_ERROR)? {
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => format!("[{ip}]"),
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.');
            ensure!(domain.len() <= 253 && domain.split('.').all(|label| !label.is_empty() && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len()-1].is_ascii_alphanumeric()
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')), "{URL_ERROR}");
            domain.to_ascii_lowercase()
        }
    };
    let port = url.port_or_known_default().context(URL_ERROR)?;
    ensure!(port != 0, "{URL_ERROR}");
    Ok(format!("https://{host}:{port}"))
}

fn configured_endpoint(profile: &Map<String, Value>) -> Result<Url> {
    let value = profile.get("controller_url").map(|v| v.as_str().context(URL_ERROR)).transpose()?.unwrap_or(DEFAULT_URL);
    Ok(Url::parse(&normalize_url(value)?)?)
}

// DoH shares the exact same HTTPS listener as Controller requests.
pub fn configured_port(profile: &Map<String, Value>) -> Result<u16> {
    configured_endpoint(profile)?.port_or_known_default().context(URL_ERROR)
}

fn validate_addresses(addresses: &[SocketAddr]) -> Result<()> {
    ensure!(!addresses.is_empty() && addresses.iter().all(|a| a.ip().is_loopback()), "主機名稱解析結果不是純 loopback");
    Ok(())
}

fn ca_path() -> Option<PathBuf> {
    let ca = crate::doh::ca_directory().ok()?.join("root-ca.crt");
    ca.is_file().then_some(ca)
}

struct Transport {
    client: Client,
    endpoint: Url,
    secret: zeroize::Zeroizing<String>,
}

impl Transport {
    fn new(profile: &Map<String, Value>) -> Result<Self> {
        let endpoint = configured_endpoint(profile)?;
        let host = endpoint.host().context(URL_ERROR)?;
        let port = endpoint.port_or_known_default().context(URL_ERROR)?;
        let addresses = match host {
            Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
            Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
            Host::Domain(domain) => (domain, port).to_socket_addrs().context("Controller 主機名稱解析失敗")?.collect(),
        };
        validate_addresses(&addresses)?;
        let mut builder = Client::builder().no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .https_only(true);
        if let Host::Domain(domain) = host {
            // Retain the hostname for TLS/SNI; never resolve it again during connect.
            builder = builder.resolve_to_addrs(domain, &addresses);
        }
        if let Some(path) = ca_path() {
            let pem = fs::read(path).context("Controller CA 讀取失敗")?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem).context("Controller CA 格式錯誤")?);
        }
        let client = builder.build().context("Controller TLS 設定失敗")?;
        let encrypted = profile.get("controller_secret_dpapi").map(|v| v.as_str().context("Invalid DPAPI profile")).transpose()?.unwrap_or("");
        let secret = credentials::unprotect_secret(encrypted)?;
        Ok(Self { client, endpoint, secret })
    }

    fn request(&self, method: Method, kind: Kind, name: Option<&str>) -> Result<Response> {
        let mut url = self.endpoint.clone();
        {
            let mut path = url.path_segments_mut().map_err(|_| anyhow::anyhow!("Invalid Controller URL"))?;
            path.clear().push("providers").push(kind.segment());
            if let Some(name) = name { path.push(name); }
        }
        let mut request = self.client.request(method, url).header(ACCEPT, "application/json");
        if !self.secret.is_empty() {
            let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.secret.as_str()))
                .map_err(|_| anyhow::anyhow!("Invalid Controller Secret"))?;
            auth.set_sensitive(true);
            request = request.header(AUTHORIZATION, auth);
        }
        let response = request.send().map_err(|e| {
            let reason = if e.is_timeout() { "Controller 連線或回應逾時" }
                else if e.is_connect() { "Controller TCP/TLS 連線失敗" }
                else { "Controller HTTP 通訊失敗" };
            anyhow::anyhow!("{reason}")
        })?;
        ensure!(response.remote_addr().is_some_and(|a| a.ip().is_loopback()), "Controller 實際對端不是 loopback");
        let status = response.status();
        if !status.is_success() {
            let hint = match status.as_u16() {
                401 => "API Secret 驗證失敗",
                403 => "API 拒絕存取",
                404 => "API 路徑或 Provider 不存在",
                503 => "無法重新載入 Provider",
                _ => "Controller HTTP 錯誤",
            };
            anyhow::bail!("HTTP {}: {hint}", status.as_u16());
        }
        Ok(response)
    }
}

#[derive(Clone, Copy)]
pub enum Kind { Rules, Proxies }
impl Kind {
    fn segment(self) -> &'static str { match self { Self::Rules => "rules", Self::Proxies => "proxies" } }
}

trait Api {
    fn active(&self, kind: Kind) -> Result<Map<String, Value>>;
    fn update(&self, kind: Kind, name: &str) -> Result<()>;
}
impl Api for Transport {
    fn active(&self, kind: Kind) -> Result<Map<String, Value>> {
        let response = self.request(Method::GET, kind, None)?;
        let mut bytes = Vec::new();
        response.take(MAX_RESPONSE + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_RESPONSE, "Controller 回應過大");
        let value: Value = serde_json::from_slice(&bytes).context("Controller 回應不是有效 JSON")?;
        Ok(value.get("providers").and_then(Value::as_object).context("Controller providers 格式錯誤")?.clone())
    }
    fn update(&self, kind: Kind, name: &str) -> Result<()> {
        self.request(Method::PUT, kind, Some(name))?;
        Ok(())
    }
}

pub fn refresh(profile: &Map<String, Value>, kind: Kind, names: &[&str], enabled: bool, sink: &mut impl Sink) -> Vec<String> {
    if !enabled || names.is_empty() { return Vec::new(); }
    match Transport::new(profile) {
        Ok(api) => refresh_with(&api, kind, names, sink),
        Err(e) => {
            let _ = sink.emit(&format!("Controller 設定: {e}"));
            names.iter().map(|s| (*s).to_owned()).collect()
        }
    }
}

fn refresh_with(api: &impl Api, kind: Kind, names: &[&str], sink: &mut impl Sink) -> Vec<String> {
    let active = match api.active(kind) {
        Ok(active) => active,
        Err(e) => {
            let _ = sink.emit(&format!("GET /providers/{}: {e}", kind.segment()));
            return names.iter().map(|s| (*s).to_owned()).collect();
        }
    };
    let mut pending = Vec::new();
    for &name in names {
        let vehicle = active.get(name).and_then(|v| v.get("vehicleType")).and_then(Value::as_str);
        if vehicle != Some("File") {
            let actual = match vehicle { Some(v @ ("HTTP" | "Inline" | "Compatible")) => v, _ => "不存在或未知" };
            let _ = sink.emit(&format!("{name}: 核心 Provider 類型為 {actual}，需要 File"));
            pending.push(name.to_owned());
            continue;
        }
        match api.update(kind, name) {
            Ok(()) => { let _ = sink.emit(&format!("Controller {name}: updated")); }
            Err(e) => {
                let _ = sink.emit(&format!("{name} PUT: {e}"));
                pending.push(name.to_owned());
            }
        }
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[test]
    fn url_and_loopback_validation() -> Result<()> {
        for (input, expected) in [
            ("https://127.0.0.1:19443/", DEFAULT_URL),
            ("https://[::1]:9443", "https://[::1]:9443"),
            ("https://DoH.Example:9443", "https://doh.example:9443"),
            ("https://controller.example", "https://controller.example:443"),
            ("https://192.168.1.20:9443", "https://192.168.1.20:9443"),
        ] { assert_eq!(normalize_url(input)?, expected); }
        for input in ["http://localhost", "https://localhost:0", "https://localhost:","https://host#",
            "https://localhost/a/..", "https://localhost?x=1", "https://@localhost", "https://*.example", "https://bad host"] {
            assert!(normalize_url(input).is_err(), "{input}");
        }
        let local = "127.0.0.1:9443".parse()?;
        let remote = "192.168.1.20:9443".parse()?;
        assert!(validate_addresses(&[local]).is_ok());
        assert!(validate_addresses(&[local, remote]).is_err());
        assert!(validate_addresses(&[]).is_err());
        Ok(())
    }
    struct Mock { active: RefCell<Map<String, Value>>, calls: RefCell<Vec<String>>, fail: bool }
    impl Api for Mock {
        fn active(&self, kind: Kind) -> Result<Map<String, Value>> {
            self.calls.borrow_mut().push(format!("GET {}", kind.segment()));
            Ok(self.active.borrow().clone())
        }
        fn update(&self, _: Kind, name: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("PUT {name}"));
            ensure!(!self.fail || name != "b", "HTTP 503");
            Ok(())
        }
    }
    struct Log(Vec<String>);
    impl Sink for Log {
        fn emit(&mut self, msg: &str) -> Result<()> { self.0.push(msg.into()); Ok(()) }
    }
    #[test]
    fn refresh_reidentifies_file_providers() {
        let api = Mock {
            active: RefCell::new(serde_json::from_value(serde_json::json!({"a":{"vehicleType":"File"},"b":{"vehicleType":"HTTP"}})).unwrap()),
            calls: RefCell::new(Vec::new()), fail: true
        };
        let mut log = Log(vec![]);
        assert_eq!(refresh_with(&api, Kind::Rules, &["a","b"], &mut log), vec!["b"]);
        assert_eq!(*api.calls.borrow(), vec!["GET rules", "PUT a"]);
        api.calls.borrow_mut().clear();
        api.active.borrow_mut().insert("b".into(), serde_json::json!({"vehicleType":"File"}));
        assert_eq!(refresh_with(&api, Kind::Proxies, &["a","b"], &mut log), vec!["b"]);
        assert_eq!(*api.calls.borrow(), vec!["GET proxies","PUT a","PUT b"]);
        assert!(refresh(&Map::new(), Kind::Rules, &["a"], false, &mut log).is_empty());
    }
}
