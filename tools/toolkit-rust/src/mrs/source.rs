//! Exact registered source policy; private local builds never pin GitHub branches.
use anyhow::{bail, ensure, Context, Result};
use reqwest::{blocking::Client, header::{CACHE_CONTROL, RETRY_AFTER}, StatusCode};
use serde_json::{Map, Value};
use std::{collections::HashSet, fs, io::{Read, Write}, path::Path, time::{Duration, SystemTime}};
use crate::logging::Sink;
use super::ip;

pub const FEODO: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
pub const SPAMHAUS: &str = "https://www.spamhaus.org/drop/drop_v4.json";
pub const FROGEYE: &str = "https://hostfiles.frogeye.fr/firstparty-trackers.txt";
const DAY: Duration = Duration::from_secs(86400);
const LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Source {
    pub entry: Map<String, Value>,
}
impl Source {
    fn string(&self, key: &str) -> &str { self.entry.get(key).and_then(Value::as_str).unwrap_or("") }
    pub fn name(&self) -> &str { self.string("name") }
    pub fn url(&self) -> &str { self.string("source") }
    pub fn format(&self) -> &str { self.string("format") }
    pub fn behavior(&self) -> &str { self.string("behavior") }
    pub fn live(&self) -> bool { self.string("source_type") == "live" }
    pub fn local_only(&self) -> bool { self.string("distribution") == "local" }
    pub fn category(&self) -> &str { self.name().split('-').next().unwrap_or("") }

    pub fn validate(&self, public: bool) -> Result<()> {
        let name = self.name();
        ensure!(name.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())), "Unsafe MRS source name");
        ensure!(super::merge::CATEGORIES.contains(&self.category()), "Unknown MRS category");
        let dist = self.entry.get("distribution").map(|v| v.as_str()).unwrap_or(Some("public"));
        ensure!(matches!(dist, Some("public" | "local")), "Unknown source distribution");
        ensure!(!public || !self.local_only(), "Local-only source cannot be published: {name}");
        ensure!(!self.entry.contains_key("target"), "Local build does not publish standalone sources");
        if self.live() {
            let expected = match self.url() {
                FEODO => ("security-ip-feodo","text","ipcidr",false),
                SPAMHAUS => ("security-ip-spamhaus","jsonl","ipcidr",true),
                FROGEYE => ("privacy-cname-frogeye","text","",true),
                _ => bail!("Unsupported live source: {name}"),
            };
            ensure!((name,self.format(),self.behavior(),self.local_only()) == expected, "Invalid live source metadata: {name}");
        } else {
            ensure!(self.string("source_type").is_empty(), "Unsupported source type");
            let url = self.url();
            let raw = url.strip_prefix("https://raw.githubusercontent.com/").context("Unsupported MRS source")?;
            ensure!(!raw.contains(['?', '#', '\\']) && !raw.chars().any(char::is_whitespace), "Unsafe MRS source");
            let parts: Vec<_> = raw.splitn(4, '/').collect();
            ensure!(parts.len() == 4 && parts.iter().all(|p| !p.is_empty()), "Invalid Raw URL");
            ensure!(parts[..3].iter().all(|p| *p != "." && *p != ".." && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))), "Unsafe Raw URL");
            ensure!(!parts[3].split('/').any(|p| p == ".." || p == "." || p.contains('%')), "Unsafe Raw path");
            match (self.format(), self.behavior()) {
                ("text" | "yaml", "") | ("text", "ipcidr") => {},
                ("json", "domain-ipcidr") if name == "security-metamask" => {},
                _ => bail!("Unsupported local MRS source format/behavior: {name}"),
            }
        }
        Ok(())
    }
}

pub fn catalog() -> Result<Vec<Source>> {
    let entries: Vec<Map<String, Value>> = serde_json::from_str(include_str!("../../../third-party-mrs-sources.json"))?;
    let mut seen = HashSet::new();
    let mut sources = Vec::new();
    for mut entry in entries {
        entry.remove("target"); // desktop publishes only the four combined providers
        let source = Source { entry };
        source.validate(false)?;
        ensure!(seen.insert(source.name().to_owned()), "Duplicate source name");
        sources.push(source);
    }
    Ok(sources)
}

pub fn select(ids: &[String]) -> Result<Vec<Source>> {
    let requested: HashSet<_> = ids.iter().map(String::as_str).collect();
    let selected: Vec<_> = catalog()?.into_iter().filter(|s| requested.contains(s.name())).collect();
    ensure!(selected.len() == requested.len(), "Unknown source selection; update toolkit");
    for category in super::merge::CATEGORIES {
        ensure!(selected.iter().any(|s| s.category() == category && s.behavior() != "ipcidr"), "至少選擇一個 {category} 網域來源。");
    }
    ensure!(selected.iter().any(|s| matches!(s.behavior(),"ipcidr" | "domain-ipcidr")), "至少選擇一個 IPv4 來源。");
    Ok(selected)
}

pub trait Fetcher {
    fn fetch(&self, source: &Source, attempts: u32, sink: &mut dyn Sink) -> Result<Vec<u8>>;
}

pub struct HttpFetcher(Client);
impl HttpFetcher {
    pub fn new() -> Result<Self> {
        Ok(Self(Client::builder().https_only(true).timeout(Duration::from_secs(90))
            .user_agent("clash-resources-mrs-builder/1.0").build()?))
    }
}
impl Fetcher for HttpFetcher {
    fn fetch(&self, source: &Source, attempts: u32, sink: &mut dyn Sink) -> Result<Vec<u8>> {
        source.validate(false)?;
        ensure!(attempts > 0, "No download attempts");
        for attempt in 1..=attempts {
            let response = self.0.get(source.url()).header(CACHE_CONTROL, "no-cache").send();
            let retry = match response {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        let mut raw = Vec::new();
                        match response.take(LIMIT + 1).read_to_end(&mut raw) {
                            Ok(_) => {
                                ensure!((10..=LIMIT).contains(&(raw.len() as u64)), "Empty, suspicious or oversized source: {}", source.name());
                                return Ok(raw);
                            }
                            Err(_) => true,
                        }
                    } else {
                        let transient = matches!(status, StatusCode::REQUEST_TIMEOUT | StatusCode::INTERNAL_SERVER_ERROR | StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT)
                            && !response.headers().contains_key(RETRY_AFTER)
                            && response.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) != Some("0");
                        if !transient { bail!("{}: upstream HTTP {status}", source.name()); }
                        true
                    }
                }
                // Fail closed on connect/TLS errors (reqwest groups them together).
                Err(e) if e.is_timeout() || e.is_body() => true,
                Err(_) => bail!("{}: upstream transport/TLS failure", source.name()),
            };
            if !retry || attempt == attempts {
                bail!("{}: upstream download failed ({attempt}/{attempts})", source.name());
            }
            sink.emit(&format!("{}: transient failure ({attempt}/{attempts})", source.name()))?;
            std::thread::sleep(Duration::from_secs(2u64.pow(attempt.min(6))));
        }
        unreachable!()
    }
}

fn age(path: &Path, now: SystemTime) -> Result<Duration> {
    Ok(now.duration_since(fs::metadata(path)?.modified()?).unwrap_or_default())
}

pub fn atomic_write(path: &Path, raw: &[u8]) -> Result<()> {
    let parent = path.parent().context("Missing parent directory")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(raw)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Caller must hold the shared Local MRS build lock before invoking this.
pub fn fetch_source(source: &Source, cache: &Path, fetcher: &impl Fetcher, sink: &mut dyn Sink) -> Result<Vec<u8>> {
    source.validate(false)?;
    if source.url() != SPAMHAUS { return fetcher.fetch(source, 3, sink); }
    spamhaus(source, cache, fetcher, sink, SystemTime::now())
}

fn spamhaus(source: &Source, cache: &Path, fetcher: &impl Fetcher, sink: &mut dyn Sink, now: SystemTime) -> Result<Vec<u8>> {
    fs::create_dir_all(cache)?;
    let target = cache.join("spamhaus-drop-v4.jsonl");
    let attempt = cache.join("spamhaus-drop-v4.attempt");
    let mut stale = None;
    if target.is_file() {
        match fs::read(&target).ok().and_then(|raw| ip::parse_spamhaus(&raw).ok().map(|_| raw)) {
            Some(raw) => {
                let a = age(&target, now)?;
                if a < DAY { return Ok(raw); }
                stale = Some((raw,a));
            }
            None => sink.emit("WARNING: Spamhaus cached feed is invalid; not using it.")?,
        }
    }
    let fallback = |reason: &str, stale: Option<(Vec<u8>,Duration)>, sink: &mut dyn Sink| -> Result<Vec<u8>> {
        if let Some((raw,a)) = stale {
            sink.emit(&format!("WARNING: Spamhaus DROP stale cache ({:.1}h): {reason}", a.as_secs_f64()/3600.0))?;
            Ok(raw)
        } else { bail!("Spamhaus DROP unavailable: {reason}; no valid cached feed"); }
    };
    if attempt.is_file() && age(&attempt, now)? < DAY {
        return fallback("download already attempted within 24 hours", stale, sink);
    }
    atomic_write(&attempt, b"")?;
    match fetcher.fetch(source, 1, sink).and_then(|raw| { ip::parse_spamhaus(&raw)?; Ok(raw) }) {
        Ok(raw) => { atomic_write(&target, &raw)?; Ok(raw) }
        Err(_) => fallback("download or validation failed", stale, sink),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Log;
    impl Sink for Log { fn emit(&mut self, _: &str) -> Result<()> { Ok(()) } }
    struct Mock { calls: Cell<usize>, fail: bool }
    const RAW: &[u8] = b"{\"cidr\":\"8.8.8.0/24\"}\n{\"type\":\"metadata\",\"timestamp\":1,\"copyright\":\"test\"}\n";
    impl Fetcher for Mock {
        fn fetch(&self, _: &Source, attempts: u32, _: &mut dyn Sink) -> Result<Vec<u8>> {
            self.calls.set(self.calls.get()+1);
            assert_eq!(attempts,1);
            if self.fail { bail!("mock failure"); }
            Ok(RAW.to_vec())
        }
    }
    #[test]
    fn catalog_and_local_policy() -> Result<()> {
        let sources = catalog()?;
        assert!(sources.iter().all(|s| !s.entry.contains_key("target")));
        assert!(sources.iter().filter(|s| s.local_only()).all(|s| s.validate(true).is_err()));
        let ids = sources.iter().map(|s| s.name().to_owned()).collect::<Vec<_>>();
        assert_eq!(select(&ids)?.len(),sources.len());
        assert!(select(&["unknown".into()]).is_err());
        let mut bad = sources[0].clone();
        bad.entry.insert("source".into(),Value::String("https://raw.githubusercontent.com.evil/a/b/c/d".into()));
        assert!(bad.validate(false).is_err());
        Ok(())
    }
    #[test]
    fn daily_limit_even_after_failure() -> Result<()> {
        let source = catalog()?.into_iter().find(|s| s.url()==SPAMHAUS).unwrap();
        let dir = tempfile::tempdir()?;
        let ok = Mock { calls: Cell::new(0), fail:false };
        assert_eq!(fetch_source(&source,dir.path(),&ok,&mut Log)?,RAW);
        assert_eq!(fetch_source(&source,dir.path(),&ok,&mut Log)?,RAW);
        assert_eq!(ok.calls.get(),1);
        let fail = Mock { calls: Cell::new(0), fail:true };
        let later = SystemTime::now()+DAY+Duration::from_secs(1);
        assert_eq!(spamhaus(&source,dir.path(),&fail,&mut Log,later)?,RAW);
        assert_eq!(fail.calls.get(),1);
        // A failed first fetch must not be retried until the next day.
        let empty = tempfile::tempdir()?;
        assert!(fetch_source(&source,empty.path(),&fail,&mut Log).is_err());
        assert!(fetch_source(&source,empty.path(),&fail,&mut Log).is_err());
        assert_eq!(fail.calls.get(),2);
        Ok(())
    }
}
