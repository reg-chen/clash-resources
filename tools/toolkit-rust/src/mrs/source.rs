//! Exact registered source policy; private local builds never pin GitHub branches.
use anyhow::{bail, ensure, Context, Result};
use reqwest::{blocking::{Client, RequestBuilder}, header::{CACHE_CONTROL, RETRY_AFTER}, StatusCode};
use serde_json::{Map, Value};
use std::{collections::HashSet, fs, io::{Read, Write}, path::Path, time::{Duration, SystemTime}};
use crate::logging::Sink;
use super::ip;

pub const FEODO: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
pub const SPAMHAUS: &str = "https://www.spamhaus.org/drop/drop_v4.json";
pub const SPAMHAUS_V6: &str = "https://www.spamhaus.org/drop/drop_v6.json";
pub const FROGEYE: &str = "https://hostfiles.frogeye.fr/firstparty-trackers.txt";
#[cfg(test)]
const DAY: Duration = Duration::from_secs(86400);
const LIMIT: u64 = 256 * 1024 * 1024;
const MANIFEST_LIMIT: usize = 64 * 1024;
const MANIFEST_PARTS: usize = 256;

#[derive(Clone, Debug)]
pub struct Source {
    pub entry: Map<String, Value>,
}
impl Source {
    fn string(&self, key: &str) -> &str { self.entry.get(key).and_then(Value::as_str).unwrap_or("") }
    pub fn name(&self) -> &str { self.string("name") }
    pub fn url(&self) -> &str { self.string("source") }
    /// Registered raw TXT manifests contain relative sibling filenames, not rules.
    pub fn multipart(&self) -> bool {
        !self.custom() && !self.live() && self.format()=="text" && self.url().ends_with(".manifest.txt")
    }
    /// Recognize the old single-file URL for a feed moved into a same-named
    /// directory. Only used to migrate an exact registered source identity.
    pub fn legacy_url(&self) -> Option<String> {
        if !self.multipart(){return None;}
        let (directory,file)=self.url().rsplit_once('/')?;
        let stem=file.strip_suffix(".manifest.txt")?;
        let (parent,dirname)=directory.rsplit_once('/')?;
        (dirname==stem).then(||format!("{parent}/{stem}.txt"))
    }
    pub fn matches_archived_url(&self,url:&str)->bool {
        self.url()==url || self.legacy_url().as_deref()==Some(url)
    }
    pub fn format(&self) -> &str { self.string("format") }
    pub fn behavior(&self) -> &str { self.string("behavior") }
    pub fn live(&self) -> bool { self.string("source_type") == "live" }
    pub fn local_only(&self) -> bool { self.string("distribution") == "local" }
    pub fn custom(&self) -> bool { self.string("source_type") == "custom" }
    pub fn auth_mode(&self) -> &str { self.string("auth_mode") }
    pub fn cache_hours(&self) -> u64 {
        self.entry.get("cache_hours").and_then(Value::as_u64).unwrap_or(if self.spamhaus_ipv6().is_some() {24} else {0})
    }
    pub fn metadata_url(&self) -> String {
        if self.custom() { format!("local-source:{}", self.name()) } else { self.url().into() }
    }
    pub fn metadata_entry(&self) -> Map<String,Value> {
        let mut entry=self.entry.clone();
        entry.remove("auth_dpapi"); entry.remove("auth_mode"); entry.remove("cache_hours");
        entry.insert("source".into(),Value::String(self.metadata_url()));
        entry
    }
    pub fn spamhaus_ipv6(&self)->Option<bool>{match self.url(){SPAMHAUS=>Some(false),SPAMHAUS_V6=>Some(true),_=>None}}
    pub fn category(&self) -> &str { self.name().split('-').next().unwrap_or("") }

    pub fn validate(&self, public: bool) -> Result<()> {
        let name = self.name();
        ensure!(name.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())), "Unsafe MRS source name");
        ensure!(super::merge::CATEGORIES.contains(&self.category()), "Unknown MRS category");
        let dist = self.entry.get("distribution").map(|v| v.as_str()).unwrap_or(Some("public"));
        ensure!(matches!(dist, Some("public" | "local")), "Unknown source distribution");
        ensure!(!public || !self.local_only(), "Local-only source cannot be published: {name}");
        ensure!(!self.entry.contains_key("target"), "Local build does not publish standalone sources");
        if let Some(hours)=self.entry.get("cache_hours") {
            ensure!(!public && hours.as_u64().is_some_and(|n|n<=8760), "Invalid local cache hours");
        }
        if self.entry.contains_key("auth_mode") || self.entry.contains_key("auth_dpapi") {
            ensure!(!public && self.custom() && self.local_only() && self.spamhaus_ipv6().is_none(), "Authentication requires a private custom source");
            ensure!(matches!(self.auth_mode(),"basic"|"bearer"|"header"|"query"|"url"), "Unknown source authentication mode");
            ensure!(self.entry.get("auth_dpapi").map_or(true,|v|v.as_str().is_some_and(|s|!s.is_empty() && s.len()<=65536)), "Invalid protected source credential");
        }
        if self.string("source_type") == "custom" {
            ensure!(!public, "Custom local source cannot be published");
            ensure!(name.len() <= 100 && !super::merge::CATEGORIES.iter().any(|c| name == format!("{c}-custom")), "Reserved or oversized source name");
            let url = reqwest::Url::parse(self.url()).context("Invalid source URL")?;
            ensure!(url.scheme() == "https" && url.host_str().is_some() && url.username().is_empty()
                && url.password().is_none() && url.fragment().is_none() && self.url().len() <= 4096
                && !self.url().chars().any(char::is_whitespace), "Source requires HTTPS without embedded credentials or fragment");
            ensure!(self.auth_mode().is_empty() || url.query().is_none(), "Authenticated endpoint must not contain a plaintext query");
            ensure!(self.auth_mode()!="url" || url.path()=="/", "Private URL definition must retain only the HTTPS origin");
            ensure!(matches!((self.format(),self.behavior()),
                ("text" | "yaml" | "mrs", "") | ("text" | "yaml" | "mrs" | "jsonl", "ipcidr") | ("json", "domain-ipcidr")), "Unsupported source format/behavior");
            ensure!(self.behavior().is_empty() || self.category() == "security", "IP and mixed rules belong to security");
            if self.spamhaus_ipv6().is_some() { ensure!(self.format()=="jsonl" && self.behavior()=="ipcidr", "Invalid Spamhaus feed type"); }
            if self.url()==FEODO { ensure!(self.format()=="text" && self.behavior()=="ipcidr", "Invalid Feodo feed type"); }
            if self.url()==FROGEYE { ensure!(self.format()=="text" && self.behavior().is_empty(), "Invalid Frogeye feed type"); }
            return Ok(());
        }
        if self.live() {
            let expected = match self.url() {
                FEODO => ("security-ip-feodo","text","ipcidr",false),
                SPAMHAUS => ("security-ip-spamhaus","jsonl","ipcidr",true),
                SPAMHAUS_V6 => ("security-ip-spamhaus-v6","jsonl","ipcidr",true),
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
        // Registry-only legal metadata must not enter editable local source definitions.
        entry.remove("license");
        entry.remove("license_text");
        let source = Source { entry };
        source.validate(false)?;
        ensure!(seen.insert(source.name().to_owned()), "Duplicate source name");
        sources.push(source);
    }
    Ok(sources)
}

/// A single editable catalog in the local profile. Legacy name arrays are migrated
/// without changing their enabled selection. Public Action catalog is unchanged.
pub fn default_definitions() -> Result<Vec<Map<String,Value>>> {
    Ok(catalog()?.into_iter().map(|s| {
        let enabled=!s.local_only();
        let mut entry=s.entry;
        entry.insert("enabled".into(),Value::Bool(enabled));
        entry
    }).collect())
}
pub fn profile_definitions(value:&Value)->Result<Vec<Map<String,Value>>> {
    let rows=value.as_array().context("Invalid source list")?;
    ensure!(rows.len() <= 512, "Too many sources");
    if !rows.is_empty() && rows.iter().all(Value::is_string) {
        let ids:HashSet<_>=rows.iter().filter_map(Value::as_str).collect();
        let mut definitions=default_definitions()?;
        ensure!(ids.len()==rows.len() && ids.iter().all(|id|definitions.iter().any(|s|s["name"].as_str()==Some(*id))), "Unknown or duplicate legacy source");
        for s in &mut definitions {
            let enabled=s["name"].as_str().is_some_and(|n|ids.contains(n));
            s.insert("enabled".into(),Value::Bool(enabled));
        }
        return Ok(definitions);
    }
    let registered=catalog()?;
    let mut seen=HashSet::new();
    let mut definitions=Vec::new();
    for row in rows {
        let mut entry=row.as_object().context("Invalid source definition")?.clone();
        ensure!(entry.keys().all(|k|matches!(k.as_str(),"name"|"source"|"format"|"behavior"|"source_type"|"distribution"|"enabled"|"cache_hours"|"auth_mode"|"auth_dpapi")), "Unknown source field");
        ensure!(entry.get("enabled").and_then(Value::as_bool).is_some(), "Missing source enabled flag");
        for key in ["name","source","format"] {
            ensure!(entry.get(key).and_then(Value::as_str).is_some(), "Missing source field: {key}");
        }
        for key in ["behavior","source_type","distribution","auth_mode","auth_dpapi"] {
            ensure!(entry.get(key).map_or(true,Value::is_string), "Invalid source field: {key}");
        }
        let enabled=entry.remove("enabled").unwrap();
        // Existing editable profiles retain the old URL. Migrate only an exact
        // built-in identity; never change custom endpoints or user selections.
        let mut source=Source{entry};
        if !source.custom() {
            if let Some(current)=registered.iter().find(|s|s.name()==source.name() && s.format()==source.format()
                && s.behavior()==source.behavior() && s.legacy_url().as_deref()==Some(source.url())) {
                source.entry.insert("source".into(),Value::String(current.url().into()));
            }
        }
        source.validate(false)?;
        ensure!(source.name().len()<=100 && !super::merge::CATEGORIES.iter().any(|c|source.name()==format!("{c}-custom")), "Reserved or oversized source name");
        ensure!(seen.insert(source.name().to_owned()), "Duplicate source name");
        let mut entry=source.entry;
        entry.insert("enabled".into(),enabled);
        definitions.push(entry);
    }
    Ok(definitions)
}
pub fn select_profile(value:&Value)->Result<Vec<Source>> {
    let selected=profile_definitions(value)?.into_iter().filter_map(|mut entry| {
        (entry.remove("enabled")==Some(Value::Bool(true))).then_some(Source{entry})
    }).collect::<Vec<_>>();
    validate_selection(&selected)?;
    Ok(selected)
}
fn validate_selection(selected:&[Source])->Result<()> {
    for s in selected { ensure!(s.auth_mode().is_empty() || s.entry.contains_key("auth_dpapi"), "Missing authentication for {}",s.name()); }
    for category in super::merge::CATEGORIES {
        ensure!(selected.iter().any(|s| s.category() == category && s.behavior() != "ipcidr"), "至少選擇一個 {category} 網域來源。");
    }
    ensure!(selected.iter().any(|s| matches!(s.behavior(),"ipcidr" | "domain-ipcidr")), "至少選擇一個 IP 來源。");
    Ok(())
}
pub fn select(ids: &[String]) -> Result<Vec<Source>> {
    let requested: HashSet<_> = ids.iter().map(String::as_str).collect();
    let selected: Vec<_> = catalog()?.into_iter().filter(|s| requested.contains(s.name())).collect();
    ensure!(selected.len() == requested.len(), "Unknown source selection; update toolkit");
    validate_selection(&selected)?;
    Ok(selected)
}

/// Preserve the HTTP status without exposing a private URL or credentials.
#[derive(Debug)]
pub struct UpstreamHttpStatus {
    name: String,
    status: StatusCode,
}
impl UpstreamHttpStatus {
    pub fn new(name: &str, status: StatusCode) -> Self {
        Self { name: name.into(), status }
    }
    pub fn is_not_found(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.downcast_ref::<Self>()
            .is_some_and(|e| e.status == StatusCode::NOT_FOUND))
    }
}
impl std::fmt::Display for UpstreamHttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: upstream HTTP {}", self.name, self.status)
    }
}
impl std::error::Error for UpstreamHttpStatus {}

pub trait Fetcher {
    fn fetch(&self, source: &Source, attempts: u32, sink: &mut dyn Sink) -> Result<Vec<u8>>;
}

/// Resolve the manifest before reading any part. Only simple TXT sibling
/// filenames are allowed; duplicate entries are ignored in first-seen order.
fn manifest_parts(raw:&[u8])->Result<Vec<&str>> {
    ensure!(raw.len()<=MANIFEST_LIMIT,"Oversized source manifest");
    let text=std::str::from_utf8(raw)?.trim_start_matches('\u{feff}');
    let mut seen=HashSet::new();
    let mut parts=Vec::new();
    for line in text.lines().map(str::trim).filter(|s|!s.is_empty()) {
        ensure!(line.len()<=255 && line.ends_with(".txt") && !line.ends_with(".manifest.txt")
            && !line.starts_with('.') && line.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)),
            "Unsafe manifest part");
        if seen.insert(line) {
            ensure!(parts.len()<MANIFEST_PARTS,"Too many manifest parts");
            parts.push(line);
        }
    }
    ensure!(!parts.is_empty(),"Empty source manifest");
    Ok(parts)
}

/// One logical input/snapshot for both single-file and multipart feeds.
/// Public callers supply a commit-pinned URL, so every part uses that SHA.
pub fn fetch_payload(source:&Source,fetcher:&impl Fetcher,attempts:u32,sink:&mut dyn Sink)->Result<Vec<u8>>{
    source.validate(false)?;
    let raw=fetcher.fetch(source,attempts,sink)?;
    if !source.multipart(){return Ok(raw);}
    let parts=manifest_parts(&raw)?;
    let (directory,_)=source.url().rsplit_once('/').context("Invalid manifest URL")?;
    let mut combined=Vec::new();
    for filename in parts {
        let mut part=source.clone();
        part.entry.insert("source".into(),Value::String(format!("{directory}/{filename}")));
        let bytes=fetcher.fetch(&part,attempts,sink).with_context(||format!("{}: manifest part {filename}",source.name()))?;
        ensure!(!bytes.is_empty(),"Empty manifest part");
        let separator=if !combined.is_empty() && !combined.ends_with(b"\n"){1}else{0};
        ensure!(combined.len().saturating_add(separator).saturating_add(bytes.len())<=LIMIT as usize,"Oversized combined source");
        if separator!=0{combined.push(b'\n');}
        combined.extend_from_slice(&bytes);
    }
    Ok(combined)
}

pub type AuthRequest = fn(&Source,&Client)->Result<RequestBuilder>;
pub struct HttpFetcher { public:Client, private:Option<(Client,AuthRequest)> }
impl HttpFetcher {
    fn client()->reqwest::blocking::ClientBuilder {
        Client::builder().https_only(true).timeout(Duration::from_secs(90))
            .user_agent("clash-resources-mrs-builder/1.0")
    }
    pub fn new()->Result<Self>{Ok(Self{public:Self::client().build()?,private:None})}
    pub fn with_auth(auth:AuthRequest)->Result<Self>{
        Ok(Self{public:Self::client().build()?,private:Some((Self::client().redirect(reqwest::redirect::Policy::none()).build()?,auth))})
    }
    fn request(&self,source:&Source)->Result<RequestBuilder>{
        if source.auth_mode().is_empty(){
            ensure!(!source.custom() || reqwest::Url::parse(source.url()).ok().is_some_and(|u|u.query().is_none()),"Private source URL must be protected: {}",source.name());
            return Ok(self.public.get(source.url()));
        }
        let (client,auth)=self.private.as_ref().context("Authentication is only available in the local toolkit")?;
        auth(source,client)
    }
}
impl Fetcher for HttpFetcher {
    fn fetch(&self, source: &Source, attempts: u32, sink: &mut dyn Sink) -> Result<Vec<u8>> {
        source.validate(false)?;
        ensure!(attempts > 0, "No download attempts");
        let limit=if source.multipart(){MANIFEST_LIMIT as u64}else{LIMIT};
        for attempt in 1..=attempts {
            let response = self.request(source)?.header(CACHE_CONTROL, "no-cache").send();
            let retry = match response {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        let mut raw = Vec::new();
                        match response.take(limit + 1).read_to_end(&mut raw) {
                            Ok(_) => {
                                ensure!((10..=limit).contains(&(raw.len() as u64)), "Empty, suspicious or oversized source: {}", source.name());
                                return Ok(raw);
                            }
                            Err(_) => true,
                        }
                    } else {
                        let transient = matches!(status, StatusCode::REQUEST_TIMEOUT | StatusCode::INTERNAL_SERVER_ERROR | StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT)
                            && !response.headers().contains_key(RETRY_AFTER)
                            && response.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) != Some("0");
                        if !transient { return Err(UpstreamHttpStatus::new(source.name(),status).into()); }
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
    if source.spamhaus_ipv6().is_none() { return fetch_payload(source,fetcher,3,sink); }
    spamhaus(source, cache, fetcher, sink, SystemTime::now())
}

fn spamhaus(source: &Source, cache: &Path, fetcher: &impl Fetcher, sink: &mut dyn Sink, now: SystemTime) -> Result<Vec<u8>> {
    fs::create_dir_all(cache)?;
    let ipv6=source.spamhaus_ipv6().context("Not a Spamhaus DROP source")?;
    let interval=Duration::from_secs(source.cache_hours()*3600);
    let family=if ipv6{"v6"}else{"v4"};
    let target=cache.join(format!("spamhaus-drop-{family}.jsonl"));
    let attempt=cache.join(format!("spamhaus-drop-{family}.attempt"));
    if interval.is_zero(){
        remove_cache_file(&target,sink)?;
        remove_cache_file(&attempt,sink)?;
        let raw=fetcher.fetch(source,1,sink)?;
        ip::parse_spamhaus(&raw,Some(ipv6))?;
        return Ok(raw);
    }
    let mut stale = None;
    if target.is_file() {
        match fs::read(&target).ok().and_then(|raw| ip::parse_spamhaus(&raw,Some(ipv6)).ok().map(|_| raw)) {
            Some(raw) => {
                let a = age(&target, now)?;
                if a < interval { sink.emit(&format!("{}: cache hit ({:.1}h)",source.name(),a.as_secs_f64()/3600.0))?; return Ok(raw); }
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
    if attempt.is_file() && age(&attempt, now)? < interval {
        return fallback("download already attempted within configured interval", stale, sink);
    }
    atomic_write(&attempt, b"")?;
    match fetcher.fetch(source, 1, sink).and_then(|raw| { ip::parse_spamhaus(&raw,Some(ipv6))?; Ok(raw) }) {
        Ok(raw) => { atomic_write(&target, &raw)?; Ok(raw) }
        Err(_) => fallback("download or validation failed", stale, sink),
    }
}

/// Ordinary source caches are accepted only after a verified build. One slot per
/// source name; a changed URL, format or protected credential invalidates it.
pub struct CacheWrite { data:std::path::PathBuf, meta:std::path::PathBuf, identity:String }
impl CacheWrite {
    pub fn persist(&self,raw:&[u8])->Result<()> {
        ensure!((10..=LIMIT).contains(&(raw.len() as u64)),"Invalid cached source size");
        atomic_write(&self.data,raw)?;
        atomic_write(&self.meta,format!("{}\n{}\n",self.identity,super::provenance::digest(raw)).as_bytes())
    }
}
fn remove_cache_file(path:&Path,sink:&mut dyn Sink)->Result<()>{
    if let Err(e)=fs::remove_file(path){
        if e.kind()!=std::io::ErrorKind::NotFound{
            sink.emit("WARNING: obsolete source cache could not be removed")?;
        }
    }
    Ok(())
}
/// Bound the private cache to current configured names, retaining disabled sources.
pub fn prune_caches(cache:&Path,definitions:&Value,sink:&mut dyn Sink)->Result<()>{
    let mut keep=HashSet::new();
    for entry in profile_definitions(definitions)?{
        let s=Source{entry};
        if s.cache_hours()>0 && s.spamhaus_ipv6().is_none(){keep.insert(s.name().to_owned());}
    }
    let folder=cache.join("source-feeds");
    let files=match fs::read_dir(folder){
        Ok(v)=>v,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),
        Err(e)=>return Err(e.into()),
    };
    for file in files{
        let file=file?;
        let name=file.file_name();
        let Some(name)=name.to_str() else{continue;};
        let Some((source,ext))=name.rsplit_once('.') else{continue;};
        if matches!(ext,"data"|"meta"|"attempt") && !keep.contains(source) && file.file_type()?.is_file(){
            remove_cache_file(&file.path(),sink)?;
        }
    }
    Ok(())
}
pub fn fetch_prepared(source:&Source,cache:&Path,fetcher:&impl Fetcher,sink:&mut dyn Sink)->Result<(Vec<u8>,Option<CacheWrite>)>{
    source.validate(false)?;
    if source.spamhaus_ipv6().is_some() || source.cache_hours()==0 {
        return Ok((fetch_source(source,cache,fetcher,sink)?,None));
    }
    let directory=cache.join("source-feeds");
    fs::create_dir_all(&directory)?;
    let mut identity=source.entry.clone();identity.remove("cache_hours");
    let identity=super::provenance::digest(&serde_json::to_vec(&identity)?);
    let data=directory.join(format!("{}.data",source.name()));
    let meta=directory.join(format!("{}.meta",source.name()));
    let attempt=directory.join(format!("{}.attempt",source.name()));
    let now=SystemTime::now();
    let interval=Duration::from_secs(source.cache_hours()*3600);
    // Invalidate old bytes immediately if an endpoint/credential changed.
    if fs::read_to_string(&meta).ok().and_then(|v|v.lines().next().map(str::to_owned)).is_some_and(|v|v!=identity){
        remove_cache_file(&data,sink)?;remove_cache_file(&meta,sink)?;
    }
    let cached=(||->Result<(Vec<u8>,Duration)>{
        let metadata=fs::read_to_string(&meta)?;
        let mut lines=metadata.lines();
        ensure!(lines.next()==Some(identity.as_str()),"Cache identity changed");
        ensure!(data.metadata()?.len()<=LIMIT,"Cached feed too large");
        let bytes=fs::read(&data)?;
        ensure!(bytes.len()>=10 && lines.next()==Some(super::provenance::digest(&bytes).as_str()),"Cache hash mismatch");
        Ok((bytes,age(&data,now)?))
    })().ok();
    if cached.as_ref().is_some_and(|(_,a)|*a<interval){
        let (raw,a)=cached.unwrap();
        sink.emit(&format!("{}: cache hit ({:.1}h / {}h)",source.name(),a.as_secs_f64()/3600.0,source.cache_hours()))?;
        return Ok((raw,None));
    }
    let fallback=|cached:Option<(Vec<u8>,Duration)>,sink:&mut dyn Sink|->Result<(Vec<u8>,Option<CacheWrite>)>{
        if let Some((raw,a))=cached{
            sink.emit(&format!("WARNING: {}: using stale validated cache ({:.1}h)",source.name(),a.as_secs_f64()/3600.0))?;
            Ok((raw,None))
        }else{bail!("{}: no validated cache; download interval or upstream failure",source.name())}
    };
    if fs::read_to_string(&attempt).ok().as_deref()==Some(identity.as_str()) && age(&attempt,now)?<interval {
        return fallback(cached,sink);
    }
    atomic_write(&attempt,identity.as_bytes())?;
    match fetch_payload(source,fetcher,1,sink) {
        Ok(raw)=>Ok((raw,Some(CacheWrite{data,meta,identity}))),
        Err(e)=>{sink.emit(&format!("WARNING: {}: {}",source.name(),e))?;fallback(cached,sink)}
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
    const RAW_V6:&[u8]=b"{\"cidr\":\"2a00:1450::/32\"}\n{\"type\":\"metadata\",\"timestamp\":1,\"copyright\":\"test\"}\n";
    impl Fetcher for Mock {
        fn fetch(&self, source: &Source, attempts: u32, _: &mut dyn Sink) -> Result<Vec<u8>> {
            self.calls.set(self.calls.get()+1);
            assert_eq!(attempts,1);
            if self.fail { bail!("mock failure"); }
            Ok(if source.spamhaus_ipv6()==Some(true){RAW_V6.to_vec()}else{RAW.to_vec()})
        }
    }
    #[test]
    fn multipart_manifest_validation_and_join()->Result<()> {
        use std::cell::RefCell;
        struct Parts { calls:RefCell<Vec<String>>, missing:bool }
        impl Fetcher for Parts {
            fn fetch(&self,s:&Source,_:u32,_:&mut dyn Sink)->Result<Vec<u8>>{
                self.calls.borrow_mut().push(s.url().into());
                let name=s.url().rsplit('/').next().unwrap();
                match name {
                    "feed.manifest.txt"=>Ok(b"feed1.txt\r\nfeed1.txt\nfeed2.txt\n".to_vec()),
                    "feed1.txt"=>Ok(b"one.example".to_vec()),
                    "feed2.txt" if !self.missing=>Ok(b"two.example\n".to_vec()),
                    _=>bail!("missing part"),
                }
            }
        }
        let url="https://raw.githubusercontent.com/a/b/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/feed/feed.manifest.txt";
        let s=Source{entry:serde_json::json!({"name":"security-test","source":url,"format":"text"}).as_object().unwrap().clone()};
        let fetcher=Parts{calls:RefCell::new(Vec::new()),missing:false};
        assert_eq!(fetch_payload(&s,&fetcher,3,&mut Log)?.as_slice(),b"one.example\ntwo.example\n");
        let calls=fetcher.calls.borrow();
        assert_eq!(calls.len(),3);
        assert!(calls[1].ends_with("/feed/feed1.txt") && calls[2].ends_with("/feed/feed2.txt"));
        assert!(calls.iter().all(|u|u.contains("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")));
        assert!(fetch_payload(&s,&Parts{calls:RefCell::new(Vec::new()),missing:true},3,&mut Log).is_err());
        for bad in ["","../bad.txt","https://evil.example/a.txt","dir/a.txt","a%2ftxt.txt","a.manifest.txt","a.txt?x","a\\b.txt"] {
            assert!(manifest_parts(bad.as_bytes()).is_err(),"{bad}");
        }
        assert!(manifest_parts(&vec![b'a';MANIFEST_LIMIT+1]).is_err());
        let mut custom=s.clone();custom.entry.insert("source_type".into(),serde_json::json!("custom"));
        assert!(!custom.multipart());
        assert!(manifest_parts((0..=MANIFEST_PARTS).map(|i|format!("{i}.txt\n")).collect::<String>().as_bytes()).is_err());
        Ok(())
    }
    #[test]
    fn migrate_only_registered_legacy_manifest_source()->Result<()> {
        let mut defs=default_definitions()?;
        let row=defs.iter_mut().find(|s|s["name"]=="security-phishing").unwrap();
        let current=row["source"].clone();
        row.insert("source".into(),serde_json::json!("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"));
        row.insert("enabled".into(),Value::Bool(false));
        row.insert("cache_hours".into(),serde_json::json!(2));
        let migrated=profile_definitions(&serde_json::json!(defs))?;
        let row=migrated.iter().find(|s|s["name"]=="security-phishing").unwrap();
        assert_eq!(row["source"],current);
        assert_eq!(row["enabled"],false);
        assert_eq!(row["cache_hours"],2);
        Ok(())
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
    fn editable_catalog_and_legacy_migration()->Result<()> {
        let legacy=serde_json::json!(["security-threat","security-ip-hagezi","privacy-native-apple","ads-popup"]);
        let mut defs=profile_definitions(&legacy)?;
        assert_eq!(select_profile(&serde_json::json!(defs))?.len(),4);
        defs.retain(|x|x["name"]!="ads-popup");
        defs.push(serde_json::from_value(serde_json::json!({"name":"ads-own","source":"https://example.org/list.txt","format":"text","source_type":"custom","enabled":true}))?);
        let value=serde_json::json!(defs);
        assert_eq!(select_profile(&value)?.len(),4);
        let mut bad=defs.last().unwrap().clone();
        bad.insert("source".into(),serde_json::json!("file:///etc/passwd"));
        assert!(profile_definitions(&serde_json::json!([bad])).is_err());
        assert!(profile_definitions(&serde_json::json!([defs.last(),defs.last()])).is_err());
        assert!(profile_definitions(&serde_json::json!([]))?.is_empty());
        assert!(select_profile(&serde_json::json!([])).is_err());
        Ok(())
    }
    #[test]
    fn drop_families_have_independent_caches()->Result<()>{
        let sources=catalog()?;
        let v4=sources.iter().find(|s|s.url()==SPAMHAUS).unwrap();
        let v6=sources.iter().find(|s|s.url()==SPAMHAUS_V6).unwrap();
        let dir=tempfile::tempdir()?;
        let ok=Mock{calls:Cell::new(0),fail:false};
        for _ in 0..2{
            assert_eq!(fetch_source(v4,dir.path(),&ok,&mut Log)?,RAW);
            assert_eq!(fetch_source(v6,dir.path(),&ok,&mut Log)?,RAW_V6);
        }
        assert_eq!(ok.calls.get(),2);
        assert!(v6.local_only() && v6.validate(true).is_err());
        Ok(())
    }
    #[test]
    fn configurable_cache_and_verified_write()->Result<()>{
        let dir=tempfile::tempdir()?;
        let mut s=Source{entry:serde_json::json!({"name":"security-test","source":"https://example.org/feed","format":"text","source_type":"custom","cache_hours":2}).as_object().unwrap().clone()};
        let mock=Mock{calls:Cell::new(0),fail:false};
        let (raw,pending)=fetch_prepared(&s,dir.path(),&mock,&mut Log)?;
        assert!(pending.is_some());
        assert!(fetch_prepared(&s,dir.path(),&mock,&mut Log).is_err());
        pending.unwrap().persist(&raw)?;
        assert!(fetch_prepared(&s,dir.path(),&mock,&mut Log)?.1.is_none());
        assert_eq!(mock.calls.get(),1);
        s.entry.insert("source".into(),serde_json::json!("https://example.org/other"));
        assert!(fetch_prepared(&s,dir.path(),&mock,&mut Log)?.1.is_some());
        assert_eq!(mock.calls.get(),2);
        assert!(s.validate(true).is_err());
        let mut drop=catalog()?.into_iter().find(|s|s.url()==SPAMHAUS).unwrap();
        assert_eq!(drop.cache_hours(),24);
        drop.entry.insert("cache_hours".into(),serde_json::json!(0));
        assert_eq!(drop.cache_hours(),0);
        fetch_source(&drop,dir.path(),&mock,&mut Log)?;
        fetch_source(&drop,dir.path(),&mock,&mut Log)?;
        assert_eq!(mock.calls.get(),4);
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
