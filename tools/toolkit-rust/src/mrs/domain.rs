use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::{collections::HashSet, net::IpAddr};
use super::ip::{is_public_host, Network};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format { Text, Yaml }

#[derive(Debug, PartialEq, Eq)]
pub struct Skipped {
    pub row: usize,
    pub reason: &'static str,
}

#[derive(Default)]
pub struct Parsed {
    pub rules: HashSet<String>,
    pub skipped: Vec<Skipped>,
}

pub(crate) fn utf8(raw: &[u8]) -> Result<&str> {
    Ok(std::str::from_utf8(raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw))?)
}

// Python str.splitlines also handles these separators. Do not accept an
// embedded control character as part of a domain token.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'])
}

pub(crate) fn normalized(raw: &str) -> Result<String> {
    let value = raw.trim().trim_end_matches('.').to_lowercase();
    ensure!(!value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c < ' ' || ",;/\\#<>?=&@:%|()[]".contains(c)), "Invalid domain token");
    Ok(value)
}

fn rule(line: &str) -> Result<String> {
    if line.contains(',') {
        let mut parts = line.split(',');
        let kind = parts.next().unwrap().trim().to_uppercase();
        let value = parts.next().context("Missing domain")?;
        match kind.as_str() {
            "DOMAIN" => normalized(value),
            "DOMAIN-SUFFIX" => Ok(format!("+.{}", normalized(value)?)),
            _ => bail!("Unsupported domain rule"),
        }
    } else if line.starts_with("+.") || line.starts_with("*.") {
        Ok(format!("{}{}", &line[..2], normalized(&line[2..])?))
    } else {
        normalized(line)
    }
}

pub fn parse(raw: &[u8], format: Format, allow_empty: bool, audit_invalid: bool) -> Result<Parsed> {
    let mut result = Parsed::default();
    // Preserve CRLF as one line for diagnostic row numbering.
    let text = utf8(raw)?.replace("\r\n", "\n");
    for (i, original) in lines(&text).enumerate() {
        let mut line = original.trim();
        if line.is_empty() || ["#", "//", ";", "!"].iter().any(|p| line.starts_with(p)) { continue; }
        if format == Format::Yaml {
            if line == "payload:" { continue; }
            line = line.strip_prefix("- ").with_context(|| format!("Unrecognized YAML rule at line {}", i + 1))?.trim();
        }
        line = line.trim_matches(['\'', '"']).trim();
        match rule(line) {
            Ok(value) => { result.rules.insert(value); }
            Err(_) if format == Format::Text && audit_invalid => {
                result.skipped.push(Skipped { row: i+1, reason: if original.contains('/') { "URL/path entry" } else { "non-domain token" } });
            }
            Err(e) => return Err(e.context(format!("line {}", i+1))),
        }
    }
    ensure!(allow_empty || !result.rules.is_empty(), "Empty parsed domain rules");
    Ok(result)
}

fn hostname(value: &str, allow: bool) -> bool {
    !value.is_empty() && value.len() <= 253 && (allow || value.contains('.'))
        && value.split('.').all(|label| !label.is_empty() && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len()-1].is_ascii_alphanumeric()
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        && !value.rsplit('.').next().unwrap_or("").bytes().all(|b| b.is_ascii_digit())
}

enum Entry { Domain(String), Ip(IpAddr) }

fn classify(raw: &str, allow: bool) -> Result<Entry> {
    let token = raw.trim().trim_end_matches('.').to_lowercase();
    if let Ok(ip) = token.parse::<IpAddr>() { return Ok(Entry::Ip(ip)); }
    let value = normalized(&token)?;
    // Never widen Unicode block entries. Transitional IDNA is only used
    // for exceptions; reject ambiguous exception syntax rather than ignore it.
    let value = if allow && !value.is_ascii() {
        idna::Config::default().transitional_processing(true).to_ascii(&value)
            .map_err(|_| anyhow::anyhow!("Invalid IDNA exception"))?
    } else { value };
    ensure!(hostname(&value, allow), "Not a plain DNS hostname");
    Ok(Entry::Domain(value))
}

fn entries<'a>(config: &'a Value, a: &str, b: &str) -> Result<&'a Vec<Value>> {
    let values = match (config.get(a), config.get(b)) {
        (Some(v), None) | (None, Some(v)) => v,
        _ => bail!("Expected exactly one MetaMask field: {a}/{b}"),
    };
    let array = values.as_array().context("Invalid MetaMask array")?;
    ensure!(array.iter().all(Value::is_string), "Invalid MetaMask array item");
    Ok(array)
}

pub struct Mixed {
    pub domains: HashSet<String>,
    pub ipv4: HashSet<Network>,
    pub excluded: Vec<String>,
    pub skipped: Vec<Skipped>,
}

pub fn parse_metamask(raw: &[u8]) -> Result<Mixed> {
    let config: Value = serde_json::from_str(utf8(raw)?)?;
    ensure!(config.is_object(), "Invalid MetaMask config object");
    let block = entries(&config, "blacklist", "blocklist")?;
    let mut allowed_domains = HashSet::new();
    let mut allowed_ips = HashSet::new();
    for value in entries(&config, "whitelist", "allowlist")? {
        match classify(value.as_str().unwrap(), true)? {
            Entry::Domain(d) => { allowed_domains.insert(d); }
            Entry::Ip(ip) => { allowed_ips.insert(ip); }
        }
    }
    let mut result = Mixed { domains: HashSet::new(), ipv4: HashSet::new(), excluded: vec![], skipped: vec![] };
    for (i, value) in block.iter().enumerate() {
        match classify(value.as_str().unwrap(), false) {
            Ok(Entry::Ip(IpAddr::V4(ip))) => {
                if allowed_ips.contains(&IpAddr::V4(ip)) || !is_public_host(ip) {
                    result.excluded.push(ip.to_string());
                } else { result.ipv4.insert(Network::host(ip)); }
            }
            Ok(Entry::Ip(IpAddr::V6(_))) => result.skipped.push(Skipped { row: i+1, reason: "IPv6 outside IPv4 provider scope" }),
            Ok(Entry::Domain(d)) => {
                let excepted = allowed_domains.contains(&d)
                    || d.match_indices('.').any(|(i, _)| allowed_domains.contains(&d[i+1..]));
                if !excepted { result.domains.insert(d); }
            }
            Err(_) => result.skipped.push(Skipped { row: i+1, reason: "non-domain/IP token" }),
        }
    }
    ensure!(!result.domains.is_empty() || !result.ipv4.is_empty(), "Empty MetaMask explicit blocklist");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_domain_semantics() -> Result<()> {
        let data = b"payload:\n - 'exact.example.com'\n - '+.suffix.example.com'\n - DOMAIN-SUFFIX,other.example.com\n - DOMAIN,API.EXAMPLE.ORG.\n";
        assert_eq!(parse(data, Format::Yaml, false, false)?.rules, ["exact.example.com","+.suffix.example.com","+.other.example.com","api.example.org"].into_iter().map(str::to_owned).collect());
        assert!(parse(b"payload:\n - DOMAIN-KEYWORD,ad", Format::Yaml, false, true).is_err());
        let result = parse(b"\xef\xbb\xbf_sip._tcp.example.com\r\n101.0.81.153\r\nhttp://example.com/path?token=1\r\n*.other.net\n", Format::Text, false, true)?;
        assert_eq!(result.rules.len(), 3);
        assert!(result.rules.contains("101.0.81.153"));
        assert_eq!(result.skipped, vec![Skipped { row: 3, reason: "URL/path entry" }]);
        assert!(parse(b"# none", Format::Text, true, false)?.rules.is_empty());
        assert!(parse(b"# none", Format::Text, false, false).is_err());
        Ok(())
    }
    #[test]
    fn metamask_exceptions_are_source_local_and_suffix_aware() -> Result<()> {
        let raw = br#"{"blocklist":["bad.example","a.safe.example","safe.example","8.8.8.8","1.1.1.1","127.0.0.1","2001:db8::1","https://example.com","x.xn--bcher-kva.example"],"allowlist":["safe.example","8.8.8.8","b\u00fccher.example"],"fuzzylist":["ignored.example"]}"#;
        let parsed = parse_metamask(raw)?;
        assert_eq!(parsed.domains, ["bad.example".to_owned()].into_iter().collect());
        assert_eq!(parsed.ipv4, [Network::host("1.1.1.1".parse()?)].into_iter().collect());
        assert_eq!(parsed.excluded.len(), 2);
        assert_eq!(parsed.skipped.len(), 2);
        assert!(parse_metamask(br#"{"blocklist":["bad.example"],"allowlist":["*.example"]}"#).is_err());
        Ok(())
    }
}
