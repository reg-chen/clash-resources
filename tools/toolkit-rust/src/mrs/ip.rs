use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{collections::HashSet, fmt, net::{IpAddr, Ipv4Addr, Ipv6Addr}};
use super::domain::{lines, utf8};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct V4Network {
    address: u32,
    prefix: u8,
}
impl V4Network {
    pub fn host(ip: Ipv4Addr) -> Self { Self { address: u32::from(ip), prefix: 32 } }
    pub fn parse(value: &str) -> Result<Self> {
        let (host, prefix) = value.split_once('/').context("Missing IPv4 prefix")?;
        let address = u32::from(host.parse::<Ipv4Addr>()?);
        // Python IPv4Network accepts a prefix length, netmask, or hostmask.
        let prefix: u8 = if prefix.contains('.') {
            let raw = u32::from(prefix.parse::<Ipv4Addr>()?);
            let mask = if raw == 0 || raw & 0x80000000 != 0 { raw } else { !raw };
            let bits = mask.leading_ones() as u8;
            ensure!(mask == Self::mask(bits), "Invalid IPv4 netmask");
            bits
        } else {
            ensure!(!prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()), "Invalid IPv4 prefix");
            prefix.parse()?
        };
        ensure!(prefix <= 32, "Invalid IPv4 prefix");
        ensure!(address & !Self::mask(prefix) == 0, "IPv4 host bits set");
        Ok(Self { address, prefix })
    }
    fn mask(prefix: u8) -> u32 { if prefix == 0 { 0 } else { u32::MAX << (32-prefix) } }
    fn contains(self, ip: u32) -> bool { ip & Self::mask(self.prefix) == self.address }
    fn last(self) -> u32 { self.address | !Self::mask(self.prefix) }
}
impl fmt::Display for V4Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.address), self.prefix)
    }
}

// Mirror Python 3.13+ IPv4 special-use address policy (multicast excluded
// separately). 192.0.0.9 and .10 are globally reachable exceptions.
const PRIVATE: &[(u32, u8)] = &[
    (0x00000000,8),(0x0a000000,8),(0x7f000000,8),(0xa9fe0000,16),
    (0xac100000,12),(0xc0000000,24),(0xc0000200,24),(0xc0a80000,16),
    (0xc6120000,15),(0xc6336400,24),(0xcb007100,24),(0xf0000000,4),
];
const SHARED: V4Network = V4Network { address: 0x64400000, prefix: 10 };

fn private(ip: u32) -> bool {
    ip != 0xc0000009 && ip != 0xc000000a && PRIVATE.iter().any(|&(address,prefix)| V4Network {address,prefix}.contains(ip))
}
fn multicast_reserved(ip: u32) -> bool { ip >= 0xe0000000 }
pub fn is_public_host(ip: Ipv4Addr) -> bool {
    let ip = u32::from(ip);
    !private(ip) && !SHARED.contains(ip) && !multicast_reserved(ip)
}

// Address families remain distinct, while the output provider is shared.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct V6Network { address: u128, prefix: u8 }
impl V6Network {
    fn mask(prefix: u8) -> u128 { if prefix==0 {0} else {u128::MAX << (128-prefix)} }
    fn parse(value:&str)->Result<Self>{
        let (host,prefix)=value.split_once('/').context("Missing IPv6 prefix")?;
        ensure!(!prefix.is_empty() && prefix.bytes().all(|b|b.is_ascii_digit()),"Invalid IPv6 prefix");
        let prefix:u8=prefix.parse()?;
        ensure!(prefix<=128,"Invalid IPv6 prefix");
        let address=u128::from(host.parse::<Ipv6Addr>()?);
        ensure!(address & !Self::mask(prefix)==0,"IPv6 host bits set");
        Ok(Self{address,prefix})
    }
    fn last(self)->u128{self.address | !Self::mask(self.prefix)}
    fn public(self)->bool{
        // Conservative global-unicast policy. Exclude the IANA special
        // block 2001::/23 even for its few globally reachable exceptions.
        if self.prefix<16 || self.address>>125!=1 || self.last()>>125!=1{return false;}
        ![("2001::",23),("2001:db8::",32),("2002::",16),("3ffe::",16),("3fff::",20)].into_iter().any(|(ip,prefix)|{
            let other=Self{address:u128::from(ip.parse::<Ipv6Addr>().expect("constant IPv6")),prefix};
            self.address<=other.last() && other.address<=self.last()
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum Family{V4(V4Network),V6(V6Network)}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Network(Family);
impl Network{
    pub fn host(ip:Ipv4Addr)->Self{Self(Family::V4(V4Network::host(ip)))}
    pub fn host_ip(ip:IpAddr)->Self{match ip{
        IpAddr::V4(ip)=>Self::host(ip),
        IpAddr::V6(ip)=>Self(Family::V6(V6Network{address:u128::from(ip),prefix:128})),
    }}
    pub fn parse(value:&str)->Result<Self>{
        if value.contains(':'){Ok(Self(Family::V6(V6Network::parse(value)?)))}
        else{Ok(Self(Family::V4(V4Network::parse(value)?)))}
    }
    pub fn is_ipv6(self)->bool{matches!(self.0,Family::V6(_))}
    fn public(self)->bool{match self.0{
        Family::V6(net)=>net.public(),
        Family::V4(net)=>{
            let first=net.address;let last=net.last();
            if net.prefix==32 {is_public_host(Ipv4Addr::from(first))} else {
                net.prefix>=8 && !PRIVATE.iter().any(|&(addr,prefix)|{
                    let reserved=V4Network{address:addr,prefix};
                    first<=reserved.last() && last>=reserved.address
                }) && !(first<=SHARED.last() && last>=SHARED.address) && !multicast_reserved(last)
            }
        }
    }}
    fn valid_drop(self)->bool{match self.0{
        Family::V6(net)=>net.public(),
        Family::V4(net)=>{
            let first=net.address;let last=net.last();
            let private_net=private(first) && private(last) && PRIVATE.iter().any(|&(address,prefix)|{
                let n=V4Network{address,prefix};n.contains(first) && n.contains(last)
            });
            net.prefix>=8 && !private_net && !(SHARED.contains(first) && SHARED.contains(last))
                && !multicast_reserved(first) && !multicast_reserved(last)
        }
    }}
}
impl fmt::Display for Network{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{match self.0{
        Family::V4(net)=>fmt::Display::fmt(&net,f),
        Family::V6(net)=>write!(f,"{}/{}",Ipv6Addr::from(net.address),net.prefix),
    }}
}
pub fn is_public_ip(ip:IpAddr)->bool{Network::host_ip(ip).public()}

pub struct Parsed {
    pub rules: HashSet<Network>,
    pub excluded: Vec<String>,
}

pub fn parse_hosts(raw: &[u8], feodo: bool) -> Result<Parsed> {
    let text = utf8(raw)?.replace("\r\n", "\n");
    let mut result = Parsed { rules: HashSet::new(), excluded: vec![] };
    let mut count = 0usize;
    for line in lines(&text) {
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') { continue; }
        let ip = value.parse::<IpAddr>().context("Invalid IP host entry")?;
        ensure!(!feodo || ip.is_ipv4(),"Unexpected non-IPv4 Feodo entry");
        count += 1;
        if is_public_ip(ip) { result.rules.insert(Network::host_ip(ip)); }
        else { result.excluded.push(ip.to_string()); }
    }
    if feodo {
        let footer = text.trim_end().rsplit('\n').next().unwrap_or("");
        let n = footer.strip_prefix("# END ").and_then(|v| v.strip_suffix(" entries")).and_then(|v| v.parse::<usize>().ok());
        ensure!(text.contains("abuse.ch Feodo Tracker Botnet C2 IP Blocklist") && n == Some(count), "Invalid or incomplete Feodo recommended feed");
    } else {
        ensure!(!result.rules.is_empty(), "No globally routable addresses in IP source");
    }
    Ok(result)
}

/// User-selected text/YAML IP feeds may contain hosts and CIDRs.
pub fn parse_networks(raw:&[u8],yaml:bool)->Result<Parsed> {
    let text=utf8(raw)?;
    let mut result=Parsed{rules:HashSet::new(),excluded:vec![]};
    let mut header=!yaml;
    for line in lines(text) {
        let line=line.trim();
        if line.is_empty() || line.starts_with('#') {continue;}
        if yaml && !header {
            ensure!(line=="payload:", "Invalid IP YAML payload");
            header=true;continue;
        }
        let line=if yaml {line.strip_prefix('-').context("Invalid IP YAML row")?.trim()} else {line};
        let line=line.trim_matches(|c|c=='\''||c=='"');
        let net=if line.contains('/') {Network::parse(line)?} else {Network::host_ip(line.parse()?)};
        if net.public() {result.rules.insert(net);} else {result.excluded.push(net.to_string());}
    }
    ensure!(header&&!result.rules.is_empty(),"No globally routable IP rules");
    Ok(result)
}
pub fn parse_spamhaus(raw: &[u8], ipv6: Option<bool>) -> Result<Parsed> {
    let text = utf8(raw)?.replace("\r\n", "\n");
    let rows: Vec<Value> = lines(&text).filter(|l| !l.trim().is_empty()).map(serde_json::from_str).collect::<std::result::Result<_, _>>()?;
    ensure!(rows.len() >= 2 && rows.iter().all(Value::is_object), "Invalid or empty Spamhaus DROP feed");
    let meta = rows.last().unwrap();
    let kind = meta.get("type").and_then(Value::as_str).unwrap_or("");
    ensure!(!kind.is_empty() && meta.get("cidr").is_none()
        && meta.get("timestamp").and_then(Value::as_f64).is_some_and(|v| v > 0.0)
        && meta.get("copyright").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
        && meta.get("records").map_or(true, |v| v.as_u64() == Some((rows.len()-1) as u64)),
        "Invalid or incomplete Spamhaus DROP metadata");
    let mut rules = HashSet::new();
    for row in &rows[..rows.len()-1] {
        ensure!(row.get("type").map_or(true, Value::is_null), "Invalid Spamhaus DROP network record");
        let network = Network::parse(row.get("cidr").and_then(Value::as_str).context("Missing CIDR")?)?;
        ensure!(ipv6.map_or(true,|v|v==network.is_ipv6()),"Unexpected Spamhaus DROP address family");
        ensure!(network.valid_drop(),"Non-global or overly broad Spamhaus DROP network");
        rules.insert(network);
    }
    Ok(Parsed { rules, excluded: vec![] })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_policy() -> Result<()> {
        for ip in ["0.1.2.3","10.0.0.1","100.64.0.1","127.0.0.1","169.254.1.2","172.16.0.1","192.0.0.8","192.0.2.1","192.168.0.1","198.18.0.1","198.51.100.1","203.0.113.1","224.0.0.1","240.0.0.1","255.255.255.255"] {
            assert!(!is_public_host(ip.parse()?), "{ip}");
        }
        for ip in ["1.1.1.1","8.8.8.8","192.0.0.9","192.0.0.10","100.128.0.1"] {
            assert!(is_public_host(ip.parse()?), "{ip}");
        }
        let p = parse_hosts(b"8.8.8.8\n8.8.8.8\n127.0.0.1\n", false)?;
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.excluded.len(), 1);
        assert!(parse_hosts(b"127.0.0.1\n", false).is_err());
        assert!(parse_hosts(b"# abuse.ch Feodo Tracker Botnet C2 IP Blocklist\n# END 0 entries\n", true)?.rules.is_empty());
        assert!(parse_hosts(b"# abuse.ch Feodo Tracker Botnet C2 IP Blocklist\n8.8.8.8\n# END 0 entries\n", true).is_err());
        Ok(())
    }
    #[test]
    fn dual_stack_policy()->Result<()>{
        let p=parse_networks(b"8.8.8.8\n2606:4700::1111\n2606:4700:0:0:0:0:0:1111/128\n2a00:1450::/32\n::1\nfc00::1\nfe80::1\nff02::1\n::ffff:8.8.8.8\n2001:db8::1\n3fff::/20\n2002::/16\n2000::/3\n",false)?;
        assert_eq!(p.rules.len(),3);
        assert_eq!(p.rules.iter().filter(|n|n.is_ipv6()).count(),2);
        assert_eq!(p.excluded.len(),9);
        assert!(Network::parse("2606:4700::1/32").is_err());
        assert!(Network::parse("2606:4700::/129").is_err());
        assert_eq!(parse_hosts(b"2606:4700::1111\n",false)?.rules.len(),1);
        let raw=br#"{"cidr":"2a00:1450::/32"}
{"type":"metadata","timestamp":1,"copyright":"test"}"#;
        assert!(parse_spamhaus(raw,Some(false)).is_err());
        assert_eq!(parse_spamhaus(raw,Some(true))?.rules.len(),1);
        Ok(())
    }
    #[test]
    fn drop_preserves_networks_and_rejects_bad_metadata() -> Result<()> {
        let raw = br#"{"cidr":"8.8.8.0/24"}
{"cidr":"1.2.0.0/16"}
{"type":"metadata","timestamp":1,"copyright":"test","records":2}"#;
        let p = parse_spamhaus(raw,Some(false))?;
        let mut rules: Vec<_> = p.rules.into_iter().collect();
        rules.sort_unstable();
        assert_eq!(rules.iter().map(ToString::to_string).collect::<Vec<_>>(), vec!["1.2.0.0/16","8.8.8.0/24"]);
        for cidr in ["10.0.0.0/8","100.64.0.0/10","8.0.0.0/7","8.8.8.1/24","224.0.0.0/8"] {
            let raw = format!("{{\"cidr\":\"{cidr}\"}}\n{{\"type\":\"metadata\",\"timestamp\":1,\"copyright\":\"test\"}}");
            assert!(parse_spamhaus(raw.as_bytes(),Some(false)).is_err(), "{cidr}");
        }
        assert!(parse_spamhaus(br#"{"cidr":"8.8.8.0/24"}"#,Some(false)).is_err());
        assert!(Network::parse("8.8.8.0/255.255.255.0")?.to_string() == "8.8.8.0/24");
        Ok(())
    }
}
