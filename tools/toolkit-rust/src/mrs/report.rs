//! Lexical domain-key and exact CIDR intersections, never effective coverage.
use std::collections::{BTreeMap, HashMap, HashSet};
use super::ip::Network;

pub type DomainSets = BTreeMap<String,HashSet<String>>;
pub type IpSets = BTreeMap<String,HashSet<Network>>;

pub fn keys(raw:&[u8])->HashSet<String>{
    let mut result=HashSet::new();
    let raw=raw.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(raw);
    let text=String::from_utf8_lossy(raw);
    for original in text.lines(){
        let mut line=original.trim();
        if line.is_empty() || line=="payload:" || ["#","!","//",";"].iter().any(|p|line.starts_with(p)){continue;}
        if let Some(v)=line.strip_prefix("- "){line=v.trim();}
        line=line.trim_matches([' ','\'','"','\t','\r']);
        if let Some((before,_))=line.split_once('#'){line=before.trim();}
        if line.starts_with("DOMAIN,") || line.starts_with("DOMAIN-SUFFIX,"){
            line=line.split(',').nth(1).unwrap_or("").trim();
        }else if line.to_ascii_uppercase().starts_with("DOMAIN-KEYWORD,") || line.to_ascii_uppercase().starts_with("IP-CIDR,") || line.to_ascii_uppercase().starts_with("PROCESS-"){continue;}
        if line.starts_with("+.") || line.starts_with("*."){line=&line[2..];}
        let line=line.trim_end_matches('.').to_ascii_lowercase();
        if line.contains('.') && line.split('.').all(|s|!s.is_empty() && s.len()<=63
            && s.as_bytes()[0].is_ascii_alphanumeric() && s.as_bytes()[s.len()-1].is_ascii_alphanumeric()
            && s.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-')){
            result.insert(line);
        }
    }
    result
}

fn comma(n:usize)->String{
    let s=n.to_string();
    let mut out=String::new();
    for (i,c) in s.chars().enumerate(){if i>0 && (s.len()-i)%3==0{out.push(',');}out.push(c);}
    out
}

fn counts<'a,T:Eq+std::hash::Hash+'a>(sets:impl Iterator<Item=&'a HashSet<T>>)->HashMap<&'a T,usize>{
    let mut counts=HashMap::new();
    for set in sets{for item in set{*counts.entry(item).or_insert(0)+=1;}}
    counts
}

pub fn render(domains:&DomainSets,ips:&IpSets,excluded:&BTreeMap<String,usize>,notes:&[String])->String{
    let mut out=String::from("# MRS 來源交集與差集\n\n統計單位：來源中可解析的**網域字串**；僅比較完全相同的網域鍵，\n不計算 DOMAIN-SUFFIX 的子網域涵蓋，也不代表實際攔截／命中率。\n\n");
    for category in ["ads","privacy","security"] {
        let members:Vec<_>=domains.iter().filter(|(name,_)|name.split('-').next()==Some(category)).collect();
        if members.is_empty(){continue;}
        let union=counts(members.iter().map(|(_,set)|*set));
        out.push_str(&format!("## {}（聯集 {}）\n\n| 來源 | 網域鍵 | 與同組其他來源重疊 | 同組獨有 |\n|---|---:|---:|---:|\n",category.to_uppercase(),comma(union.len())));
        for (name,set) in &members{
            let overlap=set.iter().filter(|v|union.get(*v).copied().unwrap_or(0)>1).count();
            out.push_str(&format!("| {name} | {} | {} | {} |\n",comma(set.len()),comma(overlap),comma(set.len()-overlap)));
        }
        if category=="ads"{
            out.push_str("\n同組廣告來源兩兩交集：\n\n| 來源 A | 來源 B | 相同網域鍵 |\n|---|---|---:|\n");
            for (i,(a,first)) in members.iter().enumerate(){for (b,second) in members.iter().skip(i+1){
                out.push_str(&format!("| {a} | {b} | {} |\n",comma(first.intersection(second).count())));
            }}
        }
        out.push('\n');
    }
    if !ips.is_empty(){
        let union=counts(ips.values());
        out.push_str(&format!("## SECURITY-IP（聯集 {}）\n\n統計單位：交給 IP MRS 編譯器的公網 CIDR 字串（一般來源為 /32 或 /128，DROP 保留原網段）；僅計算完全相同的 CIDR，不計算網段涵蓋。排除數為不符合建置政策的原始項目數。\n與網域統計分開計算；合法空來源仍列出。\n\n| 來源 | 有效 IPv4 | 有效 IPv6 | 與同組其他來源重疊 | 同組獨有 | 排除項目 |\n|---|---:|---:|---:|---:|---:|\n",comma(union.len())));
        for (name,set) in ips{
            let overlap=set.iter().filter(|v|union.get(*v).copied().unwrap_or(0)>1).count();
            let v6=set.iter().filter(|n|n.is_ipv6()).count();
            out.push_str(&format!("| {name} | {} | {} | {} | {} | {} |\n",comma(set.len()-v6),comma(v6),comma(overlap),comma(set.len()-overlap),comma(*excluded.get(name).unwrap_or(&0))));
        }
        let total:usize=ips.values().map(HashSet::len).sum();
        out.push_str(&format!("\n合併前有效項目數（各來源加總）：{}；去除跨來源重複：{}。\n\n",comma(total),comma(total-union.len())));
    }
    if !notes.is_empty(){out.push_str("## 來源備註\n\n");for note in notes{out.push_str(&format!("- {note}\n"));}out.push('\n');}
    out
}

pub fn skipped(details:&[String])->String{
    let mut out=String::from("# 無法合併的非網域來源項目\n\n");
    if details.is_empty(){out.push_str("本次沒有略過非網域項目。\n");}
    else{for detail in details{out.push_str(&format!("- {detail}\n"));}}
    out
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn lexical_keys_and_overlap(){
        let a=keys(b"payload:\n - '+.same.example'\n - DOMAIN,unique.example\n _sip._tcp.example\n");
        assert_eq!(a.len(),2);
        let b=keys(b"same.example\nother.example\n");
        let c=keys(b"same.example\n");
        let sets=DomainSets::from([("ads-a".into(),a),("ads-b".into(),b),("security-a".into(),c)]);
        let text=render(&sets,&IpSets::new(),&BTreeMap::new(),&[]);
        assert!(text.contains("| ads-a | 2 | 1 | 1 |"));
        assert!(text.contains("| ads-a | ads-b | 1 |"));
        assert!(text.contains("| security-a | 1 | 0 | 1 |"));
    }
}
