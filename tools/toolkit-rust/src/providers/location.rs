//! Common endpoint identity, presentation and cross-vendor directory layout.
use anyhow::{ensure, Result};
use serde::Deserialize;
use std::{collections::{BTreeMap,BTreeSet},sync::OnceLock};

#[derive(Deserialize)]
struct Catalog{
    aliases:BTreeMap<String,BTreeMap<String,String>>,
    countries:BTreeMap<String,String>,
    cities:BTreeMap<String,String>,
}
fn catalog()->&'static Catalog{
    static C:OnceLock<Catalog>=OnceLock::new();
    C.get_or_init(||serde_json::from_str(include_str!("locations.json")).expect("embedded location catalog"))
}
pub fn normalized_stem(value:&str)->String{
    let mut result=String::new();
    for ch in value.to_lowercase().chars(){
        if ch.is_ascii_alphanumeric(){result.push(ch);}
        else if !result.is_empty() && !result.ends_with('_'){result.push('_');}
    }
    result.trim_end_matches('_').to_owned()
}
pub fn endpoint_slug(stem:&str,country:&str)->String{
    let raw=normalized_stem(stem);
    let prefix=format!("{}_",country.to_ascii_lowercase());
    let raw=raw.strip_prefix(&prefix).unwrap_or(&raw);
    let slug=raw.replace('_',"-");
    let slug=if slug.is_empty(){"default".to_owned()}else{slug};
    catalog().aliases.get(&country.to_ascii_uppercase()).and_then(|m|m.get(&slug)).cloned().unwrap_or(slug)
}
pub fn endpoint_path(country:&str,stem:&str,multi:&BTreeSet<String>)->Result<String>{
    ensure!(country.len()==2 && country.bytes().all(|c|c.is_ascii_alphabetic()),"Invalid country code");
    let cc=country.to_ascii_uppercase();
    Ok(if multi.contains(&country.to_ascii_lowercase()){format!("{cc}\\{}",endpoint_slug(stem,country))}else{cc})
}
pub fn multi_countries<'a>(endpoints:impl IntoIterator<Item=(&'a str,&'a str)>)->BTreeSet<String>{
    let mut countries:BTreeMap<&str,BTreeSet<&str>>=BTreeMap::new();
    for (country,endpoint) in endpoints{countries.entry(country).or_default().insert(endpoint);}
    countries.into_iter().filter(|(_,v)|v.len()>=2).map(|(c,_)|c.to_owned()).collect()
}
pub fn label(path:&str)->String{
    let normalized=path.replace('/',"\\");
    let (country,city)=normalized.split_once('\\').map_or((normalized.as_str(),None),|(a,b)|(a,Some(b)));
    let cc=country.to_ascii_uppercase();
    let country=catalog().countries.get(&cc).map(String::as_str).unwrap_or(&cc);
    match city{
        Some(city)=>format!("{country}-{}",catalog().cities.get(&normalized).map(String::as_str).unwrap_or(city)),
        None=>country.to_owned()
    }
}
pub fn vendor_name(vendor:&str,path:&str)->String{
    let cc=path.split(['\\','/']).next().unwrap_or("").to_ascii_uppercase();
    let flag_cc=if cc=="UK"{"GB"}else{cc.as_str()};
    let flag=if flag_cc.len()==2 && flag_cc.bytes().all(|b|b.is_ascii_uppercase()){
        flag_cc.bytes().map(|b|char::from_u32(0x1f1e6+(b-b'A') as u32).unwrap()).collect::<String>()
    }else{"🏳️".into()};
    format!("{flag} {vendor}-{cc}({})",label(path))
}
pub fn labels()->BTreeMap<String,String>{
    let mut result=catalog().countries.clone();
    result.extend(catalog().cities.keys().map(|p|(p.clone(),label(p))));
    result
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn cross_vendor_aliases()->Result<()>{
        let multi=multi_countries([("us","us_denver"),("us","us_nyc"),("tw","taiwan")]);
        assert_eq!(endpoint_path("us","us-den",&multi)?,"US\\denver");
        assert_eq!(endpoint_path("us","us_nyc",&multi)?,"US\\new-york");
        assert_eq!(vendor_name("OV-SS","US\\denver"),"🇺🇸 OV-SS-US(美國-丹佛)");
        assert_eq!(vendor_name("OV-PIA","TW"),"🇹🇼 OV-PIA-TW(台灣)");
        assert_eq!(vendor_name("OV-SS","UK\\london"),"🇬🇧 OV-SS-UK(英國-倫敦)");
        Ok(())
    }
}
