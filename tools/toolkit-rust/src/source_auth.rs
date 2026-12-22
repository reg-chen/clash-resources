//! Local-only HTTP credentials. DPAPI payloads bind to an exact source identity.
use anyhow::{ensure,Context,Result};
use reqwest::{blocking::{Client,RequestBuilder},header::{HeaderName,HeaderValue},Url};
use serde::{Serialize,Deserialize};
use serde_json::{Map,Value,json};
use zeroize::{Zeroize,Zeroizing};
use crate::{credentials,mrs::source::{self,Source}};

#[derive(Serialize,Deserialize)]
struct Credential { name:String, source:String, mode:String, key:String, value:String }
impl Drop for Credential {fn drop(&mut self){self.key.zeroize();self.value.zeroize();}}
fn url(s:&str)->Result<Url>{
    let u=Url::parse(s).map_err(|_|anyhow::anyhow!("Invalid private HTTPS URL"))?;
    ensure!(u.scheme()=="https" && u.host_str().is_some() && u.username().is_empty() && u.password().is_none() && u.fragment().is_none() && s.len()<=4096 && !s.chars().any(char::is_whitespace),"Private source requires HTTPS without userinfo or fragment");
    Ok(u)
}
fn header(key:&str,value:&str)->Result<(HeaderName,HeaderValue)>{
    let name=HeaderName::from_bytes(key.as_bytes()).map_err(|_|anyhow::anyhow!("Invalid authentication header name"))?;
    ensure!(!matches!(name.as_str(),"host"|"content-length"|"transfer-encoding"|"connection"|"upgrade"|"proxy-authorization"|"proxy-connection"|"te"|"trailer"|"expect"|"cache-control"),"Forbidden authentication header");
    let mut v=HeaderValue::from_str(value).map_err(|_|anyhow::anyhow!("Invalid authentication header value"))?;v.set_sensitive(true);Ok((name,v))
}
fn validate(c:&Credential,s:&Source)->Result<()>{
    ensure!(c.name==s.name() && c.source==s.url() && c.mode==s.auth_mode(),"Credential identity changed: {}",s.name());
    ensure!(!c.value.is_empty() && c.value.len()<=4096 && c.key.len()<=256 && !c.value.contains(['\r','\n','\0']) && !c.key.contains(['\r','\n','\0']),"Invalid authentication credential");
    match c.mode.as_str(){
        "basic"=>ensure!(!c.key.is_empty() && !c.key.contains(':'),"Invalid Basic Auth username"),
        "bearer"=>{header("authorization",&format!("Bearer {}",c.value))?;},
        "header"=>{header(&c.key,&c.value)?;},
        "query"=>ensure!(!c.key.is_empty() && c.key.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b)),"Invalid query parameter name"),
        "url"=>ensure!(url(&c.value)?.origin()==url(s.url())?.origin(),"Private URL origin differs from source"),
        _=>anyhow::bail!("Unknown authentication mode"),
    }
    Ok(())
}
fn read(s:&Source)->Result<Credential>{
    let cipher=s.entry.get("auth_dpapi").and_then(Value::as_str).context("Missing protected source credential")?;
    let text=credentials::unprotect_account(cipher).map_err(|_|anyhow::anyhow!("Cannot decrypt source credential: {}",s.name()))?;
    let c:Credential=serde_json::from_str(&text).map_err(|_|anyhow::anyhow!("Invalid protected source credential"))?;
    validate(&c,s)?;Ok(c)
}
fn protect(s:&mut Source,c:&Credential)->Result<()>{
    validate(c,s)?;
    let plain=Zeroizing::new(serde_json::to_string(c)?);
    s.entry.insert("auth_dpapi".into(),json!(credentials::protect_account(&plain)?));
    Ok(())
}
pub fn edit(mut entry:Map<String,Value>,mode:&str,key:&str,value:&str)->Result<Map<String,Value>>{
    let supplied=entry.get("source").and_then(Value::as_str).context("Missing source URL")?.to_owned();
    let parsed=url(&supplied)?;
    if mode=="none" && parsed.query().is_some(){
        // Migrate legacy tokenized download URLs without ever exporting the query.
        entry.insert("source".into(),json!(format!("{}/",parsed.origin().ascii_serialization())));
        return edit(entry,"url","",&supplied);
    }
    if mode=="none"{
        entry.remove("auth_mode");entry.remove("auth_dpapi");
    }else{
        entry.insert("source_type".into(),json!("custom"));entry.insert("distribution".into(),json!("local"));
        entry.insert("auth_mode".into(),json!(mode));
        if mode=="url" && !value.is_empty(){
            let actual=url(value)?;
            ensure!(actual.origin()==parsed.origin(),"Private URL origin differs from source");
            entry.insert("source".into(),json!(format!("{}/",actual.origin().ascii_serialization())));
        }
    }
    let enabled=entry.remove("enabled").unwrap_or(Value::Bool(true));
    let mut s=Source{entry};s.validate(false)?;
    if mode!="none" {
        if value.is_empty(){read(&s)?;}
        else{
            let c=Credential{name:s.name().into(),source:s.url().into(),mode:mode.into(),key:key.into(),value:value.into()};
            protect(&mut s,&c)?;
        }
    }
    s.entry.insert("enabled".into(),enabled);
    Ok(s.entry)
}
/// Preserve old local settings, migrate previously accepted query URLs.
pub fn migrate(value:&Value)->Result<Option<Vec<Map<String,Value>>>>{
    let mut defs=source::profile_definitions(value)?;
    let mut changed=false;
    for entry in &mut defs{
        let s=Source{entry:entry.clone()};
        if s.custom() && s.auth_mode().is_empty() && url(s.url())?.query().is_some(){
            *entry=edit(entry.clone(),"none","","")?;changed=true;
        }
    }
    Ok(changed.then_some(defs))
}
pub fn portable(value:&Value)->Result<Vec<Map<String,Value>>>{
    let mut defs=source::profile_definitions(value)?;
    for entry in &mut defs {
        entry.remove("auth_dpapi");
        let s=Source{entry:entry.clone()};
        ensure!(!s.custom() || url(s.url())?.query().is_none(),"Save private query source before export");
    }
    Ok(defs)
}
pub fn export_credentials(value:&Value)->Result<Value>{
    let mut all=credentials::SensitiveJson::new(Value::Array(Vec::new()));
    for entry in source::profile_definitions(value)?{
        let s=Source{entry};
        if s.entry.contains_key("auth_dpapi"){all.as_array_mut().unwrap().push(serde_json::to_value(read(&s)?)?);}
    }
    Ok(all.into_value())
}
/// Portable source definitions never import DPAPI blobs. Rebind only exact
/// name/URL/mode matches, otherwise disable the unconfigured source.
pub fn restore(value:&Value,old:Option<&Value>,imported:Option<&Value>)->Result<Vec<Map<String,Value>>>{
    let mut defs=source::profile_definitions(value)?;
    for entry in &mut defs{entry.remove("auth_dpapi");}
    if let Some(migrated)=migrate(&json!(defs))?{defs=migrated;}
    let old=old.map(source::profile_definitions).transpose()?.unwrap_or_default();
    let imported:Vec<Credential>=match imported{Some(v)=>Vec::<Credential>::deserialize(v).map_err(|_|anyhow::anyhow!("Invalid source credential backup"))?,None=>vec![]};
    let mut used=0;
    for entry in &mut defs {
        let mut s=Source{entry:entry.clone()};
        if s.auth_mode().is_empty(){continue;}
        if let Some(c)=imported.iter().find(|c|c.name==s.name()){
            protect(&mut s,c)?;used+=1;
        }else if !s.entry.contains_key("auth_dpapi"){
            if let Some(previous)=old.iter().find(|p|p.get("name")==s.entry.get("name") && p.get("source")==s.entry.get("source") && p.get("auth_mode")==s.entry.get("auth_mode")){
                if let Some(cipher)=previous.get("auth_dpapi"){s.entry.insert("auth_dpapi".into(),cipher.clone());}
            }
        }
        if !s.entry.contains_key("auth_dpapi"){s.entry.insert("enabled".into(),Value::Bool(false));}
        *entry=s.entry;
    }
    ensure!(used==imported.len(),"Unknown or duplicate credential backup entry");
    Ok(defs)
}
pub fn request(s:&Source,client:&Client)->Result<RequestBuilder>{
    let c=read(s)?;
    let mut u=url(s.url())?;
    if c.mode=="url"{u=url(&c.value)?;}
    if c.mode=="query"{u.query_pairs_mut().append_pair(&c.key,&c.value);}
    let req=client.get(u);
    Ok(match c.mode.as_str(){
        "basic"=>req.basic_auth(&c.key,Some(&c.value)),
        "bearer"=>{let (k,v)=header("authorization",&format!("Bearer {}",c.value))?;req.header(k,v)},
        "header"=>{let (k,v)=header(&c.key,&c.value)?;req.header(k,v)},
        "url"|"query"=>req,
        _=>anyhow::bail!("Unknown source authentication mode"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry()->Map<String,Value>{json!({"name":"security-private","source":"https://example.org/list","format":"text","source_type":"custom","distribution":"local","enabled":true}).as_object().unwrap().clone()}
    #[test]fn private_definition_and_header_policy()->Result<()>{
        let mut e=entry();e.insert("auth_mode".into(),json!("header"));
        let s=Source{entry:e.clone()};s.validate(false)?;assert!(s.validate(true).is_err());
        assert!(header("host","evil").is_err());assert!(header("x-api-key","test\r\n").is_err());
        assert!(header("x-api-key","secret").unwrap().1.is_sensitive());
        let restored=restore(&json!([e]),None,None)?;assert_eq!(restored[0]["enabled"],false);
        Ok(())
    }
    #[cfg(windows)]
    #[test]fn dpapi_binding_and_backup()->Result<()>{
        let e=edit(entry(),"bearer","","test-secret")?;
        let s=Source{entry:e.clone()};assert_eq!(read(&s)?.value,"test-secret");
        assert!(!json!(e).to_string().contains("test-secret"));
        let portable=portable(&json!([e]))?;assert!(!portable[0].contains_key("auth_dpapi"));
        let creds=export_credentials(&json!([e]))?;
        let round=restore(&json!(portable),None,Some(&creds))?;
        assert_eq!(read(&Source{entry:round[0].clone()})?.value,"test-secret");
        let mut changed=s.clone();changed.entry.insert("source".into(),json!("https://other.example/"));
        assert!(read(&changed).is_err());
        let mut legacy=entry();legacy.insert("source".into(),json!("https://example.org/secret?key=test-secret"));
        let migrated=migrate(&json!([legacy]))?.unwrap();
        assert!(!json!(migrated).to_string().contains("test-secret"));
        assert_eq!(read(&Source{entry:migrated[0].clone()})?.value,"https://example.org/secret?key=test-secret");
        Ok(())
    }
}
