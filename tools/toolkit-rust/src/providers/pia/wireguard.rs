//! PIA WireGuard provisioning and endpoint alignment. Authentication tokens
//! and endpoint private keys are never emitted to the log.
use anyhow::{ensure,Context,Result};
use base64::{engine::general_purpose::STANDARD,Engine};
use reqwest::{blocking::{Client,Response,multipart::Form},Certificate};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::{BTreeMap,BTreeSet},fs,io::{BufRead,BufReader,Read},net::{Ipv4Addr,SocketAddr},path::{Path,PathBuf},time::Duration};
use zeroize::Zeroizing;
use crate::logging::Sink;
use crate::providers::{location,output,openvpn::quote,wireguard::generate_keypair};

const SERVERLIST:&str="https://serverlist.piaservers.net/vpninfo/servers/v6";
const TOKEN:&str="https://www.privateinternetaccess.com/api/client/v2/token";
const CA:&str="https://raw.githubusercontent.com/pia-foss/manual-connections/master/ca.rsa.4096.crt";
const UA:&str="pia-mihomo-wg-generator/3";
const FILENAME:&str="pia-wg.yaml";

#[derive(Clone)]
struct Region{stem:String,country:String,server:Ipv4Addr,hostname:String}
fn regions(raw:&Value,exclude_streaming:bool)->Result<Vec<Region>>{
    let mut unique=BTreeMap::new();
    for r in raw.get("regions").and_then(Value::as_array).context("Invalid PIA server list")?{
        let name=r.get("name").and_then(Value::as_str).unwrap_or("");
        let id=r.get("id").and_then(Value::as_str).unwrap_or("");
        if exclude_streaming && [name,id].iter().any(|v|location::normalized_stem(v).ends_with("_streaming_optimized")){continue;}
        let Some(wg)=r.pointer("/servers/wg/0") else{continue;};
        let country=r.get("country").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let mut stem=location::normalized_stem(name);
        if stem.is_empty(){stem=location::normalized_stem(id);}
        if country.len()!=2 || !country.bytes().all(|b|b.is_ascii_lowercase()) || stem.is_empty(){continue;}
        let server=wg.get("ip").and_then(Value::as_str).context("Missing PIA server IP")?.parse::<Ipv4Addr>().context("Invalid PIA server IPv4")?;
        let hostname=wg.get("cn").and_then(Value::as_str).context("Missing PIA TLS hostname")?.to_owned();
        ensure!(valid_hostname(&hostname),"Invalid PIA TLS hostname");
        unique.entry((country.clone(),stem.clone())).or_insert(Region{stem,country,server,hostname});
    }
    ensure!(!unique.is_empty(),"PIA server list contains no usable WireGuard regions");
    Ok(unique.into_values().collect())
}
fn valid_hostname(host:&str)->bool{
    !host.is_empty() && host.len()<=253 && host.split('.').all(|s|!s.is_empty() && s.len()<=63
        && s.as_bytes()[0].is_ascii_alphanumeric() && s.as_bytes()[s.len()-1].is_ascii_alphanumeric()
        && s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
        && host.parse::<std::net::IpAddr>().is_err()
}
fn response_bytes(response:Response,limit:u64)->Result<Vec<u8>>{
    let status=response.status();
    ensure!(status.is_success(),"PIA API HTTP {status}");
    let mut bytes=Vec::new();
    response.take(limit+1).read_to_end(&mut bytes).map_err(|_|anyhow::anyhow!("PIA API response read failed"))?;
    ensure!((bytes.len() as u64)<=limit,"PIA response too large");
    Ok(bytes)
}
#[derive(Deserialize)]
struct Registration{status:String,peer_ip:String,server_key:String,server_port:Value}
trait Api{
    fn list(&self)->Result<Value>;
    fn token(&self,username:&str,password:&str)->Result<Zeroizing<String>>;
    fn ca(&self)->Result<Vec<u8>>;
    fn add_key(&self,region:&Region,token:&str,public:&str,ca:&[u8])->Result<Registration>;
}
struct HttpApi{client:Client,timeout:Duration}
impl HttpApi{
    fn new(timeout:Duration)->Result<Self>{
        ensure!(!timeout.is_zero(),"Invalid timeout");
        let client=Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none()).timeout(timeout).user_agent(UA).build()?;
        Ok(Self{client,timeout})
    }
}
impl Api for HttpApi{
    fn list(&self)->Result<Value>{
        let response=self.client.get(SERVERLIST).send().map_err(|_|anyhow::anyhow!("PIA server list connection failed"))?;
        let raw=response_bytes(response,16*1024*1024)?;
        let line=std::str::from_utf8(&raw)?.lines().next().context("Empty PIA server list")?;
        Ok(serde_json::from_str(line).context("Invalid PIA server list")?)
    }
    fn token(&self,username:&str,password:&str)->Result<Zeroizing<String>>{
        let form=Form::new().text("username",username.to_owned()).text("password",password.to_owned());
        let response=self.client.post(TOKEN).multipart(form).send().map_err(|_|anyhow::anyhow!("PIA authentication connection failed"))?;
        let raw=Zeroizing::new(response_bytes(response,1024*1024)?);
        #[derive(Deserialize)] struct Token{token:String}
        let value:Token=serde_json::from_slice(&raw).map_err(|_|anyhow::anyhow!("PIA authentication failed: token not returned"))?;
        let token=Zeroizing::new(value.token);
        ensure!(!token.is_empty(),"PIA authentication failed: empty token");
        Ok(token)
    }
    fn ca(&self)->Result<Vec<u8>>{
        let response=self.client.get(CA).send().map_err(|_|anyhow::anyhow!("PIA CA download failed"))?;
        let raw=response_bytes(response,1024*1024)?;
        Certificate::from_pem(&raw).context("Invalid PIA CA")?;
        Ok(raw)
    }
    fn add_key(&self,region:&Region,token:&str,public:&str,ca:&[u8])->Result<Registration>{
        // DNS is pinned to the selected IPv4. The URL retains the vendor CN
        // for SNI and certificate validation; only the PIA CA is trusted.
        let client=Client::builder().timeout(self.timeout).https_only(true).no_proxy()
            .redirect(reqwest::redirect::Policy::none()).tls_built_in_root_certs(false)
            .add_root_certificate(Certificate::from_pem(ca)?)
            .resolve(&region.hostname,SocketAddr::from((region.server,1337))).user_agent(UA).build()?;
        let url=format!("https://{}:1337/addKey",region.hostname);
        let response=client.get(url).query(&[("pt",token),("pubkey",public)])
            .header("Accept","application/json").send().map_err(|_|anyhow::anyhow!("PIA WireGuard TCP/TLS request failed"))?;
        ensure!(response.remote_addr().is_some_and(|a|a.ip()==std::net::IpAddr::V4(region.server)),"PIA WireGuard connected to an unexpected IP");
        let raw=Zeroizing::new(response_bytes(response,1024*1024)?);
        serde_json::from_slice(&raw).map_err(|_|anyhow::anyhow!("Invalid PIA WireGuard registration response"))
    }
}

fn ov_index(root:&Path)->Result<BTreeMap<String,PathBuf>>{
    let mut paths=Vec::new();
    output::managed_paths(root,"pia-ov.yaml",&mut paths)?;
    paths.sort();
    let mut index=BTreeMap::new();
    for path in paths{
        let file=fs::File::open(&path)?;
        // The endpoint identity belongs in the initial header, not display names.
        let reader=BufReader::new(file.take(128*1024));
        for line in reader.lines().take(80){
            let line=line?;
            if let Some(stem)=line.strip_prefix("# Source endpoint stem:"){
                let stem=location::normalized_stem(stem);
                if !stem.is_empty(){
                    let relative=path.parent().context("Missing provider parent")?.strip_prefix(root)?.to_owned();
                    ensure!(!relative.as_os_str().is_empty(),"Invalid PIA OpenVPN layout");
                    ensure!(index.insert(stem.clone(),relative).is_none(),"Duplicate PIA OpenVPN endpoint: {stem}");
                }
                break;
            }
        }
    }
    Ok(index)
}

struct Node{stem:String,name:String,server:Ipv4Addr,peer:Ipv4Addr,port:u16,private:Zeroizing<String>,public:String}
fn provision(api:&impl Api,r:&Region,token:&str,ca:&[u8],location_path:&str)->Result<Node>{
    let (private,public)=generate_keypair();
    let private=Zeroizing::new(private);
    let registration=api.add_key(r,token,&public,ca)?;
    ensure!(registration.status=="OK","PIA registration rejected");
    let peer=registration.peer_ip.split('/').next().unwrap_or("").parse::<Ipv4Addr>().context("Invalid PIA peer IPv4")?;
    ensure!(STANDARD.decode(&registration.server_key).is_ok_and(|b|b.len()==32),"Invalid PIA server key");
    let port=registration.server_port.as_u64().or_else(||registration.server_port.as_str().and_then(|p|p.parse().ok())).and_then(|p|u16::try_from(p).ok()).filter(|p|*p!=0).context("Invalid PIA WireGuard port")?;
    Ok(Node{stem:r.stem.clone(),name:location::vendor_name("WG-PIA",location_path),server:r.server,peer,port,private,public:registration.server_key})
}
fn proxy(node:&Node)->String{
    format!("  - name: {}\n    type: wireguard\n    server: {}\n    port: {}\n    ip: {}\n    private-key: {}\n    public-key: {}\n    allowed-ips:\n      - 0.0.0.0/0\n    persistent-keepalive: 25\n    udp: true\n",quote(&node.name),quote(&node.server.to_string()),node.port,quote(&node.peer.to_string()),quote(node.private.as_str()),quote(&node.public))
}
fn relative_string(path:&Path)->Result<String>{
    ensure!(!path.as_os_str().is_empty() && path.components().all(|c|matches!(c,std::path::Component::Normal(_))),"Invalid provider endpoint directory");
    Ok(path.to_str().context("Invalid endpoint path")?.replace('/',"\\"))
}
pub struct Generated{pub paths:Vec<PathBuf>,pub topology:Vec<String>,pub selected:usize,pub succeeded:usize,pub failed:usize}
pub fn generate(username:&str,password:&str,out_dir:&Path,single:bool,exclude_streaming:bool,timeout:Duration,override_path:Option<&Path>,sink:&mut impl Sink)->Result<Generated>{
    generate_with(&HttpApi::new(timeout)?,username,password,out_dir,single,exclude_streaming,override_path,sink)
}
fn generate_with(api:&impl Api,username:&str,password:&str,out_dir:&Path,single:bool,exclude_streaming:bool,override_path:Option<&Path>,sink:&mut impl Sink)->Result<Generated>{
    ensure!(!username.is_empty()&&!password.is_empty(),"PIA username/password cannot be empty");
    let root=out_dir.join("providers");
    let index=ov_index(&root)?;
    sink.emit("[INFO] Fetching PIA server list...")?;
    let mut selected=regions(&api.list()?,exclude_streaming)?;
    if selected.iter().any(|r|index.contains_key(&r.stem)){
        selected.retain(|r|index.contains_key(&r.stem));
        sink.emit(&format!("[INFO] Aligning WireGuard to {} existing pia-ov.yaml endpoint(s).",selected.len()))?;
    }
    sink.emit(&format!("[INFO] WireGuard regions selected: {}",selected.len()))?;
    let multi=location::multi_countries(selected.iter().map(|r|(r.country.as_str(),r.stem.as_str())));
    let mut plans=Vec::new();
    let mut paths=BTreeSet::new();
    for region in &selected{
        let directory=match index.get(&region.stem){
            Some(dir)=>dir.clone(),
            None=>location::endpoint_path(&region.country,&region.stem,&multi)?.split('\\').fold(PathBuf::new(),|p,s|p.join(s)),
        };
        let label=relative_string(&directory)?;
        ensure!(paths.insert(label.to_ascii_lowercase()),"Duplicate PIA WireGuard endpoint path: {label}");
        plans.push((region,directory,label));
    }
    sink.emit("[INFO] Authenticating with PIA...")?;
    let token=api.token(username,password)?;
    sink.emit("[OK] Authentication succeeded.")?;
    sink.emit("[INFO] Loading PIA certificate authority...")?;
    let ca=api.ca()?;
    let mut nodes=Vec::new();
    let mut failed=0;
    for (i,(region,dir,label)) in plans.into_iter().enumerate(){
        sink.emit(&format!("[INFO] [{}/{}] {} — provisioning {} ({})...",i+1,selected.len(),region.stem,region.hostname,region.server))?;
        match provision(api,region,&token,&ca,&label){
            Ok(node)=>nodes.push((dir,label,node)),
            Err(_)=>{
                failed+=1;
                // Do not expose query URLs, response bodies or account tokens.
                sink.emit(&format!("[ERROR] {}: WireGuard provisioning failed",region.stem))?;
            }
        }
    }
    ensure!(!nodes.is_empty(),"所有 WireGuard endpoint provisioning 皆失敗。");
    let mut docs=BTreeMap::new();
    let mut topology=Vec::new();
    if single{
        let mut doc=String::from("# GENERATED FILE — aggregate PIA WireGuard provider payload for Mihomo.\n# Private keys are endpoint-specific. Keep generated payloads local.\nproxies:\n");
        for (_,_,node) in &nodes{doc.push_str(&proxy(node));}
        docs.insert(PathBuf::from("pia-wg-all.yaml"),doc);
    }else{
        for (dir,label,node) in &nodes{
            let doc=format!("# GENERATED FILE — PIA WireGuard provider payload for Mihomo.\n# Endpoint: {}\n# Source endpoint stem: {}\n# Private key is endpoint-specific. Keep generated payloads local.\nproxies:\n{}",node.name,node.stem,proxy(node));
            docs.insert(dir.join(FILENAME),doc);
            topology.push(label.clone());
        }
    }
    let paths=output::publish(&root,FILENAME,&docs,!single,sink)?;
    if !single{if let Some(path)=override_path{
        output::sync_topology(path,"PIA WIREGUARD PATHS","PIA_WG_PATHS",&topology,"the successfully provisioned PIA WireGuard regions","tools/toolkit-rust")?;
    }}
    sink.emit(&format!("[OK] WireGuard: {}/{} regions, {} file(s).",nodes.len(),selected.len(),paths.len()))?;
    if failed>0{sink.emit(&format!("[WARN] {failed} region(s) failed."))?;}
    Ok(Generated{paths,topology,selected:selected.len(),succeeded:nodes.len(),failed})
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{cell::RefCell,io::Write};
    use crate::providers::pia::openvpn;
    struct Log(Vec<String>);
    impl Sink for Log{fn emit(&mut self,s:&str)->Result<()>{self.0.push(s.into());Ok(())}}
    struct Mock{calls:RefCell<Vec<(String,String)>>,fail:bool}
    impl Api for Mock{
        fn list(&self)->Result<Value>{Ok(serde_json::json!({"regions":[
            {"name":"US Denver","country":"US","servers":{"wg":[{"ip":"8.8.8.8","cn":"den.example"}]}},
            {"name":"US New York","country":"US","servers":{"wg":[{"ip":"8.8.4.4","cn":"ny.example"}]}},
            {"name":"Taiwan","country":"TW","servers":{"wg":[{"ip":"1.1.1.1","cn":"tw.example"}]}},
            {"name":"US Streaming Optimized","country":"US","servers":{"wg":[{"ip":"1.0.0.1","cn":"stream.example"}]}}
        ]}))}
        fn token(&self,_:&str,_:&str)->Result<Zeroizing<String>>{Ok(Zeroizing::new("SECRET-TOKEN".into()))}
        fn ca(&self)->Result<Vec<u8>>{Ok(vec![])}
        fn add_key(&self,r:&Region,token:&str,public:&str,_:&[u8])->Result<Registration>{
            assert_eq!(token,"SECRET-TOKEN");
            self.calls.borrow_mut().push((r.stem.clone(),public.into()));
            if self.fail{anyhow::bail!("SECRET-TOKEN");}
            Ok(Registration{status:"OK".into(),peer_ip:"10.2.0.1/32".into(),server_key:STANDARD.encode([42u8;32]),server_port:Value::from(51820)})
        }
    }
    fn zip(path:&Path,name:&str,proto:&str)->Result<()>{
        let mut zip=zip::ZipWriter::new(fs::File::create(path)?);
        zip.start_file(name,zip::write::SimpleFileOptions::default())?;
        write!(zip,"remote den.example 1197\nproto {proto}\nauth-user-pass\n<ca>\nTEST\n</ca>\n")?;
        zip.finish()?;Ok(())
    }
    #[test]
    fn align_to_generated_openvpn_and_preserve_on_total_failure()->Result<()>{
        let d=tempfile::tempdir()?;
        let udp=d.path().join("udp.zip");let tcp=d.path().join("tcp.zip");
        zip(&udp,"us_denver.ovpn","udp")?;zip(&tcp,"us_denver.ovpn","tcp")?;
        let mut log=Log(vec![]);
        openvpn::generate(&udp,&tcp,"user","pass",d.path(),false,true,None,&mut log)?;
        let ov=d.path().join("providers/US/pia-ov.yaml");
        assert!(fs::read_to_string(&ov)?.contains("# Source endpoint stem: us_denver"));
        let mock=Mock{calls:RefCell::new(vec![]),fail:false};
        let result=generate_with(&mock,"user","pass",d.path(),false,true,None,&mut log)?;
        assert_eq!(result.selected,1);assert_eq!(result.succeeded,1);assert_eq!(result.topology,vec!["US"]);
        let wg=d.path().join("providers/US/pia-wg.yaml");
        let previous=fs::read(&wg)?;
        assert!(String::from_utf8_lossy(&previous).contains("WG-PIA-US(美國)"));
        let failing=Mock{calls:RefCell::new(vec![]),fail:true};
        assert!(generate_with(&failing,"user","pass",d.path(),false,true,None,&mut log).is_err());
        assert_eq!(fs::read(&wg)?,previous);
        assert!(ov.is_file());
        assert!(!log.0.join("\n").contains("SECRET-TOKEN"));
        Ok(())
    }
    #[test]
    fn aggregate_and_unique_keys()->Result<()>{
        let d=tempfile::tempdir()?;let mock=Mock{calls:RefCell::new(vec![]),fail:false};
        let result=generate_with(&mock,"user","pass",d.path(),true,true,None,&mut Log(vec![]))?;
        assert_eq!(result.selected,3);
        let calls=mock.calls.borrow();
        assert_eq!(calls.iter().map(|(_,key)|key).collect::<BTreeSet<_>>().len(),3);
        let yaml=fs::read_to_string(d.path().join("providers/pia-wg-all.yaml"))?;
        assert!(yaml.contains("WG-PIA-US(美國-丹佛)")&&yaml.contains("WG-PIA-TW(台灣)"));
        Ok(())
    }
}
