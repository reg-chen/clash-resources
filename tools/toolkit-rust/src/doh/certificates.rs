//! ECDSA P-256 PEM/PKCS#8 and RFC 5280 extensions, compatible with the previous
//! Python generator. Existing CA bytes are never replaced.
use anyhow::{ensure,Context,Result};
use rcgen::{BasicConstraints,Certificate,CertificateParams,DnType,ExtendedKeyUsagePurpose,IsCa,KeyIdMethod,KeyPair,KeyUsagePurpose,PKCS_ECDSA_P256_SHA256};
use serde::Serialize;
use sha1::{Digest,Sha1};
use std::{fs,io::Write,net::IpAddr,path::{Path,PathBuf}};
use ::time::{Duration,OffsetDateTime};
use x509_parser::{extensions::{GeneralName,ParsedExtension},certificate::X509Certificate,parse_x509_certificate};
use zeroize::Zeroizing;

const CA_NAME:&str="VPN Network Toolkit - Local DoH CA";
const CERT_NAME:&str="mihomo-localhost";
#[derive(Clone,Debug,Serialize)]
pub struct CertificateFiles{
    pub ca_certificate:PathBuf,
    pub server_certificate:PathBuf,
    pub server_private_key:PathBuf,
    pub renewed:bool,
}
struct Authority{pem:Vec<u8>,issuer:Certificate,key:KeyPair}
fn parse_pem(raw:&[u8])->Result<Vec<u8>>{
    let (rest,pem)=x509_parser::pem::parse_x509_pem(raw).map_err(|_|anyhow::anyhow!("Invalid X.509 PEM"))?;
    ensure!(pem.label=="CERTIFICATE"&&rest.iter().all(u8::is_ascii_whitespace),"Invalid certificate PEM");
    Ok(pem.contents)
}
fn parse_der(raw:&[u8])->Result<X509Certificate<'_>>{
    let (rest,cert)=parse_x509_certificate(raw).map_err(|_|anyhow::anyhow!("Invalid X.509 certificate"))?;
    ensure!(rest.is_empty(),"Unexpected certificate data");
    Ok(cert)
}
fn ski(cert:&X509Certificate<'_>)->Option<Vec<u8>>{
    cert.extensions().iter().find_map(|ext|match ext.parsed_extension(){
        ParsedExtension::SubjectKeyIdentifier(id) if !ext.critical=>Some(id.0.to_vec()),_=>None
    })
}
fn aki(cert:&X509Certificate<'_>)->Option<Vec<u8>>{
    cert.extensions().iter().find_map(|ext|match ext.parsed_extension(){
        ParsedExtension::AuthorityKeyIdentifier(id) if !ext.critical=>id.key_identifier.as_ref().map(|id|id.0.to_vec()),_=>None
    })
}
fn key_matches(cert:&X509Certificate<'_>,key:&KeyPair)->bool{
    cert.public_key().subject_public_key.data.as_ref()==key.public_key_raw()
}
fn expected_ski(cert:&X509Certificate<'_>)->Vec<u8>{Sha1::digest(cert.public_key().subject_public_key.data.as_ref()).to_vec()}
fn params(names:Vec<String>,cn:&str,key:&KeyPair,now:OffsetDateTime,days:i64)->Result<CertificateParams>{
    let mut p=CertificateParams::new(names)?;
    p.distinguished_name=rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName,cn);
    p.not_before=now-Duration::minutes(5);
    p.not_after=now+Duration::days(days);
    p.key_identifier_method=KeyIdMethod::PreSpecified(Sha1::digest(key.public_key_raw()).to_vec());
    Ok(p)
}
fn pair_state(cert:&Path,key:&Path)->Result<bool>{
    ensure!(cert.exists()==key.exists(),"憑證／私鑰只有一項存在，拒絕覆蓋：{}",cert.display());
    Ok(cert.exists())
}
fn write_atomic(path:&Path,raw:&[u8])->Result<()>{
    let dir=path.parent().context("Missing certificate parent")?;
    fs::create_dir_all(dir)?;
    let mut tmp=tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(raw)?;tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e|e.error)?;
    Ok(())
}
fn read_key(path:&Path)->Result<KeyPair>{
    let pem=Zeroizing::new(fs::read_to_string(path)?);
    let key=KeyPair::from_pem(&pem)?;
    ensure!(key.algorithm()==&PKCS_ECDSA_P256_SHA256,"既有私鑰類型不符（需要 ECDSA P-256）");
    Ok(key)
}
fn verify_ca(cert:&X509Certificate<'_>,now:OffsetDateTime)->Result<()>{
    ensure!(cert.subject()==cert.issuer()&&cert.verify_signature(None).is_ok(),"既有 CA 自簽章無效");
    ensure!(cert.basic_constraints()?.is_some_and(|bc|bc.critical&&bc.value.ca),"既有憑證不是有效 CA");
    ensure!(cert.key_usage()?.is_some_and(|ku|ku.critical&&ku.value.key_cert_sign()),"既有 CA 不允許簽發憑證");
    ensure!(ski(cert).is_some(),"既有 CA 缺少有效 SKI");
    ensure!(cert.validity().not_before.timestamp()<=now.unix_timestamp(),"本機 CA 尚未生效");
    ensure!(cert.validity().not_after.timestamp()>(now+Duration::days(400)).unix_timestamp(),"本機 CA 即將到期；請先手動移除舊 CA 的信任後重建。");
    Ok(())
}
fn authority(dir:&Path,now:OffsetDateTime)->Result<Authority>{
    let cert_path=dir.join("root-ca.crt");let key_path=dir.join("root-ca.key");
    if pair_state(&cert_path,&key_path)?{
        let pem=fs::read(&cert_path)?;
        let der=parse_pem(&pem)?;
        let parsed=parse_der(&der)?;
        let key=read_key(&key_path)?;
        ensure!(key_matches(&parsed,&key),"既有 CA 憑證與私鑰不匹配。");
        verify_ca(&parsed,now)?;
        // Reconstruct issuer parameters including the original SKI for AKI.
        // This in-memory signing certificate is never exported; original CA
        // bytes and its existing OS trust remain unchanged.
        let issuer=CertificateParams::from_ca_cert_pem(std::str::from_utf8(&pem)?)?.self_signed(&key)?;
        return Ok(Authority{pem,issuer,key});
    }
    let key=KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p=params(vec![],CA_NAME,&key,now,3650)?;
    p.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages=vec![KeyUsagePurpose::DigitalSignature,KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
    let issuer=p.self_signed(&key)?;
    let pem=issuer.pem().into_bytes();
    let secret=Zeroizing::new(key.serialize_pem());
    write_atomic(&key_path,secret.as_bytes())?;
    write_atomic(&cert_path,&pem)?;
    Ok(Authority{pem,issuer,key})
}
fn has_name(cert:&X509Certificate<'_>,host:&str)->bool{
    let Ok(Some(san))=cert.subject_alternative_name() else{return false;};
    san.value.general_names.iter().any(|name|match (name,host.parse::<IpAddr>()){
        (GeneralName::DNSName(n),Err(_))=>*n==host,
        (GeneralName::IPAddress(raw),Ok(IpAddr::V4(ip)))=>*raw==ip.octets(),
        (GeneralName::IPAddress(raw),Ok(IpAddr::V6(ip)))=>*raw==ip.octets(),
        _=>false
    })
}
fn leaf_valid(cert:&X509Certificate<'_>,ca:&X509Certificate<'_>,host:&str,now:OffsetDateTime)->bool{
    cert.issuer()==ca.subject()
        && cert.verify_signature(Some(ca.public_key())).is_ok()
        && cert.validity().not_before.timestamp()<=now.unix_timestamp()
        && cert.validity().not_after.timestamp()>(now+Duration::days(30)).unix_timestamp()
        && cert.basic_constraints().ok().flatten().is_some_and(|v|v.critical&&!v.value.ca)
        && cert.key_usage().ok().flatten().is_some_and(|v|v.critical&&v.value.digital_signature()&&!v.value.key_cert_sign())
        && cert.extended_key_usage().ok().flatten().is_some_and(|v|v.value.server_auth)
        && ["localhost","127.0.0.1","::1",host].into_iter().all(|name|has_name(cert,name))
        && ski(cert)==Some(expected_ski(cert))
        && ski(ca).is_some() && aki(cert)==ski(ca)
}
fn new_leaf(ca:&Authority,host:&str,now:OffsetDateTime)->Result<(Vec<u8>,Zeroizing<String>)>{
    let key=KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut names=vec!["localhost".to_owned(),"127.0.0.1".into(),"::1".into()];
    if !names.iter().any(|n|n==host){names.push(host.into());}
    let mut p=params(names,host,&key,now,365)?;
    p.is_ca=IsCa::ExplicitNoCa;
    p.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.key_usages=vec![KeyUsagePurpose::DigitalSignature];
    p.use_authority_key_identifier_extension=true;
    let cert=p.signed_by(&key,&ca.issuer,&ca.key)?;
    Ok((cert.pem().into_bytes(),Zeroizing::new(key.serialize_pem())))
}
fn generate_in(root:&Path,ca_dir:&Path,host:&str,now:OffsetDateTime)->Result<CertificateFiles>{
    let host=super::normalize_host(host)?;
    ensure!(!root.as_os_str().is_empty(),"請指定設定檔目錄。");
    fs::create_dir_all(ca_dir)?;
    // Serialize CA creation and leaf renewal across toolkit instances.
    let lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(ca_dir.join("certificates.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context("憑證管理正在執行")?;
    let ca=authority(ca_dir,now)?;
    let ca_der=parse_pem(&ca.pem)?;
    let parsed_ca=parse_der(&ca_der)?;
    let dest=root.join("certs");
    let cert=dest.join(format!("{CERT_NAME}.crt"));let key=dest.join(format!("{CERT_NAME}.key"));
    let exported=dest.join("root-ca.crt");
    let mut renewed=true;
    if pair_state(&cert,&key)?{
        let raw=fs::read(&cert)?;let der=parse_pem(&raw)?;let parsed=parse_der(&der)?;
        let private=read_key(&key)?;
        ensure!(key_matches(&parsed,&private),"現有 DoH 憑證與私鑰不匹配，拒絕覆蓋。");
        renewed=!leaf_valid(&parsed,&parsed_ca,&host,now);
    }
    if renewed{
        let (pem,secret)=new_leaf(&ca,&host,now)?;
        let der=parse_pem(&pem)?;
        ensure!(leaf_valid(&parse_der(&der)?,&parsed_ca,&host,now),"Generated leaf certificate failed verification");
        write_atomic(&key,secret.as_bytes())?;
        write_atomic(&cert,&pem)?;
    }
    write_atomic(&exported,&ca.pem)?;
    Ok(CertificateFiles{ca_certificate:exported,server_certificate:cert,server_private_key:key,renewed})
}
pub fn generate_certificates(root:&Path,host:&str)->Result<CertificateFiles>{
    generate_in(root,&super::ca_directory()?,host,OffsetDateTime::now_utc())
}
pub(super) fn verify_trust_candidate(root:&Path,expected:&Path)->Result<Vec<u8>>{
    let der=parse_pem(&fs::read(root)?)?;
    let expected_der=parse_pem(&fs::read(expected)?)?;
    ensure!(der==expected_der,"拒絕匯入非 Toolkit 本機 CA");
    verify_ca(&parse_der(&der)?,OffsetDateTime::now_utc())?;
    Ok(der)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn chain_reuse_and_custom_host()->Result<()>{
        let d=tempfile::tempdir()?;let root=d.path().join("output");let ca=d.path().join("private-ca");
        let now=OffsetDateTime::now_utc();
        let first=generate_in(&root,&ca,"127.0.0.1",now)?;
        assert!(first.renewed);assert!(!root.join("certs/root-ca.key").exists());
        let original=fs::read(&first.server_certificate)?;
        let ca_pem=fs::read(&first.ca_certificate)?;let ca_key=fs::read(ca.join("root-ca.key"))?;
        assert!(!generate_in(&root,&ca,"127.0.0.1",now)?.renewed);
        assert_eq!(original,fs::read(&first.server_certificate)?);
        let custom=generate_in(&root,&ca,"DNS.MIHOMO.TEST",now)?;
        assert!(custom.renewed);assert_ne!(original,fs::read(&custom.server_certificate)?);
        assert_eq!(ca_pem,fs::read(&custom.ca_certificate)?);
        assert_eq!(ca_key,fs::read(ca.join("root-ca.key"))?);
        assert!(!generate_in(&root,&ca,"dns.mihomo.test",now)?.renewed);
        verify_trust_candidate(&custom.ca_certificate,&ca.join("root-ca.crt"))?;
        assert!(verify_trust_candidate(&custom.server_certificate,&ca.join("root-ca.crt")).is_err());
        let later=now+Duration::days(340);
        assert!(generate_in(&root,&ca,"dns.mihomo.test",later)?.renewed);
        Ok(())
    }
    #[test]
    fn reject_incomplete_or_mismatched_pairs()->Result<()>{
        let d=tempfile::tempdir()?;let ca=d.path().join("ca");let root=d.path().join("root");fs::create_dir_all(&ca)?;
        fs::write(ca.join("root-ca.crt"),b"incomplete")?;
        assert!(generate_in(&root,&ca,"localhost",OffsetDateTime::now_utc()).is_err());
        fs::remove_file(ca.join("root-ca.crt"))?;
        let files=generate_in(&root,&ca,"localhost",OffsetDateTime::now_utc())?;
        let before=fs::read(&files.server_certificate)?;
        fs::write(&files.server_private_key,KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?.serialize_pem())?;
        assert!(generate_in(&root,&ca,"localhost",OffsetDateTime::now_utc()).is_err());
        assert_eq!(fs::read(&files.server_certificate)?,before);
        Ok(())
    }
}
