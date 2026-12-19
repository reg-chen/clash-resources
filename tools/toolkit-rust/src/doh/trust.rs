//! Windows CurrentUser Root store. Input has already been validated against
//! the Toolkit-owned local CA; the Windows trust policy and UI remain intact.
use anyhow::{ensure,Context,Result};
use crate::windows::native::{wide,win};
use std::{io,ptr::null_mut};
use windows_sys::Win32::Security::Cryptography::{
    CertOpenSystemStoreW,CertCloseStore,CertAddEncodedCertificateToStore,
    HCERTSTORE,X509_ASN_ENCODING,PKCS_7_ASN_ENCODING,CERT_STORE_ADD_USE_EXISTING,
    CertFreeCertificateContext,CERT_CONTEXT,
};

struct Store(HCERTSTORE);
impl Drop for Store{
    fn drop(&mut self){unsafe{CertCloseStore(self.0,0);}}
}
struct Certificate(*mut CERT_CONTEXT);
impl Drop for Certificate{
    fn drop(&mut self){if !self.0.is_null(){unsafe{CertFreeCertificateContext(self.0);}}}
}
fn add_to_store(store:&Store,der:&[u8])->Result<()>{
    let mut added:*mut CERT_CONTEXT=null_mut();
    let encoding=X509_ASN_ENCODING|PKCS_7_ASN_ENCODING;
    // Install only the exact bytes already verified by certificates.rs.
    win(unsafe{CertAddEncodedCertificateToStore(store.0,encoding,der.as_ptr(),u32::try_from(der.len())?,CERT_STORE_ADD_USE_EXISTING,&mut added)})?;
    let added=Certificate(added);
    ensure!(!added.0.is_null(),"憑證存放區未回傳憑證");
    let context=unsafe{&*added.0};
    ensure!(!context.pbCertEncoded.is_null() && context.cbCertEncoded as usize==der.len() &&
        unsafe{std::slice::from_raw_parts(context.pbCertEncoded,der.len())}==der,"匯入憑證回讀不符");
    Ok(())
}
pub(super) fn install_current_user(der:&[u8])->Result<()>{
    let root_name=wide("ROOT")?;
    // This documented API uses the current user store. Never open LocalMachine.
    let store=unsafe{CertOpenSystemStoreW(0,root_name.as_ptr())};
    if store.is_null(){return Err(io::Error::last_os_error()).context("無法開啟 CurrentUser Root");}
    add_to_store(&Store(store),der)
}
#[cfg(test)]
mod tests{
    use super::*;
    use windows_sys::Win32::Security::Cryptography::{CertOpenStore,CERT_STORE_PROV_MEMORY,CERT_STORE_CREATE_NEW_FLAG};
    #[test]
    fn cryptoapi_import_idempotent_in_memory()->Result<()>{
        // Validate native encoding and readback without changing any trusted store.
        let certificate=rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?.cert;
        let store=unsafe{CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,CERT_STORE_CREATE_NEW_FLAG,std::ptr::null())};
        if store.is_null(){return Err(io::Error::last_os_error()).context("Unable to open in-memory test certificate store");}
        let store=Store(store);
        add_to_store(&store,certificate.der().as_ref())?;
        add_to_store(&store,certificate.der().as_ref())?;
        Ok(())
    }
}
