//! Compatibility with the existing current-user Windows DPAPI profile.
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::{Zeroize, Zeroizing};

fn validate(secret: &str) -> Result<()> {
    ensure!(secret.bytes().all(|b| (32..=126).contains(&b)), "Secret 必須是可列印 ASCII 字元。");
    Ok(())
}

pub fn protect_secret(secret: &str) -> Result<String> {
    validate(secret)?;
    if secret.is_empty() { return Ok(String::new()); }
    Ok(STANDARD.encode(dpapi(secret.as_bytes(), false)?))
}

pub fn unprotect_secret(value: &str) -> Result<Zeroizing<String>> {
    if value.is_empty() { return Ok(Zeroizing::new(String::new())); }
    let decode = || -> Result<Zeroizing<String>> {
        let bytes = STANDARD.decode(value)?;
        let plain = dpapi(&bytes, true)?;
        let secret = Zeroizing::new(std::str::from_utf8(&plain)?.to_owned());
        validate(&secret)?;
        Ok(secret)
    };
    decode().map_err(|_| anyhow::anyhow!("無法解密 Controller Secret，請重新輸入。"))
}

/// DPAPI with UTF-8 support for account credentials (not the ASCII-only Controller contract).
pub fn protect_account(value: &str) -> Result<String> {
    if value.is_empty() { return Ok(String::new()); }
    ensure!(value.len() <= 16384 && !value.contains('\0'), "Invalid account credential");
    Ok(STANDARD.encode(dpapi(value.as_bytes(), false)?))
}
pub fn unprotect_account(value: &str) -> Result<Zeroizing<String>> {
    if value.is_empty() { return Ok(Zeroizing::new(String::new())); }
    let decode = || -> Result<Zeroizing<String>> {
        let raw = dpapi(&STANDARD.decode(value)?, true)?;
        Ok(Zeroizing::new(std::str::from_utf8(&raw)?.to_owned()))
    };
    decode().map_err(|_| anyhow::anyhow!("無法解密已儲存帳密，請重新輸入。"))
}

#[cfg(not(windows))]
fn dpapi(_: &[u8], _: bool) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::bail!("Secret 的 DPAPI 保存僅支援 Windows。")
}

#[cfg(windows)]
fn dpapi(data: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN},
    };
    use zeroize::Zeroize;
    let mut input = Zeroizing::new(data.to_vec());
    let source = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len())?,
        pbData: input.as_mut_ptr(),
    };
    struct Output(CRYPT_INTEGER_BLOB);
    impl Drop for Output {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                unsafe {
                    std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                    LocalFree(self.0.pbData.cast());
                }
            }
        }
    }
    let mut output = Output(CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() });
    // No LOCAL_MACHINE flag: same Windows user and no UI prompt.
    let ok = unsafe {
        if decrypt {
            CryptUnprotectData(&source, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output.0)
        } else {
            CryptProtectData(&source, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output.0)
        }
    };
    ensure!(ok != 0, "無法讀寫目前 Windows 使用者的 DPAPI Secret。");
    if output.0.cbData == 0 { return Ok(Zeroizing::new(Vec::new())); }
    ensure!(!output.0.pbData.is_null(), "Invalid DPAPI output");
    Ok(Zeroizing::new(unsafe {
        std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize).to_vec()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_and_invalid() {
        assert_eq!(protect_secret("").unwrap(), "");
        assert_eq!(unprotect_secret("").unwrap().as_str(), "");
        assert!(protect_secret("secret\n").is_err());
        assert!(unprotect_secret("invalid").is_err());
    }
    #[cfg(windows)]
    #[test]
    fn current_user_roundtrip() -> Result<()> {
        let encrypted = protect_secret("test-secret-32!")?;
        assert_ne!(encrypted, "test-secret-32!");
        assert_eq!(unprotect_secret(&encrypted)?.as_str(), "test-secret-32!");
        Ok(())
    }
}

/// Guard temporary portable backup JSON, including early error paths.
/// JSON field names are schema/metadata; credential string values are wiped.
pub(crate) struct SensitiveJson(serde_json::Value);
impl SensitiveJson {
    pub(crate) fn new(value: serde_json::Value) -> Self { Self(value) }
    pub(crate) fn into_value(mut self) -> serde_json::Value { std::mem::take(&mut self.0) }
}
impl std::ops::Deref for SensitiveJson {
    type Target = serde_json::Value;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl std::ops::DerefMut for SensitiveJson {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}
fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(fields) => fields.values_mut().for_each(wipe_json),
        _ => {}
    }
}
impl Drop for SensitiveJson {
    fn drop(&mut self) { wipe_json(&mut self.0); }
}
#[cfg(test)]
#[test]
fn nested_json_credential_values_are_wiped() {
    let mut value = serde_json::json!({"accounts":[{"password":"secret"}],"controller":"token"});
    wipe_json(&mut value);
    assert_eq!(value, serde_json::json!({"accounts":[{"password":""}],"controller":""}));
}
