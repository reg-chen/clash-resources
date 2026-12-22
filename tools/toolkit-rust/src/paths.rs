//! Canonical Toolkit data locations, shared by GUI and headless operations.
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

fn appdata_base(variable: &str, fallback: &str) -> Result<PathBuf> {
    std::env::var_os(variable).filter(|v| !v.is_empty()).map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|p| p.join("AppData").join(fallback)))
        .with_context(|| format!("Cannot resolve {variable}"))
}
pub fn toolkit_root(base: &Path) -> PathBuf {
    base.join("reg-chen").join("VPN-Network-Toolkit")
}
pub fn local_root() -> Result<PathBuf> {
    Ok(toolkit_root(&appdata_base("LOCALAPPDATA", "Local")?))
}
pub fn roaming_base() -> Result<PathBuf> {
    appdata_base("APPDATA", "Roaming")
}
pub fn roaming_root() -> Result<PathBuf> {
    Ok(toolkit_root(&roaming_base()?))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_has_single_product_identity() {
        let base = Path::new("base");
        assert_eq!(toolkit_root(base), base.join("reg-chen").join("VPN-Network-Toolkit"));
    }
}
