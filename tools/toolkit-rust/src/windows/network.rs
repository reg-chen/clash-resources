//! Connected WLAN profile identity, without BSSID or location permission.
use anyhow::Result;
#[cfg(windows)]
pub(crate) fn wifi_profiles()->Result<Vec<String>>{
    std::thread::spawn(||->Result<Vec<String>>{
        use windows::{Networking::Connectivity::{NetworkInformation,NetworkConnectivityLevel},
            Win32::System::WinRT::{RoInitialize,RoUninitialize,RO_INIT_MULTITHREADED}};
        struct Runtime;
        impl Drop for Runtime{fn drop(&mut self){unsafe{RoUninitialize();}}}
        unsafe{RoInitialize(RO_INIT_MULTITHREADED)?;}
        let _runtime=Runtime;
        let profiles=NetworkInformation::GetConnectionProfiles()?;
        let mut names=Vec::new();
        for i in 0..profiles.Size()?{
            let profile=profiles.GetAt(i)?;
            if profile.IsWlanConnectionProfile()? && profile.GetNetworkConnectivityLevel()?!=NetworkConnectivityLevel::None{
                names.push(profile.ProfileName()?.to_string());
            }
        }
        names.sort();names.dedup();
        Ok(names)
    }).join().map_err(|_|anyhow::anyhow!("Windows 網路設定檔查詢執行緒異常"))?
}
#[cfg(not(windows))]
pub(crate) fn wifi_profiles()->Result<Vec<String>>{anyhow::bail!("網路變更更新僅支援 Windows")}
