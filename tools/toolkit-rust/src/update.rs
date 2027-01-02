//! Fixed-origin rolling Release updater. Detection and download are shared by
//! both entry points; the Windows adapter alone replaces the running image.
use anyhow::{ensure, Context, Result};
use reqwest::blocking::{Client, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path, time::Duration};

#[cfg(any(windows, test))]
use std::io::{Seek, SeekFrom, Write};

const API: &str = "https://api.github.com/repos/reg-chen/clash-resources/releases/tags/latest";
const DOWNLOAD: &str = "https://github.com/reg-chen/clash-resources/releases/download/latest/";
const EXE: &str = "VPN-Network-Toolkit.exe";
const SUMS: &str = "SHA256SUMS";
const MAX_EXE: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: String,
    assets: Vec<Asset>,
}
#[derive(Clone, Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}
struct Release {
    executable: Asset,
    #[cfg_attr(not(windows), allow(dead_code))]
    sums: Asset,
    published_at: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub installed_sha256: String,
    pub sha256: String,
    pub size: u64,
    pub published_at: String,
}

fn client() -> Result<Client> {
    client_with_timeout(Duration::from_secs(180))
}
fn client_with_timeout(timeout: Duration) -> Result<Client> {
    Ok(Client::builder()
        .user_agent("VPN-Network-Toolkit/Release-Update")
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() < 6
                && url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.port_or_known_default() == Some(443)
                && matches!(
                    url.host_str(),
                    Some(
                        "github.com"
                            | "api.github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                attempt.follow()
            } else {
                attempt.error("Unexpected Release redirect")
            }
        }))
        .build()?)
}

pub(crate) fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn digest(asset: &Asset) -> Result<String> {
    let hash = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("Release asset has no SHA-256 digest")?;
    ensure!(valid_sha256(hash), "Invalid Release digest");
    Ok(hash.to_ascii_lowercase())
}
fn select_asset(assets: &[Asset], name: &str, limit: u64) -> Result<Asset> {
    let mut matching = assets.iter().filter(|a| a.name == name);
    let asset = matching.next().context("Release asset is missing")?;
    ensure!(matching.next().is_none(), "Duplicate Release asset");
    ensure!(
        asset.size > 0 && asset.size <= limit,
        "Invalid Release asset size"
    );
    ensure!(
        asset.browser_download_url == format!("{DOWNLOAD}{name}"),
        "Unexpected Release asset URL"
    );
    digest(asset)?;
    Ok(asset.clone())
}
fn parse_release(bytes: &[u8]) -> Result<Release> {
    let meta: GitHubRelease =
        serde_json::from_slice(bytes).context("Invalid GitHub Release response")?;
    ensure!(
        meta.tag_name == "latest" && !meta.draft && !meta.prerelease,
        "Not a published Toolkit Release"
    );
    Ok(Release {
        executable: select_asset(&meta.assets, EXE, MAX_EXE)?,
        sums: select_asset(&meta.assets, SUMS, 4096)?,
        published_at: meta.published_at,
    })
}
fn bounded_read(mut response: Response, limit: u64) -> Result<Vec<u8>> {
    if let Some(size) = response.content_length() {
        ensure!(size <= limit, "Response exceeds expected size");
    }
    let mut data = Vec::new();
    response.by_ref().take(limit + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "Response exceeds expected size");
    Ok(data)
}
fn release(client: &Client) -> Result<Release> {
    let res = client
        .get(API)
        .header("Accept", "application/vnd.github+json")
        .header("Cache-Control", "no-cache")
        .send()?
        .error_for_status()?;
    parse_release(&bounded_read(res, 256 * 1024)?)
}
fn sha256_reader(reader: &mut impl Read) -> Result<String> {
    let mut sha = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    Ok(format!("{:x}", sha.finalize()))
}
pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    sha256_reader(&mut File::open(path)?)
}
fn info(release: &Release, installed: &Path) -> Result<UpdateInfo> {
    let installed_sha256 = sha256_file(installed)?;
    let sha256 = digest(&release.executable)?;
    Ok(UpdateInfo {
        available: installed_sha256 != sha256,
        installed_sha256,
        sha256,
        size: release.executable.size,
        published_at: release.published_at.clone(),
    })
}
pub fn check() -> Result<UpdateInfo> {
    ensure!(cfg!(windows), "自我更新僅支援 Windows Toolkit");
    let client = client()?;
    let installed = std::env::current_exe()?;
    let installed_sha256 = sha256_file(&installed)?;
    let probe = latest_checksum(&client)?;
    if installed_sha256 == probe.hash {
        return Ok(UpdateInfo {
            available: false,
            installed_sha256,
            sha256: probe.hash,
            size: std::fs::metadata(installed)?.len(),
            published_at: String::new(),
        });
    }
    let latest = checked_release(&client, &probe)?;
    info(&latest, &installed)
}
struct ChecksumProbe {
    hash: String,
    bytes: Vec<u8>,
}
fn latest_checksum(client: &Client) -> Result<ChecksumProbe> {
    let response = client
        .get(format!("{DOWNLOAD}{SUMS}"))
        .header("Cache-Control", "no-cache")
        .send()?
        .error_for_status()?;
    let bytes = bounded_read(response, 4096)?;
    Ok(ChecksumProbe {
        hash: checksum(&bytes)?,
        bytes,
    })
}
fn verify_sums(release: &Release, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() as u64 == release.sums.size,
        "Incomplete SHA256SUMS"
    );
    ensure!(
        sha256_reader(&mut &*bytes)? == digest(&release.sums)?,
        "SHA256SUMS digest mismatch"
    );
    ensure!(
        checksum(bytes)? == digest(&release.executable)?,
        "Release metadata and SHA256SUMS disagree"
    );
    Ok(())
}
fn checked_release(client: &Client, probe: &ChecksumProbe) -> Result<Release> {
    let latest = release(client)?;
    ensure!(
        digest(&latest.executable)? == probe.hash,
        "Release 已變更，請重新檢查更新"
    );
    verify_sums(&latest, &probe.bytes)?;
    Ok(latest)
}
fn checksum(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).context("Invalid SHA256SUMS encoding")?;
    let rows: Vec<_> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    ensure!(rows.len() == 1, "Expected exactly one executable checksum");
    let mut fields = rows[0].split_whitespace();
    let hash = fields.next().context("Missing checksum")?;
    ensure!(valid_sha256(hash), "Invalid executable checksum");
    ensure!(
        fields.next().map(|s| s.trim_start_matches('*')) == Some(EXE) && fields.next().is_none(),
        "Unexpected checksum filename"
    );
    Ok(hash.to_ascii_lowercase())
}
#[cfg(any(windows, test))]
fn verify_pe(file: &mut File) -> Result<()> {
    let mut dos = [0u8; 64];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut dos)?;
    ensure!(
        &dos[..2] == b"MZ",
        "Downloaded file is not a Windows executable"
    );
    let offset = u32::from_le_bytes(dos[60..64].try_into()?) as u64;
    ensure!(offset >= 64 && offset <= 1024 * 1024, "Invalid PE header");
    file.seek(SeekFrom::Start(offset))?;
    let mut pe = [0u8; 6];
    file.read_exact(&mut pe)?;
    ensure!(
        &pe[..4] == b"PE\0\0" && u16::from_le_bytes([pe[4], pe[5]]) == 0x8664,
        "Expected Windows x64 executable"
    );
    Ok(())
}
#[cfg(any(windows, test))]
fn copy_verified(
    reader: &mut impl Read,
    writer: &mut impl Write,
    size: u64,
    expected: &str,
) -> Result<()> {
    let mut sha = Sha256::new();
    let mut written = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written = written
            .checked_add(n as u64)
            .context("Download size overflow")?;
        ensure!(written <= size, "Download is larger than Release asset");
        sha.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
    }
    ensure!(written == size, "Incomplete Release download");
    ensure!(
        format!("{:x}", sha.finalize()) == expected,
        "Release SHA-256 mismatch"
    );
    writer.flush()?;
    Ok(())
}
#[cfg(any(windows, test))]
fn download(client: &Client, release: &Release, path: &Path) -> Result<()> {
    let sums = bounded_read(
        client
            .get(&release.sums.browser_download_url)
            .send()?
            .error_for_status()?,
        release.sums.size,
    )?;
    verify_sums(release, &sums)?;
    download_executable(client, release, path)
}
/// The caller has already verified SHA256SUMS against the Release metadata.
#[cfg(any(windows, test))]
fn download_executable(client: &Client, release: &Release, path: &Path) -> Result<()> {
    let expected = digest(&release.executable)?;
    let mut res = client
        .get(&release.executable.browser_download_url)
        .send()?
        .error_for_status()?;
    if let Some(size) = res.content_length() {
        ensure!(
            size == release.executable.size,
            "Release download size changed"
        );
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    copy_verified(&mut res, &mut file, release.executable.size, &expected)?;
    verify_pe(&mut file)?;
    file.sync_all()?;
    Ok(())
}
/// No URL or path comes from the renderer. Recheck the selected digest when
/// the user approves, so a newer rolling release never changes the selection.
pub fn install(expected: &str, restart: bool) -> Result<bool> {
    ensure!(valid_sha256(expected), "Invalid selected Release digest");
    #[cfg(windows)]
    {
        let client = client()?;
        let latest = release(&client)?;
        let target = dunce::canonicalize(std::env::current_exe()?)?;
        let selected = info(&latest, &target)?;
        if !selected.available {
            return Ok(false);
        }
        ensure!(
            selected.sha256 == expected,
            "Release 已變更，請重新檢查更新"
        );
        crate::windows::update::stage(&target, &selected, restart, |path| {
            download(&client, &latest, path)
        })?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = restart;
        anyhow::bail!("自我更新僅支援 Windows Toolkit")
    }
}
mod scheduled;
pub use scheduled::{
    after_scheduled_task, auto_update as auto_update_scheduler, install_pair,
    save_auto_update as save_auto_update_scheduler, PairUpdateResult,
};

pub fn auto_check(config: &serde_json::Map<String, serde_json::Value>) -> bool {
    config
        .get("auto_check_update")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}
pub fn save_auto_check(value: bool) -> Result<()> {
    let mut config = crate::settings::load_settings()?;
    config.insert("auto_check_update".into(), serde_json::json!(value));
    crate::settings::save_settings(&config)
}
#[cfg(windows)]
pub fn result_status() -> Option<serde_json::Value> {
    crate::windows::update::result_status()
}
#[cfg(not(windows))]
pub fn result_status() -> Option<serde_json::Value> {
    None
}
#[cfg(windows)]
pub fn internal_dispatch() -> Option<i32> {
    crate::windows::update::dispatch()
}
#[cfg(not(windows))]
pub fn internal_dispatch() -> Option<i32> {
    None
}
#[cfg(windows)]
pub fn cleanup_after_restart() -> bool {
    crate::windows::update::cleanup_after_restart()
}
#[cfg(not(windows))]
pub fn cleanup_after_restart() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta() -> serde_json::Value {
        let a = "ab".repeat(32);
        serde_json::json!({"tag_name":"latest","draft":false,"prerelease":false,"published_at":"2027-01-01T00:00:00Z",
            "assets":[{"name":EXE,"size":100,"digest":format!("sha256:{a}"),"browser_download_url":format!("{DOWNLOAD}{EXE}")},
            {"name":SUMS,"size":90,"digest":format!("sha256:{a}"),"browser_download_url":format!("{DOWNLOAD}{SUMS}")}]})
    }
    #[test]
    fn only_expected_published_release_and_assets() {
        let good = meta();
        assert!(parse_release(&serde_json::to_vec(&good).unwrap()).is_ok());
        for (path, value) in [
            ("/draft", serde_json::json!(true)),
            ("/prerelease", serde_json::json!(true)),
            ("/tag_name", serde_json::json!("other")),
            ("/assets/0/digest", serde_json::Value::Null),
            (
                "/assets/0/browser_download_url",
                serde_json::json!("https://example.com/a.exe"),
            ),
            ("/assets/0/size", serde_json::json!(MAX_EXE + 1)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(
                parse_release(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "{path}"
            );
        }
        let mut duplicate = good.clone();
        duplicate["assets"]
            .as_array_mut()
            .unwrap()
            .push(good["assets"][0].clone());
        assert!(parse_release(&serde_json::to_vec(&duplicate).unwrap()).is_err());
    }
    #[test]
    fn checksum_probe_must_match_both_release_assets() {
        let mut data = meta();
        let sums = format!("{}  {EXE}\n", "ab".repeat(32)).into_bytes();
        data["assets"][1]["size"] = serde_json::json!(sums.len());
        data["assets"][1]["digest"] = serde_json::json!(format!(
            "sha256:{}",
            sha256_reader(&mut sums.as_slice()).unwrap()
        ));
        let parsed = parse_release(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(verify_sums(&parsed, &sums).is_ok());
        let mut corrupt = sums.clone();
        corrupt[0] = b'c';
        assert!(verify_sums(&parsed, &corrupt).is_err());
        data["assets"][0]["digest"] = serde_json::json!(format!("sha256:{}", "cd".repeat(32)));
        let changed = parse_release(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(verify_sums(&changed, &sums).is_err());
    }
    #[test]
    fn checksum_is_strict_and_streaming_download_rejects_corruption() {
        let bytes = b"portable executable";
        let hash = format!("{:x}", Sha256::digest(bytes));
        assert_eq!(
            checksum(format!("{hash}  {EXE}\n").as_bytes()).unwrap(),
            hash
        );
        assert!(checksum(format!("{hash} other.exe").as_bytes()).is_err());
        assert!(checksum(format!("{hash} {EXE}\n{hash} {EXE}").as_bytes()).is_err());
        let mut output = Vec::new();
        copy_verified(
            &mut bytes.as_slice(),
            &mut output,
            bytes.len() as u64,
            &hash,
        )
        .unwrap();
        assert_eq!(output, bytes);
        assert!(copy_verified(
            &mut bytes.as_slice(),
            &mut Vec::new(),
            bytes.len() as u64 - 1,
            &hash
        )
        .is_err());
        assert!(copy_verified(
            &mut bytes.as_slice(),
            &mut Vec::new(),
            bytes.len() as u64 + 1,
            &hash
        )
        .is_err());
        assert!(copy_verified(
            &mut bytes.as_slice(),
            &mut Vec::new(),
            bytes.len() as u64,
            &"00".repeat(32)
        )
        .is_err());
    }
    #[test]
    #[ignore = "explicit network verification; never used in normal CI"]
    fn live_release_download_verifies_without_installing() {
        let client = client().unwrap();
        let latest = release(&client).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("verified.exe");
        download(&client, &latest, &target).unwrap();
        assert_eq!(
            sha256_file(&target).unwrap(),
            digest(&latest.executable).unwrap()
        );
    }
    #[test]
    fn validates_windows_x64_pe_header() {
        let mut f = tempfile::tempfile().unwrap();
        let mut data = [0u8; 70];
        data[..2].copy_from_slice(b"MZ");
        data[60..64].copy_from_slice(&64u32.to_le_bytes());
        data[64..68].copy_from_slice(b"PE\0\0");
        data[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        f.write_all(&data).unwrap();
        assert!(verify_pe(&mut f).is_ok());
        f.seek(SeekFrom::Start(68)).unwrap();
        f.write_all(&0x014cu16.to_le_bytes()).unwrap();
        assert!(verify_pe(&mut f).is_err());
    }
    #[test]
    fn executable_hash_not_fixed_version_decides_availability() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(EXE);
        std::fs::write(&exe, b"installed").unwrap();
        let mut data = meta();
        data["assets"][0]["digest"] =
            serde_json::json!(format!("sha256:{}", sha256_file(&exe).unwrap()));
        let parsed = parse_release(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(!info(&parsed, &exe).unwrap().available);
        std::fs::write(&exe, b"different build").unwrap();
        assert!(info(&parsed, &exe).unwrap().available);
        assert!(!auto_check(&serde_json::Map::new()));
    }
}
