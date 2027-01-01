//! Cloudflare WARP provider and its shared GUI/headless workflow.
mod generator;
mod workflow;
mod network;

// Cloudflare's documented WireGuard ingress UDP default and fallback ports.
// https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/
pub const PORTS: [u16; 4] = [2408, 500, 1701, 4500];
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct WarpPort(u16);
impl WarpPort {
    pub fn number(self) -> u16 { self.0 }
}
impl Default for WarpPort {
    fn default() -> Self { Self(PORTS[0]) }
}
impl TryFrom<u16> for WarpPort {
    type Error = String;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if PORTS.contains(&value) { Ok(Self(value)) }
        else { Err(format!("Unsupported Cloudflare WARP UDP port: {value}; choose one of {PORTS:?}")) }
    }
}
impl From<WarpPort> for u16 {
    fn from(port: WarpPort) -> Self { port.0 }
}
impl std::str::FromStr for WarpPort {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value.parse::<u16>().map_err(|_| "Invalid WARP UDP port".to_owned())?)
    }
}

pub use generator::{build_provider_yaml, generate, register, split_endpoint, Registration};
pub use workflow::{generate_warp, run_warp_cli, run_warp_network_cli, WarpOutcome};
pub(crate) use workflow::clear_network_state;
