//! Cloudflare WARP provider and its shared GUI/headless workflow.
mod generator;
mod workflow;
pub use generator::{build_provider_yaml, generate, register, split_endpoint, Registration};
pub use workflow::{generate_warp, run_warp_cli, WarpOutcome};
