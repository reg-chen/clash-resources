use clap::Parser;
use std::{path::PathBuf, time::Duration};
use vpn_network_toolkit_core::workflow;

fn positive_timeout(value: &str) -> Result<f64, String> {
    let n: f64 = value.parse().map_err(|_| "Invalid timeout".to_owned())?;
    if n.is_finite() && n > 0.0 && Duration::try_from_secs_f64(n).is_ok() {
        Ok(n)
    } else {
        Err("Timeout must be positive and finite".into())
    }
}

#[derive(Parser)]
#[command(about = "Native Toolkit migration preview — WARP headless only")]
struct Args {
    #[arg(long, required = true)]
    warp: bool,
    #[arg(long, default_value = r"P:\Clash")]
    out_dir: PathBuf,
    #[arg(long, default_value = "15.0", value_parser = positive_timeout)]
    timeout: f64,
    #[arg(long)]
    log_file: Option<PathBuf>,
}

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    let code = workflow::run_warp_cli(&args.out_dir, Duration::from_secs_f64(args.timeout), args.log_file.as_deref());
    std::process::ExitCode::from(code as u8)
}
