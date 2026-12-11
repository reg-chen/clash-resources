use clap::Parser;
use std::{path::PathBuf,time::Duration};
use vpn_network_toolkit_core::{mrs,providers::warp};

fn positive_timeout(value:&str)->Result<f64,String>{
    let n:f64=value.parse().map_err(|_|"Invalid timeout".to_owned())?;
    if n.is_finite() && n>0.0 && Duration::try_from_secs_f64(n).is_ok(){Ok(n)}
    else{Err("Timeout must be positive and finite".into())}
}

#[derive(Parser)]
#[command(about="Native Toolkit migration preview — headless WARP and MRS")]
#[command(group(clap::ArgGroup::new("mode").required(true).args(["warp","mrs"])))]
struct Args{
    #[arg(long)]
    warp:bool,
    #[arg(long)]
    mrs:bool,
    #[arg(long,help="Override the output directory for this run")]
    out_dir:Option<PathBuf>,
    #[arg(long,conflicts_with="mrs",value_parser=positive_timeout)]
    timeout:Option<f64>,
    #[arg(long,conflicts_with="mrs")]
    log_file:Option<PathBuf>,
}
fn main()->std::process::ExitCode{
    let args=Args::parse();
    let code=if args.mrs{mrs::local::run_cli(args.out_dir.as_deref())}else{
        let root=args.out_dir.unwrap_or_else(||PathBuf::from(r"P:\Clash"));
        warp::run_warp_cli(&root,Duration::from_secs_f64(args.timeout.unwrap_or(15.0)),args.log_file.as_deref())
    };
    std::process::ExitCode::from(code as u8)
}
