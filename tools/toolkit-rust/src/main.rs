#![cfg_attr(all(windows, feature = "gui", not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(feature = "gui")]
mod gui;
use clap::Parser;
use std::{path::PathBuf,time::Duration};
use vpn_network_toolkit_core::{mrs,providers::warp};

fn positive_timeout(value:&str)->Result<f64,String>{
    let n:f64=value.parse().map_err(|_|"Invalid timeout".to_owned())?;
    if n.is_finite() && n>0.0 && Duration::try_from_secs_f64(n).is_ok(){Ok(n)}
    else{Err("Timeout must be positive and finite".into())}
}

#[derive(Parser)]
#[command(about="VPN Network Toolkit — headless WARP and MRS")]
#[command(group(clap::ArgGroup::new("mode").required(true).args(["warp","mrs"])))]
struct Args{
    #[arg(long)]
    warp:bool,
    #[arg(long)]
    mrs:bool,
    #[arg(long,requires="warp",conflicts_with="mrs",help="Regenerate WARP only when network identity changes")]
    warp_network:bool,
    #[arg(long,help="Override the output directory for this run")]
    out_dir:Option<PathBuf>,
    #[arg(long,conflicts_with="mrs",value_parser=positive_timeout)]
    timeout:Option<f64>,
    #[arg(long,conflicts_with="mrs")]
    log_file:Option<PathBuf>,
}
fn elevated_dispatch()->Option<i32>{
    use vpn_network_toolkit_core::windows::{safe_paths,uwp};
    use std::path::Path;
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    let mode=args.first()?.to_str()?;
    let path=|i:usize|args.get(i).map(Path::new);
    let code=match mode{
        "--safe-paths-append"=>{
            if args.len()!=2{2}else{match args[1].to_str(){Some(v)=>if safe_paths::append_machine(v).is_ok(){0}else{1},None=>2}}
        },
        "--uwp-loopback-apply"=>{
            if args.len()!=4||args[2]!="--report"{2}else{uwp::elevated_apply(path(1).unwrap(),path(3).unwrap())}
        },
        "--uwp-loopback-remove"=>{
            if args.len()!=4||args[2]!="--report"{2}else{uwp::elevated_remove(path(1).unwrap(),path(3).unwrap())}
        },
        "--uwp-loopback-backup"=>{
            if args.len()!=6||args[2]!="--report"||args[4]!="--output"{2}else{uwp::elevated_backup(path(1).unwrap(),path(3).unwrap(),path(5).unwrap())}
        },
        _=>return None
    };
    Some(code)
}
fn main()->std::process::ExitCode{
    if let Some(code)=elevated_dispatch(){return std::process::ExitCode::from(code as u8);}
    #[cfg(feature = "gui")]
    if std::env::args_os().len()==1{
        return match gui::run(){Ok(())=>std::process::ExitCode::SUCCESS,Err(e)=>{eprintln!("{e:#}");std::process::ExitCode::FAILURE}};
    }
    let args=Args::parse();
    let code=if args.mrs{mrs::local::run_cli(args.out_dir.as_deref())}else{
        let root=args.out_dir.unwrap_or_else(||PathBuf::from(r"P:\Clash"));
        let timeout=Duration::from_secs_f64(args.timeout.unwrap_or(15.0));
        if args.warp_network{warp::run_warp_network_cli(&root,timeout,args.log_file.as_deref())}
        else{warp::run_warp_cli(&root,timeout,args.log_file.as_deref())}
    };
    std::process::ExitCode::from(code as u8)
}
