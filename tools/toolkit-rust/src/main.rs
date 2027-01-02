#![cfg_attr(all(windows, feature = "gui", not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(feature = "gui")]
mod gui;
use clap::Parser;
use std::{path::PathBuf,time::Duration};
use vpn_network_toolkit_core::{mrs,providers::warp,settings::output::{self,OutputDirectoryUpdate},logging::{Capture,LogKind,Sink}};

fn positive_timeout(value:&str)->Result<f64,String>{
    let n:f64=value.parse().map_err(|_|"Invalid timeout".to_owned())?;
    if n.is_finite() && n>0.0 && Duration::try_from_secs_f64(n).is_ok(){Ok(n)}
    else{Err("Timeout must be positive and finite".into())}
}

#[derive(Parser)]
#[command(about="VPN Network Toolkit — headless WARP, MRS, output settings and self-update")]
#[command(group(clap::ArgGroup::new("mode").required(true).multiple(true).args(["warp","mrs","set_dir","set_pia_dir","set_surfshark_dir","set_warp_dir","set_mrs_dir","set_doh_dir","set_warp_port","check_update","update"])))]
#[command(group(clap::ArgGroup::new("set_dirs").multiple(true).args(["set_dir","set_pia_dir","set_surfshark_dir","set_warp_dir","set_mrs_dir","set_doh_dir"])))]
struct Args{
    #[arg(long,conflicts_with_all=["mrs","set_dirs","set_warp_port"])]
    warp:bool,
    #[arg(long,conflicts_with_all=["set_dirs","set_warp_port"])]
    mrs:bool,
    #[arg(long,value_name="DIR",conflicts_with_all=["set_pia_dir","set_surfshark_dir","set_warp_dir","set_mrs_dir","set_doh_dir"],help="Save a common directory for all five outputs")]
    set_dir:Option<String>,
    #[arg(long,value_name="DIR",help="Save the PIA output directory")]
    set_pia_dir:Option<String>,
    #[arg(long,value_name="DIR",help="Save the Surfshark output directory")]
    set_surfshark_dir:Option<String>,
    #[arg(long,value_name="DIR",help="Save the WARP output directory")]
    set_warp_dir:Option<String>,
    #[arg(long,value_name="DIR",help="Save the MRS output directory")]
    set_mrs_dir:Option<String>,
    #[arg(long,value_name="DIR",help="Save the DNS / TLS certificate directory")]
    set_doh_dir:Option<String>,
    #[arg(long,requires="warp",conflicts_with="mrs",help="Regenerate WARP only when network identity changes")]
    warp_network:bool,
    #[arg(long,requires="warp",conflicts_with_all=["warp_network","mrs","set_dirs","set_warp_port"],help="Override the approved WARP UDP port for this manual run")]
    warp_port:Option<warp::WarpPort>,
    #[arg(long,conflicts_with_all=["warp","mrs","set_dirs","out_dir","timeout","log_file"],help="Save approved WARP UDP port without generating a key")]
    set_warp_port:Option<warp::WarpPort>,
    #[arg(long,conflicts_with_all=["update","warp","mrs","set_dirs","set_warp_port","out_dir","timeout","log_file"],help="Check the official Toolkit Release by SHA-256")]
    check_update:bool,
    #[arg(long,conflicts_with_all=["check_update","warp","mrs","set_dirs","set_warp_port","out_dir","timeout","log_file"],help="Download, verify and replace this Toolkit after it exits")]
    update:bool,
    #[arg(long,conflicts_with="set_dirs",help="Override the output directory for this run")]
    out_dir:Option<PathBuf>,
    #[arg(long,conflicts_with_all=["mrs","set_dirs"],value_parser=positive_timeout)]
    timeout:Option<f64>,
    #[arg(long,conflicts_with_all=["mrs","set_dirs"])]
    log_file:Option<PathBuf>,
}
impl Args{
    fn output_update(&self)->Option<OutputDirectoryUpdate>{
        if let Some(root)=&self.set_dir{return Some(OutputDirectoryUpdate::unified(root.clone()));}
        if self.set_pia_dir.is_none()&&self.set_surfshark_dir.is_none()&&self.set_warp_dir.is_none()&&self.set_mrs_dir.is_none()&&self.set_doh_dir.is_none(){return None;}
        Some(OutputDirectoryUpdate{pia:self.set_pia_dir.clone(),surfshark:self.set_surfshark_dir.clone(),warp:self.set_warp_dir.clone(),mrs:self.set_mrs_dir.clone(),doh:self.set_doh_dir.clone()})
    }
}
fn save_setting_cli(operation:impl FnOnce()->anyhow::Result<String>)->i32{
    let mut log=match Capture::open(LogKind::Settings,None,false,|_|{}){
        Ok(log)=>log,
        Err(error)=>{eprintln!("Settings log: {error:#}");return 2;}
    };
    match operation(){
        Ok(message)=>{
            let _=log.emit(&message);
            println!("{message}");
            0
        },
        Err(error)=>{
            let message=format!("[ERROR] {error:#}");
            let _=log.emit(&message);
            eprintln!("{message}");
            1
        }
    }
}
fn save_output_cli(update:OutputDirectoryUpdate)->i32{
    save_setting_cli(||{output::save_update(update)?;Ok("輸出目錄設定已儲存；未指定的欄位保持不變。".into())})
}
fn save_warp_port_cli(port:warp::WarpPort)->i32{
    save_setting_cli(||{vpn_network_toolkit_core::settings::save_warp_port(port)?;Ok(format!("WARP UDP port {} 已儲存",port.number()))})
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
fn update_cli(install:bool)->i32{
    use vpn_network_toolkit_core::update;
    let mut log=match Capture::open(LogKind::Update,None,false,|_|{}){
        Ok(log)=>log,
        Err(error)=>{eprintln!("Update log: {error:#}");return 2;}
    };
    let mut emit=|message:&str|->anyhow::Result<()>{
        println!("{message}");
        log.emit(message)
    };
    match (||->anyhow::Result<()>{
        let release=update::check()?;
        if !release.available{emit("目前已是最新版本")?;return Ok(());}
        emit(&format!("有更新：{} ({} bytes, SHA-256 {})",release.published_at,release.size,release.sha256))?;
        if install{
            if update::install(&release.sha256,false)?{emit("已驗證更新，將於程式退出後替換執行檔。")?;}
            else{emit("目前已是最新版本")?;}
        }
        Ok(())
    })(){Ok(())=>0,Err(error)=>{let _=emit(&format!("[ERROR] {error:#}"));1}}
}
fn main()->std::process::ExitCode{
    if let Some(code)=vpn_network_toolkit_core::update::internal_dispatch(){return std::process::ExitCode::from(code as u8);}
    if let Some(code)=elevated_dispatch(){return std::process::ExitCode::from(code as u8);}
    #[cfg(feature = "gui")]
    if std::env::args_os().len()==1||vpn_network_toolkit_core::update::cleanup_after_restart(){
        return match gui::run(){Ok(())=>std::process::ExitCode::SUCCESS,Err(e)=>{eprintln!("{e:#}");std::process::ExitCode::FAILURE}};
    }
    let args=Args::parse();
    let code=if args.check_update||args.update{update_cli(args.update)}else if let Some(port)=args.set_warp_port{save_warp_port_cli(port)}else if let Some(update)=args.output_update(){save_output_cli(update)}else if args.mrs{mrs::local::run_cli(args.out_dir.as_deref())}else{
        let timeout=Duration::from_secs_f64(args.timeout.unwrap_or(15.0));
        if args.warp_network{warp::run_warp_network_cli(args.out_dir.as_deref(),timeout,args.log_file.as_deref())}
        else{warp::run_warp_cli(args.out_dir.as_deref(),timeout,args.log_file.as_deref(),args.warp_port)}
    };
    if args.mrs || args.warp {
        vpn_network_toolkit_core::update::after_scheduled_task();
    }
    std::process::ExitCode::from(code as u8)
}

#[cfg(test)]
mod cli_tests{
    use super::*;
    #[test]
    fn self_update_cli_has_explicit_exclusive_modes(){
        let check=Args::try_parse_from(["tool","--check-update"]).unwrap();
        assert!(check.check_update&&!check.update);
        let install=Args::try_parse_from(["tool","--update"]).unwrap();
        assert!(install.update&&!install.check_update);
        for invalid in [vec!["tool","--update","--check-update"],vec!["tool","--update","--warp"],vec!["tool","--check-update","--mrs"],vec!["tool","--update","--set-dir","temp"],vec!["tool","--update","--out-dir","temp"]]{
            assert!(Args::try_parse_from(invalid.clone()).is_err(),"{invalid:?}");
        }
    }
    #[test]
    fn manual_warp_port_is_only_an_approved_override(){
        for port in warp::PORTS{
            let port_string=port.to_string();
            let args=Args::try_parse_from(["tool","--warp","--warp-port",&port_string]).unwrap();
            assert_eq!(args.warp_port.unwrap().number(),port);
        }
        let saved=Args::try_parse_from(["tool","--set-warp-port","4500"]).unwrap();
        assert_eq!(saved.set_warp_port.unwrap().number(),4500);
        for invalid in [vec!["tool","--warp","--warp-port","53"],vec!["tool","--mrs","--warp-port","4500"],vec!["tool","--warp","--warp-network","--warp-port","4500"],vec!["tool","--set-warp-port","80"],vec!["tool","--warp","--set-warp-port","4500"]]{
            assert!(Args::try_parse_from(invalid.clone()).is_err(),"{invalid:?}");
        }
    }
    #[test]
    fn output_settings_modes_are_explicit(){
        let common=Args::try_parse_from(["tool","--set-dir","P:\\Clash"]).unwrap().output_update().unwrap();
        assert_eq!(common.pia.as_deref(),Some(r"P:\Clash"));
        assert_eq!(common.doh.as_deref(),common.pia.as_deref());
        let partial=Args::try_parse_from(["tool","--set-warp-dir","D:\\Warp","--set-mrs-dir","D:\\MRS"]).unwrap().output_update().unwrap();
        assert_eq!(partial.warp.as_deref(),Some(r"D:\Warp"));
        assert_eq!(partial.mrs.as_deref(),Some(r"D:\MRS"));
        assert!(partial.pia.is_none()&&partial.doh.is_none());
        let run=Args::try_parse_from(["tool","--mrs","--out-dir","D:\\MRS"]).unwrap();
        assert!(run.mrs&&run.output_update().is_none());
        for invalid in [
            vec!["tool","--set-dir","P:\\Clash","--set-pia-dir","D:\\PIA"],
            vec!["tool","--warp","--set-warp-dir","D:\\Warp"],
            vec!["tool","--set-mrs-dir","D:\\MRS","--out-dir","D:\\MRS"],
            vec!["tool","--mrs","--warp"],
        ]{assert!(Args::try_parse_from(invalid).is_err());}
    }
}
