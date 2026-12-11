use anyhow::{bail,ensure,Context,Result};
use std::{path::{Path,PathBuf},io::{self,Write}};
use mrs_builder::{public,cdn,logging::Sink};

struct Console;
impl Sink for Console{
    fn emit(&mut self,message:&str)->Result<()>{writeln!(io::stdout().lock(),"{message}")?;Ok(())}
}
fn usage(){println!("mrs-builder {}\n  refresh <repo-root> <mihomo>\n  verify <repo-root>\n  snapshot-check <repo-root> <mihomo>\n  purge <paths-file> [--verify-domain]",env!("CARGO_PKG_VERSION"));}
fn run()->Result<()>{
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    match args.first().and_then(|a|a.to_str()){
        Some("--help"|"help")|None=>usage(),
        Some("--version")=>println!("mrs-builder {}",env!("CARGO_PKG_VERSION")),
        Some("refresh"|"snapshot-check")=>{
            ensure!(args.len()==3,"Expected repository root and Mihomo executable");
            let root=std::fs::canonicalize(Path::new(&args[1]))?;
            let compiler=std::fs::canonicalize(Path::new(&args[2]))?;
            public::build_public(&root,&compiler,args[0]=="snapshot-check",&mut Console)?;
        }
        Some("verify")=>{
            ensure!(args.len()==2,"Expected repository root");
            public::verify(&std::fs::canonicalize(Path::new(&args[1]))?,true)?;
        }
        Some("purge")=>{
            ensure!(args.len()==2 || (args.len()==3 && args[2]=="--verify-domain"),"Expected paths file [--verify-domain]");
            let repo=std::env::var("GITHUB_REPOSITORY").context("GITHUB_REPOSITORY missing")?;
            cdn::run(&PathBuf::from(&args[1]),&repo,args.len()==3)?;
        }
        _=>bail!("Unknown command; use --help"),
    }
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("ERROR: {e:#}");std::process::exit(1)}}
