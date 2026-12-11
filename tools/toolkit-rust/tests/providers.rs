use anyhow::Result;
use std::{fs,io::Write,path::Path};
use vpn_network_toolkit_core::{logging::Sink,providers::{pia,surfshark}};
struct Log;
impl Sink for Log{fn emit(&mut self,_:&str)->Result<()>{Ok(())}}
fn bundle(path:&Path,entries:&[(&str,&str)])->Result<()>{
    let mut zip=zip::ZipWriter::new(fs::File::create(path)?);
    for (name,text) in entries{
        zip.start_file(*name,zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated))?;
        zip.write_all(text.as_bytes())?;
    }
    zip.finish()?;
    Ok(())
}
#[test]
fn providers_share_layout_but_not_payloads()->Result<()>{
    let d=tempfile::tempdir()?;
    let udp=d.path().join("udp.zip");let tcp=d.path().join("tcp.zip");let ss=d.path().join("ss.zip");
    let udp_config="remote den.example 1197\nproto udp\ncompress\nverb 3\nauth-user-pass\n<ca>\nTEST-CA\n</ca>\n";
    let tcp_config="remote den.example 443\nproto tcp-client\nauth-user-pass\n<ca>\nTEST-CA\n</ca>\n";
    bundle(&udp,&[("us_denver.ovpn",udp_config),("taiwan.ovpn",&udp_config.replace("den.example","tw.example")),("us_new_york.ovpn",&udp_config.replace("den.example","ny.example"))])?;
    bundle(&tcp,&[("us_denver.ovpn",tcp_config)])?;
    let result=pia::openvpn::generate(&udp,&tcp,"user","123",d.path(),false,true,None,&mut Log)?;
    assert_eq!(result.node_count,4);
    let pia_path=d.path().join("providers/US/denver/pia-ov.yaml");
    let yaml=fs::read_to_string(&pia_path)?;
    assert!(yaml.contains("comp-lzo: yes"));
    assert!(yaml.contains("handshake-timeout: 30"));
    assert!(yaml.contains("<<: *PIA-OV"));
    assert!(yaml.contains("password: \"123\""));
    assert!(yaml.contains("OV-PIA-US(美國-丹佛)-TCP"));
    let ss_config="remote ss-den.example\n<ca>\nSS-CA\n</ca>\n";
    bundle(&ss,&[("us-den.prod.surfshark.com_udp.ovpn",ss_config),("us-den.prod.surfshark.com_tcp.ovpn",ss_config),("us-nyc.prod.surfshark.com_udp.ovpn",&ss_config.replace("ss-den","ss-nyc"))])?;
    let result=surfshark::openvpn::generate(&ss,"user","pass",d.path(),false,true,None,&mut Log)?;
    assert_eq!(result.node_count,3);
    let ss_path=d.path().join("providers/US/denver/surfshark-ov.yaml");
    let yaml=fs::read_to_string(&ss_path)?;
    assert!(yaml.contains("port: 1194")&&yaml.contains("port: 1443"));
    assert!(yaml.contains("OV-SS-US(美國-丹佛)-UDP"));
    assert!(pia_path.is_file());
    let stale=d.path().join("providers/ZZ/pia-ov.yaml");
    fs::create_dir_all(stale.parent().unwrap())?;fs::write(&stale,b"stale")?;
    pia::openvpn::generate(&udp,&tcp,"user","pass",d.path(),false,true,None,&mut Log)?;
    assert!(!stale.exists()&&ss_path.is_file());
    pia::openvpn::generate(&udp,&tcp,"user","pass",d.path(),true,true,None,&mut Log)?;
    assert!(d.path().join("providers/pia-ov-all.yaml").is_file()&&pia_path.is_file());
    Ok(())
}
