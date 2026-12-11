//! Native window geometry and appearance, separate from network operations.
use super::{blocking,Reply};
use std::sync::{Mutex,atomic::{AtomicBool,Ordering}};
use tauri::{PhysicalPosition,PhysicalSize,Theme,WebviewWindow,window::Color};
use vpn_network_toolkit_core::settings;

const LOG_WIDTH:f64=380.0;
const MIN_WIDTH:f64=740.0;
#[derive(Clone,Copy)]
struct Expansion{added:f64,original_x:i32,expanded_x:i32,scale:f64}
#[derive(Default)]
struct Layout{expansion:Option<Expansion>}
static LAYOUT:Mutex<Layout>=Mutex::new(Layout{expansion:None});

fn theme_value(mode:&str)->Reply<Option<Theme>>{
    match mode{"system"=>Ok(None),"dark"=>Ok(Some(Theme::Dark)),"light"=>Ok(Some(Theme::Light)),_=>Err("無效主題".into())}
}
pub(super) fn backdrop(window:&WebviewWindow,theme:Theme)->Reply<()>{
    let color=if theme==Theme::Dark{Color(30,34,42,255)}else{Color(238,241,245,255)};
    window.set_background_color(Some(color)).map_err(|e|e.to_string())
}
pub(super) fn set_window_theme(window:&WebviewWindow,mode:&str)->Reply<()>{
    let theme=theme_value(mode)?;
    window.set_theme(theme).map_err(|e|e.to_string())?;
    let effective=match theme{Some(theme)=>theme,None=>window.theme().map_err(|e|e.to_string())?};
    backdrop(window,effective)
}
static SHOWN:AtomicBool=AtomicBool::new(false);
fn reveal(window:&WebviewWindow)->Reply<()>{
    if SHOWN.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err(){return Ok(());}
    if let Err(error)=window.show(){
        SHOWN.store(false,Ordering::Release);
        return Err(error.to_string());
    }
    Ok(())
}
pub(super) fn prepare_window(window:WebviewWindow){
    let config=settings::load_settings().unwrap_or_default();
    let _=set_window_theme(&window,settings::theme(&config));
    // If a broken frontend never signals readiness, do not strand a hidden process.
    std::thread::spawn(move||{
        std::thread::sleep(std::time::Duration::from_secs(10));
        if !SHOWN.load(Ordering::Acquire){let _=reveal(&window);}
    });
}
#[tauri::command]
pub(super) fn reveal_window(window:WebviewWindow)->Reply<()>{reveal(&window)}
#[tauri::command]
pub(super) fn apply_theme(window:WebviewWindow,mode:String)->Reply<()>{set_window_theme(&window,&mode)}
#[tauri::command]
pub(super) async fn save_theme(mode:String)->Reply<()>{
    blocking(move||{
        anyhow::ensure!(settings::valid_theme(&mode),"無效主題");
        let mut config=settings::load_settings()?;
        config.insert("theme".into(),serde_json::json!(mode));
        settings::save_settings(&config)
    }).await
}

// All quantities here are physical pixels in desktop coordinates. Use a
// wider normal window when room exists, moving left only if needed to keep
// its right edge inside the current monitor's work area.
fn expansion_geometry(x:i32,outer:u32,desired:u32,left:i32,available:u32)->(i32,u32){
    let added=desired.min(available.saturating_sub(outer));
    if added==0{return (x,0);}
    let right=i64::from(left)+i64::from(available);
    let max_x=right-i64::from(outer)-i64::from(added);
    let next=i64::from(x).min(max_x).max(i64::from(left)) as i32;
    (next,added)
}
#[tauri::command]
pub(super) fn log_layout(window:WebviewWindow,visible:bool)->Reply<f64>{
    let mut layout=LAYOUT.lock().map_err(|_|"Log 視窗配置鎖定失敗".to_owned())?;
    if !visible&&layout.expansion.is_none(){return Ok(0.0);}
    if visible&&layout.expansion.is_some(){return Ok(0.0);}
    // Do not unmaximize or resize a maximized window. Keep the expansion
    // record until a later normal-window resize notification can reconcile it.
    if window.is_maximized().map_err(|e|e.to_string())?||
        window.is_fullscreen().map_err(|e|e.to_string())?||
        window.is_minimized().map_err(|e|e.to_string())?{return Ok(0.0);}
    let scale=window.scale_factor().map_err(|e|e.to_string())?;
    if !scale.is_finite()||scale<=0.0{return Err("無效視窗縮放比例".into());}
    let size=window.inner_size().map_err(|e|e.to_string())?;
    let pos=window.outer_position().map_err(|e|e.to_string())?;
    let mut delta=0.0;
    if visible&&layout.expansion.is_none(){
        let Some(monitor)=window.current_monitor().map_err(|e|e.to_string())? else{return Ok(0.0);};
        let area=monitor.work_area();
        let outer=window.outer_size().map_err(|e|e.to_string())?;
        let (x,added)=expansion_geometry(pos.x,outer.width,(LOG_WIDTH*scale).round() as u32,area.position.x,area.size.width);
        if added>0{
            if x!=pos.x{window.set_position(PhysicalPosition::new(x,pos.y)).map_err(|e|e.to_string())?;}
            if let Err(error)=window.set_size(PhysicalSize::new(size.width.saturating_add(added),size.height)){
                if x!=pos.x{let _=window.set_position(pos);}
                return Err(error.to_string());
            }
        }
        delta=f64::from(added)/scale;
        layout.expansion=Some(Expansion{added:delta,original_x:pos.x,expanded_x:x,scale});
    }else if !visible{
        if let Some(expanded)=layout.expansion{
            let added=(expanded.added*scale).round() as u32;
            let min=(MIN_WIDTH*scale).round() as u32;
            if added>0&&size.width>min{
                let width=size.width.saturating_sub(added).max(min);
                window.set_size(PhysicalSize::new(width,size.height)).map_err(|e|e.to_string())?;
                delta=(f64::from(width)-f64::from(size.width))/scale;
            }
            layout.expansion=None;
            // Restore our own automatic left shift only if the user has not
            // moved the window horizontally or changed display scaling.
            if (scale-expanded.scale).abs()<0.001&&(i64::from(pos.x)-i64::from(expanded.expanded_x)).abs()<=2&&expanded.original_x!=expanded.expanded_x{
                window.set_position(PhysicalPosition::new(expanded.original_x,pos.y)).map_err(|e|e.to_string())?;
            }
        }
    }
    Ok(delta)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn expands_right_and_stays_in_work_area(){
        assert_eq!(expansion_geometry(100,900,380,0,1920),(100,380));
        assert_eq!(expansion_geometry(800,900,380,0,1920),(640,380));
        assert_eq!(expansion_geometry(-1500,900,380,-1920,1920),(-1500,380));
        assert_eq!(expansion_geometry(50,900,380,0,1000),(0,100));
        assert_eq!(expansion_geometry(0,900,380,0,900),(0,0));
    }
    #[test]
    fn theme_modes_are_explicit(){
        assert!(matches!(theme_value("system"),Ok(None)));
        assert!(matches!(theme_value("dark"),Ok(Some(Theme::Dark))));
        assert!(matches!(theme_value("light"),Ok(Some(Theme::Light))));
        assert!(theme_value("unknown").is_err());
    }
}
