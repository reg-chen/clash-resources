//! Native window geometry and appearance, separate from network operations.
use super::{blocking,Reply};
use std::sync::{Mutex,atomic::{AtomicBool,Ordering}};
use tauri::{PhysicalPosition,PhysicalSize,Theme,WebviewWindow,window::Color};
use vpn_network_toolkit_core::{presentation::log_layout::expansion_geometry,settings};

const LOG_WIDTH:f64=380.0;
const MIN_WIDTH:f64=740.0;
#[derive(Default)]
struct Layout{expansion:Option<f64>}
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

// Apply position and outer dimensions together. In the normal case NOMOVE
// guarantees the existing screen position rather than relying on resize policy.
#[cfg(windows)]
fn resize_anchored(window:&WebviewWindow,pos:PhysicalPosition<i32>,x:i32,outer:PhysicalSize<u32>)->Reply<()>{
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos,SWP_NOACTIVATE,SWP_NOMOVE,SWP_NOOWNERZORDER,SWP_NOZORDER
    };
    let hwnd=window.hwnd().map_err(|e|e.to_string())?;
    let width=i32::try_from(outer.width).map_err(|_|"無效視窗寬度".to_owned())?;
    let height=i32::try_from(outer.height).map_err(|_|"無效視窗高度".to_owned())?;
    let mut flags=SWP_NOACTIVATE|SWP_NOOWNERZORDER|SWP_NOZORDER;
    if x==pos.x{flags|=SWP_NOMOVE;}
    let ok=unsafe{SetWindowPos(hwnd.0 as _,std::ptr::null_mut(),x,pos.y,width,height,flags)};
    if ok==0{return Err(std::io::Error::last_os_error().to_string());}
    Ok(())
}
#[cfg(not(windows))]
fn resize_anchored(window:&WebviewWindow,pos:PhysicalPosition<i32>,x:i32,outer:PhysicalSize<u32>)->Reply<()>{
    let before=window.outer_size().map_err(|e|e.to_string())?;
    let inner=window.inner_size().map_err(|e|e.to_string())?;
    let width=outer.width.saturating_sub(before.width.saturating_sub(inner.width));
    if x!=pos.x{window.set_position(PhysicalPosition::new(x,pos.y)).map_err(|e|e.to_string())?;}
    if let Err(error)=window.set_size(PhysicalSize::new(width,inner.height)){
        if x!=pos.x{let _=window.set_position(pos);}
        return Err(error.to_string());
    }
    Ok(())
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
    let outer=window.outer_size().map_err(|e|e.to_string())?;
    let mut delta=0.0;
    if visible&&layout.expansion.is_none(){
        let Some(monitor)=window.current_monitor().map_err(|e|e.to_string())? else{return Ok(0.0);};
        let area=monitor.work_area();
        let (x,added)=expansion_geometry(pos.x,outer.width,(LOG_WIDTH*scale).round() as u32,area.position.x,area.size.width);
        if added>0{
            resize_anchored(&window,pos,x,PhysicalSize::new(outer.width.saturating_add(added),outer.height))?;
        }
        delta=f64::from(added)/scale;
        layout.expansion=Some(delta);
    }else if !visible{
        if let Some(expanded)=layout.expansion{
            let added=(expanded*scale).round() as u32;
            let min=(MIN_WIDTH*scale).round() as u32;
            if added>0&&size.width>min{
                let width=size.width.saturating_sub(added).max(min);
                let removed=size.width-width;
                resize_anchored(&window,pos,pos.x,PhysicalSize::new(outer.width.saturating_sub(removed),outer.height))?;
                delta=(f64::from(width)-f64::from(size.width))/scale;
            }
            layout.expansion=None;
            // Shrink in place, including after a boundary-induced left shift.
        }
    }
    Ok(delta)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn theme_modes_are_explicit(){
        assert!(matches!(theme_value("system"),Ok(None)));
        assert!(matches!(theme_value("dark"),Ok(Some(Theme::Dark))));
        assert!(matches!(theme_value("light"),Ok(Some(Theme::Light))));
        assert!(theme_value("unknown").is_err());
    }
}
