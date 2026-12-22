//! Native, application-owned credential input. No browser or credential-manager cache.
use anyhow::Result;
use zeroize::Zeroizing;

/// Native owner and the effective Toolkit theme, captured before dispatching work.
#[derive(Clone,Copy,Debug)]
pub struct DialogOwner {
    pub hwnd:isize,
    pub dark:bool,
}

pub struct Field{
    pub label:&'static str,
    pub secret:bool,
}
impl Field{
    pub const fn entry(label:&'static str)->Self{Self{label,secret:false}}
    pub const fn secret(label:&'static str)->Self{Self{label,secret:true}}
}

/// `owner` contains the native window handle and effective theme before dispatch.
pub fn prompt(owner:DialogOwner,title:&str,message:&str,fields:&[Field])->Result<Option<Vec<Zeroizing<String>>>>{
    #[cfg(windows)]
    {win::prompt(owner,title,message,fields)}
    #[cfg(not(windows))]
    {let _=(owner,title,message,fields);anyhow::bail!("原生憑證視窗僅支援 Windows")}
}

pub fn confirm(owner:DialogOwner,title:&str,message:&str)->Result<bool>{
    #[cfg(windows)]
    {win::confirm(owner,title,message)}
    #[cfg(not(windows))]
    {let _=(owner,title,message);anyhow::bail!("原生確認視窗僅支援 Windows")}
}

pub fn read_secret(owner:DialogOwner,title:&str,message:&str)->Result<Option<Zeroizing<String>>>{
    Ok(prompt(owner,title,message,&[Field::secret("憑證")])?.and_then(|mut values|values.pop()))
}

#[cfg(windows)]
mod win{
    use super::*;
    use anyhow::ensure;
    use windows_sys::Win32::{
        Foundation::HWND,
        Graphics::{Dwm::{DwmSetWindowAttribute,DWMWA_USE_IMMERSIVE_DARK_MODE,DWMWA_CAPTION_COLOR,DWMWA_TEXT_COLOR},Gdi::*},
        UI::{Accessibility::{HIGHCONTRASTW,HCF_HIGHCONTRASTON},Controls::{DRAWITEMSTRUCT,ODS_SELECTED,ODS_FOCUS},WindowsAndMessaging::*},
    };

    const FIRST_EDIT:u16=100;
    const DIALOG_USER:i32=(2*std::mem::size_of::<isize>()) as i32;
    const LIMIT:usize=4096;
    const EM_SETLIMITTEXT:u32=0x00c5;
    const BUTTON:u16=0x80;
    const EDIT:u16=0x81;
    const STATIC:u16=0x82;
    // DLGTEMPLATE and every DLGITEMTEMPLATE start on a DWORD boundary.
    #[derive(Default)]
    struct Template{words:Vec<u32>,len:usize}
    impl Template{
        fn word(&mut self,value:u16){
            if self.len%2==0{self.words.push(u32::from(value));}
            else{*self.words.last_mut().unwrap()|=u32::from(value)<<16;}
            self.len+=1;
        }
        fn words(&mut self,values:&[u16]){for value in values{self.word(*value);}}
        fn dword(&mut self,value:u32){self.words(&[value as u16,(value>>16) as u16]);}
        fn text(&mut self,value:&str){for x in value.encode_utf16(){self.word(x);}self.word(0);}
        fn item(&mut self,id:u16,class:u16,style:u32,rect:[u16;4],text:&str){
            if self.len%2!=0{self.word(0);}
            self.dword(WS_CHILD|WS_VISIBLE|style);
            self.dword(0);
            self.words(&rect);
            self.words(&[id,0xffff,class]);
            self.text(text);
            self.word(0);
        }
    }
    const fn rgb(r:u8,g:u8,b:u8)->u32{r as u32|((g as u32)<<8)|((b as u32)<<16)}
    const BACKGROUND:u32=rgb(30,34,42);
    const INPUT:u32=rgb(40,45,54);
    const BUTTON_BACKGROUND:u32=rgb(51,58,70);
    const BUTTON_PRESSED:u32=rgb(66,76,92);
    const BORDER:u32=rgb(100,114,135);
    const TEXT:u32=rgb(240,243,248);

    // Brushes are owned by the modal call, not the renderer or individual paint messages.
    struct Brush(HBRUSH);
    impl Brush{
        fn new(color:u32)->Result<Self>{
            let handle=unsafe{CreateSolidBrush(color)};
            ensure!(!handle.is_null(),"無法建立憑證視窗背景");
            Ok(Self(handle))
        }
    }
    impl Drop for Brush{fn drop(&mut self){unsafe{DeleteObject(self.0);}}}
    struct DarkPalette{background:Brush,input:Brush,button:Brush,pressed:Brush,border:Brush}
    impl DarkPalette{
        fn new()->Result<Self>{Ok(Self{
            background:Brush::new(BACKGROUND)?,input:Brush::new(INPUT)?,
            button:Brush::new(BUTTON_BACKGROUND)?,pressed:Brush::new(BUTTON_PRESSED)?,border:Brush::new(BORDER)?,
        })}
        unsafe fn colors(&self,msg:u32,dc:HDC)->isize{
            let (color,brush)=if msg==WM_CTLCOLOREDIT{(INPUT,&self.input)}else{(BACKGROUND,&self.background)};
            unsafe{SetTextColor(dc,TEXT);SetBkColor(dc,color);}
            brush.0 as isize
        }
        unsafe fn draw_button(&self,item:&DRAWITEMSTRUCT)->bool{
            let text=match item.CtlID as i32{IDOK=>"確定",IDCANCEL=>"取消",_=>return false};
            let mut rect=item.rcItem;
            let brush=if item.itemState&ODS_SELECTED!=0{&self.pressed}else{&self.button};
            let label:Vec<u16>=text.encode_utf16().collect();
            unsafe{
                let saved=SaveDC(item.hDC);
                let font=SendMessageW(item.hwndItem,WM_GETFONT,0,0) as HFONT;
                if saved!=0&&!font.is_null(){SelectObject(item.hDC,font);}
                FillRect(item.hDC,&rect,brush.0);
                FrameRect(item.hDC,&rect,self.border.0);
                SetTextColor(item.hDC,TEXT);
                SetBkMode(item.hDC,TRANSPARENT as i32);
                DrawTextW(item.hDC,label.as_ptr(),label.len() as i32,&mut rect,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
                if item.itemState&ODS_FOCUS!=0{
                    rect.left+=3;rect.top+=3;rect.right-=3;rect.bottom-=3;
                    DrawFocusRect(item.hDC,&rect);
                }
                if saved!=0{RestoreDC(item.hDC,saved);}
            }
            true
        }
    }
    fn high_contrast()->bool{
        let mut config:HIGHCONTRASTW=unsafe{std::mem::zeroed()};
        config.cbSize=std::mem::size_of::<HIGHCONTRASTW>() as u32;
        unsafe{SystemParametersInfoW(SPI_GETHIGHCONTRAST,config.cbSize,(&mut config as *mut HIGHCONTRASTW).cast(),0)!=0 && config.dwFlags&HCF_HIGHCONTRASTON!=0}
    }
    unsafe fn frame(window:HWND,dark:bool){
        let enabled=i32::from(dark);
        unsafe{
            let _=DwmSetWindowAttribute(window,DWMWA_USE_IMMERSIVE_DARK_MODE as u32,(&enabled as *const i32).cast(),4);
            // Explicit caption colors also cover an app-dark / system-light combination.
            if dark{
                let _=DwmSetWindowAttribute(window,DWMWA_CAPTION_COLOR as u32,(&BACKGROUND as *const u32).cast(),4);
                let _=DwmSetWindowAttribute(window,DWMWA_TEXT_COLOR as u32,(&TEXT as *const u32).cast(),4);
            }
        }
    }
    struct State{count:usize,values:Option<Vec<Zeroizing<String>>>,palette:Option<DarkPalette>,high_contrast:bool}
    unsafe extern "system" fn handle(window:HWND,msg:u32,wparam:usize,lparam:isize)->isize{
        unsafe{
            if msg==WM_INITDIALOG{
                SetWindowLongPtrW(window,DIALOG_USER,lparam);
                let state=&*(lparam as *const State);
                if !state.high_contrast{frame(window,state.palette.is_some());}
                if state.palette.is_some(){SendMessageW(window,DM_SETDEFID,IDOK as usize,0);}
                for index in 0..state.count{
                    let edit=GetDlgItem(window,i32::from(FIRST_EDIT)+index as i32);
                    SendMessageW(edit,EM_SETLIMITTEXT,LIMIT,0);
                }
                return 1;
            }
            let ptr=GetWindowLongPtrW(window,DIALOG_USER) as *mut State;
            if !ptr.is_null(){
                if let Some(palette)=&(*ptr).palette{
                    if matches!(msg,WM_CTLCOLORDLG|WM_CTLCOLORSTATIC|WM_CTLCOLOREDIT){
                        return palette.colors(msg,wparam as HDC);
                    }
                    if msg==WM_DRAWITEM&&lparam!=0&&palette.draw_button(&*(lparam as *const DRAWITEMSTRUCT)){return 1;}
                }
            }
            let choice=(wparam&0xffff) as i32;
            if msg==WM_CLOSE||(msg==WM_COMMAND&&choice==IDCANCEL){EndDialog(window,0);return 1;}
            if msg==WM_COMMAND&&choice==IDOK{
                if ptr.is_null(){EndDialog(window,0);return 1;}
                let count=(*ptr).count;
                let mut values=Vec::with_capacity(count);
                for index in 0..count{
                    let id=i32::from(FIRST_EDIT)+index as i32;
                    let mut buffer=Zeroizing::new(vec![0u16;LIMIT+1]);
                    let len=GetDlgItemTextW(window,id,buffer.as_mut_ptr(),buffer.len() as i32) as usize;
                    let Ok(text)=String::from_utf16(&buffer[..len]) else{EndDialog(window,0);return 1;};
                    values.push(Zeroizing::new(text));
                    SetDlgItemTextW(window,id,[0u16].as_ptr());
                }
                (*ptr).values=Some(values);
                EndDialog(window,1);return 1;
            }
            0
        }
    }
    pub(super) fn prompt(owner:DialogOwner,title:&str,message:&str,fields:&[Field])->Result<Option<Vec<Zeroizing<String>>>>{
        ensure!((1..=3).contains(&fields.len()),"無效憑證欄位數");
        let high_contrast=high_contrast();
        let palette=if owner.dark&&!high_contrast{Some(DarkPalette::new()?)}else{None};
        let dark=palette.is_some();
        let mut t=Template::default();
        let height=79+fields.len() as u16*27;
        t.dword(WS_POPUP|WS_CAPTION|WS_SYSMENU|(DS_MODALFRAME|DS_SETFONT|DS_CENTER) as u32);
        t.dword(0);
        t.words(&[(fields.len()*2+3) as u16,0,0,290,height,0,0]);
        t.text(title);
        t.word(9);
        t.text("Segoe UI");
        t.item(0xffff,STATIC,0,[10,8,270,43],message);
        for (index,field) in fields.iter().enumerate(){
            let y=52+index as u16*27;
            t.item(0xffff,STATIC,0,[10,y,270,9],field.label);
            let style=WS_TABSTOP|WS_BORDER|(ES_AUTOHSCROLL as u32)|if field.secret{ES_PASSWORD as u32}else{0};
            t.item(FIRST_EDIT+index as u16,EDIT,style,[10,y+9,270,14],"");
        }
        t.item(IDOK as u16,BUTTON,WS_TABSTOP|if dark{BS_OWNERDRAW as u32}else{BS_DEFPUSHBUTTON as u32},[168,height-21,52,14],"確定");
        t.item(IDCANCEL as u16,BUTTON,WS_TABSTOP|if dark{BS_OWNERDRAW as u32}else{BS_PUSHBUTTON as u32},[228,height-21,52,14],"取消");
        let mut state=State{count:fields.len(),values:None,palette,high_contrast};
        let result=unsafe{DialogBoxIndirectParamW(std::ptr::null_mut(),t.words.as_ptr().cast(),owner.hwnd as HWND,Some(handle),(&mut state as *mut State) as isize)};
        ensure!(result!=-1,"無法開啟 Windows 憑證視窗");
        Ok(state.values)
    }
    pub(super) fn confirm(owner:DialogOwner,title:&str,message:&str)->Result<bool>{
        let title:Vec<u16>=title.encode_utf16().chain([0]).collect();
        let message:Vec<u16>=message.encode_utf16().chain([0]).collect();
        let result=unsafe{MessageBoxW(owner.hwnd as HWND,message.as_ptr(),title.as_ptr(),MB_OKCANCEL|MB_ICONWARNING|MB_DEFBUTTON2)};
        ensure!(result!=0,"無法開啟 Windows 確認視窗");
        Ok(result==IDOK)
    }
}
