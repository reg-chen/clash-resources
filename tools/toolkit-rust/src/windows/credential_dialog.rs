//! Native, application-owned credential input. No browser or credential-manager cache.
use anyhow::Result;
use zeroize::Zeroizing;

pub struct Field{
    pub label:&'static str,
    pub secret:bool,
}
impl Field{
    pub const fn entry(label:&'static str)->Self{Self{label,secret:false}}
    pub const fn secret(label:&'static str)->Self{Self{label,secret:true}}
}

/// `owner` is the native window handle captured before entering the worker thread.
pub fn prompt(owner:isize,title:&str,message:&str,fields:&[Field])->Result<Option<Vec<Zeroizing<String>>>>{
    #[cfg(windows)]
    {win::prompt(owner,title,message,fields)}
    #[cfg(not(windows))]
    {let _=(owner,title,message,fields);anyhow::bail!("原生憑證視窗僅支援 Windows")}
}

pub fn confirm(owner:isize,title:&str,message:&str)->Result<bool>{
    #[cfg(windows)]
    {win::confirm(owner,title,message)}
    #[cfg(not(windows))]
    {let _=(owner,title,message);anyhow::bail!("原生確認視窗僅支援 Windows")}
}

pub fn read_secret(owner:isize,title:&str,message:&str)->Result<Option<Zeroizing<String>>>{
    Ok(prompt(owner,title,message,&[Field::secret("憑證")])?.and_then(|mut values|values.pop()))
}

#[cfg(windows)]
mod win{
    use super::*;
    use anyhow::ensure;
    use windows_sys::Win32::{Foundation::HWND,UI::WindowsAndMessaging::*};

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
    struct State{count:usize,values:Option<Vec<Zeroizing<String>>>}
    unsafe extern "system" fn handle(window:HWND,msg:u32,wparam:usize,lparam:isize)->isize{
        unsafe{
            if msg==WM_INITDIALOG{
                SetWindowLongPtrW(window,DIALOG_USER,lparam);
                let state=&*(lparam as *const State);
                for index in 0..state.count{
                    let edit=GetDlgItem(window,i32::from(FIRST_EDIT)+index as i32);
                    SendMessageW(edit,EM_SETLIMITTEXT,LIMIT,0);
                }
                return 1;
            }
            let choice=(wparam&0xffff) as i32;
            if msg==WM_CLOSE||(msg==WM_COMMAND&&choice==IDCANCEL){EndDialog(window,0);return 1;}
            if msg==WM_COMMAND&&choice==IDOK{
                let ptr=GetWindowLongPtrW(window,DIALOG_USER) as *mut State;
                if ptr.is_null(){EndDialog(window,0);return 1;}
                let state=&mut *ptr;
                let mut values=Vec::with_capacity(state.count);
                for index in 0..state.count{
                    let id=i32::from(FIRST_EDIT)+index as i32;
                    let mut buffer=Zeroizing::new(vec![0u16;LIMIT+1]);
                    let len=GetDlgItemTextW(window,id,buffer.as_mut_ptr(),buffer.len() as i32) as usize;
                    let Ok(text)=String::from_utf16(&buffer[..len]) else{EndDialog(window,0);return 1;};
                    values.push(Zeroizing::new(text));
                    SetDlgItemTextW(window,id,[0u16].as_ptr());
                }
                state.values=Some(values);
                EndDialog(window,1);return 1;
            }
            0
        }
    }
    pub(super) fn prompt(owner:isize,title:&str,message:&str,fields:&[Field])->Result<Option<Vec<Zeroizing<String>>>>{
        ensure!((1..=3).contains(&fields.len()),"無效憑證欄位數");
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
        t.item(IDOK as u16,BUTTON,WS_TABSTOP|1,[168,height-21,52,14],"確定");
        t.item(IDCANCEL as u16,BUTTON,WS_TABSTOP,[228,height-21,52,14],"取消");
        let mut state=State{count:fields.len(),values:None};
        let result=unsafe{DialogBoxIndirectParamW(std::ptr::null_mut(),t.words.as_ptr().cast(),owner as HWND,Some(handle),(&mut state as *mut State) as isize)};
        ensure!(result!=-1,"無法開啟 Windows 憑證視窗");
        Ok(state.values)
    }
    pub(super) fn confirm(owner:isize,title:&str,message:&str)->Result<bool>{
        let title:Vec<u16>=title.encode_utf16().chain([0]).collect();
        let message:Vec<u16>=message.encode_utf16().chain([0]).collect();
        let result=unsafe{MessageBoxW(owner as HWND,message.as_ptr(),title.as_ptr(),MB_OKCANCEL|MB_ICONWARNING|MB_DEFBUTTON2)};
        ensure!(result!=0,"無法開啟 Windows 確認視窗");
        Ok(result==IDOK)
    }
}
