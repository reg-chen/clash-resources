//! Common Windows resource and string adapters; no shell or script execution.
use anyhow::{ensure,Result};
use std::{ffi::{OsStr,OsString},os::windows::ffi::{OsStrExt,OsStringExt},io};
use windows::Win32::System::Com::{CoInitializeEx,CoUninitialize,COINIT};
use windows_sys::Win32::Foundation::{CloseHandle,HANDLE};

pub(crate) fn wide(value:impl AsRef<OsStr>)->Result<Vec<u16>>{
    let mut units:Vec<u16>=value.as_ref().encode_wide().collect();
    ensure!(!units.contains(&0),"Windows 字串不得包含 NUL");
    units.push(0);
    Ok(units)
}
pub(crate) fn from_wide(units:&[u16])->OsString{
    OsString::from_wide(units)
}
pub(crate) struct Handle(pub HANDLE);
impl Drop for Handle{
    fn drop(&mut self){if !self.0.is_null(){unsafe{CloseHandle(self.0);}}}
}
pub(crate) fn win(ok:i32)->Result<()>{
    if ok==0{Err(io::Error::last_os_error().into())}else{Ok(())}
}
pub(crate) struct Apartment;
impl Apartment{
    pub(crate) fn new(mode:COINIT)->Result<Self>{
        // S_FALSE also requires a matching CoUninitialize.
        unsafe{CoInitializeEx(None,mode).ok()?;}
        Ok(Self)
    }
}
impl Drop for Apartment{
    fn drop(&mut self){unsafe{CoUninitialize();}}
}
