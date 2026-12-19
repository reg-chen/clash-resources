//! Narrow Registry adapter: existing keys only, raw string values, explicit access.
use anyhow::{ensure,Result};
use std::{io,ptr::{null,null_mut}};
use super::native::wide;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND,ERROR_MORE_DATA,ERROR_NO_MORE_ITEMS,ERROR_PATH_NOT_FOUND,ERROR_SUCCESS},
    System::Registry::{HKEY,REG_SAM_FLAGS,REG_VALUE_TYPE,REG_SZ,REG_EXPAND_SZ,RegCloseKey,RegEnumKeyExW,RegOpenKeyExW,RegQueryValueExW,RegSetValueExW},
};

const MAX_VALUE_BYTES:u32=128*1024;
const MAX_SUBKEYS:u32=100_000;

fn status(code:u32)->Result<()>{
    if code==ERROR_SUCCESS{Ok(())}else{Err(io::Error::from_raw_os_error(code as i32).into())}
}
pub(crate) struct Key(HKEY);
impl Drop for Key{
    fn drop(&mut self){unsafe{RegCloseKey(self.0);}}
}
impl Key{
    pub(crate) fn open(root:HKEY,path:&str,access:REG_SAM_FLAGS)->Result<Option<Self>>{
        let path=wide(path)?;
        let mut key=null_mut();
        let code=unsafe{RegOpenKeyExW(root,path.as_ptr(),0,access,&mut key)};
        if code==ERROR_FILE_NOT_FOUND || code==ERROR_PATH_NOT_FOUND{return Ok(None);}
        status(code)?;
        Ok(Some(Self(key)))
    }
    pub(crate) fn subkey(&self,path:&str,access:REG_SAM_FLAGS)->Result<Option<Self>>{
        Self::open(self.0,path,access)
    }
    pub(crate) fn string(&self,name:&str)->Result<Option<(String,REG_VALUE_TYPE)>>{
        let name=wide(name)?;
        for _ in 0..4{
            let mut len=0u32;
            let mut kind=0;
            let code=unsafe{RegQueryValueExW(self.0,name.as_ptr(),null(),&mut kind,null_mut(),&mut len)};
            if code==ERROR_FILE_NOT_FOUND{return Ok(None);}
            status(code)?;
            ensure!(matches!(kind,REG_SZ|REG_EXPAND_SZ),"Registry value is not a string");
            ensure!(len<=MAX_VALUE_BYTES && len%2==0,"Invalid Registry string size");
            let mut units=vec![0u16;(len as usize/2).max(1)];
            let mut actual=len;
            let code=unsafe{RegQueryValueExW(self.0,name.as_ptr(),null(),&mut kind,units.as_mut_ptr().cast(),&mut actual)};
            if code==ERROR_MORE_DATA || code==ERROR_FILE_NOT_FOUND{continue;}
            status(code)?;
            ensure!(matches!(kind,REG_SZ|REG_EXPAND_SZ) && actual<=len && actual%2==0,"Registry value changed type or size");
            units.truncate(actual as usize/2);
            while units.last()==Some(&0){units.pop();}
            ensure!(!units.contains(&0),"Registry string contains embedded NUL");
            return Ok(Some((String::from_utf16(&units)?,kind)));
        }
        anyhow::bail!("Registry value changed during read")
    }
    pub(crate) fn set_string(&self,name:&str,value:&str,kind:REG_VALUE_TYPE)->Result<()>{
        ensure!(matches!(kind,REG_SZ|REG_EXPAND_SZ),"Registry value is not a string");
        let name=wide(name)?;
        let units=wide(value)?;
        let size=u32::try_from(units.len()*2)?;
        ensure!(size<=MAX_VALUE_BYTES,"Registry string is too large");
        status(unsafe{RegSetValueExW(self.0,name.as_ptr(),0,kind,units.as_ptr().cast(),size)})
    }
    pub(crate) fn subkeys(&self)->Result<Vec<String>>{
        let mut names=Vec::new();
        for index in 0..MAX_SUBKEYS{
            // Registry subkey names are limited to 255 UTF-16 characters.
            let mut name=[0u16;256];
            let mut len=name.len() as u32;
            let code=unsafe{RegEnumKeyExW(self.0,index,name.as_mut_ptr(),&mut len,null(),null_mut(),null_mut(),null_mut())};
            if code==ERROR_NO_MORE_ITEMS{return Ok(names);}
            status(code)?;
            ensure!((len as usize)<name.len(),"Invalid Registry subkey length");
            names.push(String::from_utf16(&name[..len as usize])?);
        }
        anyhow::bail!("Registry subkey count exceeds limit")
    }
}
