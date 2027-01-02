//! Task Scheduler COM adapter. Keep the shared executable and all task states
//! consistent with the registration transaction, even if registration fails.
use super::*;
use crate::{mrs::provenance::file_digest,windows::native::{Apartment,wide,win}};
use fs2::FileExt;
use std::{fs::{self,File,OpenOptions},path::Path};
use windows::{
    core::{BSTR,Interface},
    Win32::{
        Foundation::{VARIANT_BOOL,VARIANT_FALSE,VARIANT_TRUE},
        System::{
            Com::{CoCreateInstance,CLSCTX_INPROC_SERVER,COINIT_MULTITHREADED},
            TaskScheduler::{IExecAction,IRegisteredTask,ITaskFolder,ITaskService,TaskScheduler,
                TASK_CREATE_OR_UPDATE,TASK_LOGON_INTERACTIVE_TOKEN,TASK_STATE_QUEUED,TASK_STATE_RUNNING},
            Variant::VARIANT,
        },
    },
};
use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
const TASKS:[Task;3]=[Task::Mrs,Task::Warp,Task::WarpNetwork];

fn worker<T:Send+'static>(f:impl FnOnce()->Result<T>+Send+'static)->Result<T>{
    std::thread::spawn(move||{
        let _apartment=Apartment::new(COINIT_MULTITHREADED)?;
        f()
    }).join().map_err(|_|anyhow::anyhow!("Task Scheduler 執行緒異常"))?
}
fn connect()->Result<(ITaskService,ITaskFolder)>{
    unsafe{
        let service:ITaskService=CoCreateInstance(&TaskScheduler,None,CLSCTX_INPROC_SERVER)?;
        let empty=VARIANT::default();
        service.Connect(&empty,&empty,&empty,&empty)?;
        let folder=service.GetFolder(&BSTR::from("\\"))?;
        Ok((service,folder))
    }
}
fn connected_user(service:&ITaskService)->Result<String>{
    let user=unsafe{service.ConnectedUser()?}.to_string();
    let domain=unsafe{service.ConnectedDomain()?}.to_string();
    ensure!(!user.is_empty(),"Task Scheduler 未回傳目前使用者");
    Ok(if domain.is_empty()||user.contains('\\'){user}else{format!("{domain}\\{user}")})
}
pub(crate) fn lock()->Result<File>{
    let root=crate::paths::local_root()?;
    fs::create_dir_all(&root)?;
    let lock=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(root.join("scheduler.lock"))?;
    FileExt::try_lock_exclusive(&lock).context("其他 Toolkit 排程操作正在執行")?;
    Ok(lock)
}
fn get(folder:&ITaskFolder,task:Task)->Result<Option<IRegisteredTask>>{
    match unsafe{folder.GetTask(&BSTR::from(task.name()))}{
        Ok(task)=>Ok(Some(task)),
        Err(e) if e.code().0 as u32==0x80070002=>Ok(None),
        Err(e)=>Err(e.into()),
    }
}
fn action(task:&IRegisteredTask)->Result<Option<(String,String)>>{
    unsafe{
        let actions=task.Definition()?.Actions()?;
        let mut count=0;
        actions.Count(&mut count)?;
        if count!=1{return Ok(None);}
        let Ok(action)=actions.get_Item(1)?.cast::<IExecAction>() else{return Ok(None);};
        let(mut path,mut args)=(BSTR::new(),BSTR::new());
        action.Path(&mut path)?;
        action.Arguments(&mut args)?;
        Ok(Some((path.to_string(),args.to_string())))
    }
}
fn busy(task:&IRegisteredTask)->Result<bool>{
    unsafe{
        let state=task.State()?;
        Ok(state==TASK_STATE_QUEUED||state==TASK_STATE_RUNNING||task.GetInstances(0)?.Count()?>0)
    }
}
fn bool_value(value:bool)->VARIANT_BOOL{if value{VARIANT_TRUE}else{VARIANT_FALSE}}
struct Paused{
    tasks:Vec<(Task,IRegisteredTask,bool)>,
}
impl Paused{
    fn new()->Self{Self{tasks:Vec::new()}}
    fn pause(&mut self,folder:&ITaskFolder)->Result<()>{
        for name in TASKS{
            let Some(task)=get(folder,name)? else{continue;};
            ensure!(!busy(&task)?,"Toolkit task is running or queued: {}",name.name());
            let enabled=unsafe{task.Enabled()?}.0!=0;
            self.tasks.push((name,task,enabled));
            let task=&self.tasks.last().unwrap().1;
            if enabled{unsafe{task.SetEnabled(VARIANT_FALSE)?;}}
            ensure!(!busy(task)?,"Toolkit task started during update: {}",name.name());
        }
        Ok(())
    }
    fn restore(self,except:Option<Task>)->Result<()>{
        let mut errors=Vec::new();
        for (name,task,enabled) in self.tasks{
            if Some(name)==except{continue;}
            if let Err(e)=unsafe{task.SetEnabled(bool_value(enabled))}{errors.push(format!("{}: {e}",name.name()));}
        }
        ensure!(errors.is_empty(),"無法復原排程啟用狀態：{}",errors.join("; "));
        Ok(())
    }
    fn other_exists(&self,task:Task)->bool{self.tasks.iter().any(|(name,_,_)|*name!=task)}
    fn contains(&self,task:Task)->bool{self.tasks.iter().any(|(name,_,_)|*name==task)}
}

fn replace(target:&Path,source:&Path,backup:Option<&Path>)->Result<()>{
    let target=wide(target.as_os_str())?;
    let source=wide(source.as_os_str())?;
    let backup=backup.map(|p|wide(p.as_os_str())).transpose()?;
    win(unsafe{ReplaceFileW(target.as_ptr(),source.as_ptr(),backup.as_ref().map_or(std::ptr::null(),|p|p.as_ptr()),0,std::ptr::null(),std::ptr::null())}).context("無法原子替換排程 EXE")
}
enum Change{Unchanged,Created,Replaced,Removed}
struct ExeTransaction{
    target:PathBuf,
    workspace:Option<tempfile::TempDir>,
    change:Change,
}
impl ExeTransaction{
    fn new(target:&Path)->Self{Self{target:target.to_owned(),workspace:None,change:Change::Unchanged}}
    fn prepare(&mut self)->Result<PathBuf>{
        let directory=self.target.parent().context("Invalid scheduler directory")?;
        let parent=directory.parent().context("Invalid scheduler working directory")?;
        fs::create_dir_all(directory)?;
        let workspace=tempfile::Builder::new().prefix("scheduler-txn-").tempdir_in(parent)?;
        let path=workspace.path().to_owned();
        self.workspace=Some(workspace);
        Ok(path)
    }
    fn backup(&self)->PathBuf{self.workspace.as_ref().expect("transaction workspace").path().join("previous.exe")}
    fn copy(&mut self,source:&Path)->Result<(String,bool)>{
        ensure!(source.is_file(),"Toolkit executable missing");
        let hash=file_digest(source)?;
        if self.target.is_file() && file_digest(&self.target)?==hash{return Ok((hash,false));}
        let directory=self.prepare()?;
        let stage=directory.join("candidate.exe");
        fs::copy(source,&stage)?;
        OpenOptions::new().write(true).open(&stage)?.sync_all()?;
        ensure!(file_digest(&stage)?==hash,"Copied Toolkit SHA256 mismatch");
        if self.target.is_file(){
            let backup=self.backup();
            match replace(&self.target,&stage,Some(&backup)){
                Ok(())=>self.change=Change::Replaced,
                Err(e)=>{
                    // ReplaceFile can move the old file to the backup before
                    // reporting an error. Recover that original if present.
                    if backup.is_file(){self.change=Change::Replaced;}
                    return Err(e);
                }
            }
        }else{
            fs::rename(&stage,&self.target)?;
            self.change=Change::Created;
        }
        ensure!(file_digest(&self.target)?==hash,"Installed Toolkit SHA256 mismatch");
        Ok((hash,true))
    }
    // Registration must not downgrade an independently updated scheduled EXE
    // merely because the portable GUI is older. Explicit pair update uses copy.
    fn ensure_installed(&mut self,source:&Path)->Result<(String,bool)>{
        if self.target.is_file(){return Ok((file_digest(&self.target)?,false));}
        self.copy(source)
    }
    fn remove(&mut self)->Result<()>{
        if self.target.is_file(){
            self.prepare()?;
            fs::rename(&self.target,self.backup())?;
            self.change=Change::Removed;
        }
        Ok(())
    }
    fn finish(mut self,committed:bool)->Result<()>{
        let rollback=if committed{Ok(())}else{
            match self.change{
                Change::Unchanged=>Ok(()),
                Change::Created=>fs::remove_file(&self.target).map_err(anyhow::Error::from),
                Change::Replaced|Change::Removed=>{
                    let backup=self.backup();
                    if self.target.is_file(){replace(&self.target,&backup,None)}
                    else{fs::rename(backup,&self.target).map_err(anyhow::Error::from)}
                }
            }
        };
        if let Err(e)=rollback{
            // Preserve the recoverable original on failure, rather than deleting it.
            let saved=self.workspace.take().map(|temp|temp.keep());
            return Err(e).context(format!("排程 EXE 回滾失敗；保留備份：{saved:?}"));
        }
        if let Some(workspace)=self.workspace.take(){workspace.close()?;}
        Ok(())
    }
}
/// Every cleanup step runs, including if a previous cleanup step failed.
fn complete<T>(result:Result<T>,binary:Result<()>,restore:Result<()>)->Result<T>{
    match (result,binary,restore){
        (Ok(value),Ok(()),Ok(()))=>Ok(value),
        (result,binary,restore)=>{
            let mut messages=Vec::new();
            if let Err(e)=result{messages.push(format!("{e:#}"));}
            if let Err(e)=binary{messages.push(format!("{e:#}"));}
            if let Err(e)=restore{messages.push(format!("{e:#}"));}
            anyhow::bail!("{}",messages.join("; "))
        }
    }
}
pub(super) fn install(schedule:&Schedule)->Result<String>{
    let schedule=schedule.clone();
    worker(move||{
        let _lock=lock()?;
        let (service,folder)=connect()?;
        let target=scheduler_executable()?;
        let source=std::env::current_exe()?;
        let user=connected_user(&service)?;
        let xml=definition(&schedule,&target,&user,chrono::Local::now().naive_local())?;
        let task=schedule.task();
        let args=schedule.arguments()?;
        let empty=VARIANT::default();
        let user_variant=VARIANT::from(user.as_str());
        // Parse the definition before suspending any existing tasks.
        let definition=unsafe{service.NewTask(0)?};
        unsafe{definition.SetXmlText(&BSTR::from(xml.as_str()))?;}
        let mut paused=Paused::new();
        let mut transaction=ExeTransaction::new(&target);
        let mut committed=false;
        let result=(||->Result<String>{
            paused.pause(&folder)?;
            let(hash,updated)=transaction.ensure_installed(&source)?;
            unsafe{
                folder.RegisterTaskDefinition(&BSTR::from(task.name()),&definition,TASK_CREATE_OR_UPDATE.0,
                    &user_variant,&empty,TASK_LOGON_INTERACTIVE_TOKEN,&empty)?;
            }
            // The new action now references the installed binary. Never roll it
            // back after this point, even if independent readback fails.
            committed=true;
            let registered=get(&folder,task)?.context("Task registration readback failed")?;
            let(actual_path,actual_args)=action(&registered)?.context("Task registered without a single executable action")?;
            ensure!(actual_path.eq_ignore_ascii_case(target.to_str().context("Invalid target path")?) && actual_args==args,
                "Task registered but its action does not match the requested executable/arguments");
            let actual_hash=file_digest(&target)?;
            ensure!(actual_hash==hash,"排程 EXE 驗證失敗：SHA256 不符");
            Ok(format!("{}\n{}\nSHA256: {}",if updated{"排程已安裝／更新，EXE 已建立"}else{"排程已安裝／更新，既有 EXE 保留"},target.display(),actual_hash))
        })();
        let binary=transaction.finish(committed);
        let restore=paused.restore(committed.then_some(task));
        complete(result,binary,restore)
    })
}
pub(super) fn update_verified_executable(source:&Path,sha256:&str)->Result<bool>{
    let source=source.to_owned();
    let sha256=sha256.to_owned();
    worker(move||{
        let _lock=lock()?;
        let (_service,folder)=connect()?;
        let target=scheduler_executable()?;
        ensure!(crate::update::sha256_file(&source)?==sha256,"更新檔 SHA256 不符");
        let mut installed=false;
        for name in TASKS{
            if let Some(task)=get(&folder,name)?{
                installed=true;
                let (path,_)=action(&task)?.context("排程未使用單一 EXE 動作")?;
                ensure!(path.eq_ignore_ascii_case(target.to_str().context("Invalid target path")?),
                    "排程 EXE 路徑不符，請重新安裝該排程：{}",name.name());
            }
        }
        ensure!(installed,"排程已被移除，請重新檢查更新");
        crate::windows::update::regular(&source,false)?;
        match fs::symlink_metadata(&target){
            Ok(_)=>crate::windows::update::regular(&target,false)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
        if target.is_file() && file_digest(&target)?==sha256{return Ok(false);}
        let mut paused=Paused::new();
        let mut transaction=ExeTransaction::new(&target);
        let result=(||->Result<bool>{
            paused.pause(&folder)?;
            let (hash,updated)=transaction.copy(&source)?;
            ensure!(hash==sha256,"排程 EXE 更新後 SHA256 不符");
            Ok(updated)
        })();
        let binary=transaction.finish(result.is_ok());
        let restore=paused.restore(None);
        complete(result,binary,restore)
    })
}
pub(super) fn remove(task:Task)->Result<String>{
    worker(move||{
        let _lock=lock()?;
        let(_service,folder)=connect()?;
        let target=scheduler_executable()?;
        let mut paused=Paused::new();
        let mut transaction=ExeTransaction::new(&target);
        let mut committed=false;
        let mut other_exists=true;
        let result=(||->Result<String>{
            paused.pause(&folder)?;
            other_exists=paused.other_exists(task);
            if !other_exists{transaction.remove()?;}
            if paused.contains(task){unsafe{folder.DeleteTask(&BSTR::from(task.name()),0)?;}}
            committed=true;
            Ok("Removed".into())
        })();
        let binary=transaction.finish(committed);
        let restore=paused.restore(committed.then_some(task));
        let result=complete(result,binary,restore)?;
        if !other_exists{
            if let Some(directory)=target.parent(){
                if directory.is_dir() && fs::read_dir(directory)?.next().is_none(){fs::remove_dir(directory)?;}
            }
        }
        Ok(result)
    })
}
pub(super) fn status()->Result<Vec<TaskStatus>>{
    worker(||{
        let _lock=lock()?;
        let(_service,folder)=connect()?;
        TASKS.into_iter().map(|name|->Result<TaskStatus>{
            let Some(task)=get(&folder,name)? else{return Ok(TaskStatus{
                name:name.name().into(),installed:false,enabled:false,state:0,last_result:None,action_path:None,executable_matches:None,executable_ready:None,
            });};
            unsafe{Ok(TaskStatus{
                name:name.name().into(),installed:true,enabled:task.Enabled()?.0!=0,state:task.State()?.0 as u32,
                last_result:Some(i64::from(task.LastTaskResult()?)),action_path:action(&task)?.map(|(p,_)|p),executable_matches:None,executable_ready:None,
            })}
        }).collect()
    })
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn actual_executable_replacement_rollback_and_idempotence()->Result<()>{
        let dir=tempfile::tempdir()?;
        let source=dir.path().join("renamed download.exe");
        let target=dir.path().join("scheduler").join("VPN-Network-Toolkit.exe");
        fs::create_dir_all(target.parent().unwrap())?;
        fs::write(&source,b"new native toolkit")?;
        fs::write(&target,b"old toolkit")?;
        let mut transaction=ExeTransaction::new(&target);
        assert!(transaction.copy(&source)?.1);
        transaction.finish(false)?;
        assert_eq!(fs::read(&target)?.as_slice(),b"old toolkit");
        let mut transaction=ExeTransaction::new(&target);
        assert!(transaction.copy(&source)?.1);
        transaction.finish(true)?;
        assert_eq!(fs::read(&target)?,fs::read(&source)?);
        let mut transaction=ExeTransaction::new(&target);
        assert!(!transaction.copy(&source)?.1);
        transaction.finish(true)?;
        fs::write(&source,b"older GUI")?;
        let latest=fs::read(&target)?;
        let mut transaction=ExeTransaction::new(&target);
        assert!(!transaction.ensure_installed(&source)?.1);
        transaction.finish(true)?;
        assert_eq!(fs::read(&target)?,latest);
        fs::write(&source,&latest)?;
        let mut transaction=ExeTransaction::new(&target);
        transaction.remove()?;
        assert!(!target.is_file());
        transaction.finish(false)?;
        assert!(target.is_file());
        assert_eq!(fs::read_dir(target.parent().unwrap())?.count(),1);
        Ok(())
    }
    #[test]
    fn native_definition_parse_without_registration()->Result<()>{
        worker(||{
            let(service,_folder)=connect()?;
            let user=connected_user(&service)?;
            let exe=std::env::current_exe()?;
            let now=chrono::Local::now().naive_local();
            for schedule in [Schedule::Mrs{hours:7},Schedule::Mrs{hours:24},
                Schedule::Warp{out_dir:std::env::temp_dir(),mode:WarpMode::Monthly,time:"03:00".into(),interval_days:1},
                Schedule::Warp{out_dir:std::env::temp_dir(),mode:WarpMode::Daily,time:"03:00".into(),interval_days:1},
                Schedule::Warp{out_dir:std::env::temp_dir(),mode:WarpMode::Interval,time:"03:00".into(),interval_days:9},
                Schedule::WarpNetwork{out_dir:std::env::temp_dir(),poll_minutes:15},
                Schedule::WarpNetwork{out_dir:std::env::temp_dir(),poll_minutes:0}]{
                let definition=unsafe{service.NewTask(0)?};
                unsafe{definition.SetXmlText(&BSTR::from(super::super::definition(&schedule,&exe,&user,now)?.as_str()))?;}
            }
            Ok(())
        })
    }
}
