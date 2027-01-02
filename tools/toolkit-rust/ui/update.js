"use strict";
let updateInfo=null,updateChecking=false,updateInstalling=false,updatePreferenceSaving=false,updateStartupChecked=false;
function renderUpdate(){
  const has=Boolean(updateInfo?.available);
  const open=$("update-open");
  open.classList.toggle("has-update",has);
  open.title=has?"有可用更新":"檢查更新";open.setAttribute("aria-label",open.title);
  const details=$("update-details");
  details.hidden=!has;
  if(has){
    const date=new Date(updateInfo.published_at);
    details.textContent=(Number.isNaN(date.getTime())?updateInfo.published_at:date.toLocaleString("zh-TW",{hour12:false}))+" · "+(updateInfo.size/1048576).toFixed(1)+" MiB";
  }else details.textContent="";
  $("update-check").disabled=updateChecking||updateInstalling||updatePreferenceSaving;
  $("update-install").disabled=!has||updateChecking||updateInstalling||updatePreferenceSaving;
  $("update-close").disabled=updateInstalling||updatePreferenceSaving;
  $("update-auto-check").disabled=updateInstalling||updatePreferenceSaving;
}
function showUpdateResult(){
  const node=$("update-last-result"),result=state?.update_result;
  node.hidden=!result;
  node.textContent=result?"上次更新："+String(result.message??""):"";
}
async function checkToolkitUpdate(){
  if(updateChecking||updateInstalling)return;
  updateChecking=true;updateInfo=null;
  $("update-status").textContent="檢查中…";renderUpdate();
  try{
    updateInfo=await invoke("check_update");
    $("update-status").textContent=updateInfo.available?"有可用更新":"目前已是最新版本";
  }catch(error){
    $("update-status").textContent="檢查失敗："+String(error);
    log("update",String(error));
  }finally{updateChecking=false;renderUpdate();}
}
$("update-open").onclick=()=>{
  if(busy||!state)return;
  $("update-auto-check").checked=Boolean(state.auto_check_update);
  showUpdateResult();$("update-dialog").showModal();renderUpdate();
  void checkToolkitUpdate();
};
$("update-check").onclick=checkToolkitUpdate;
$("update-close").onclick=()=>{if(!updateInstalling&&!updatePreferenceSaving)$("update-dialog").close()};
$("update-dialog").addEventListener("cancel",e=>{if(updateInstalling||updatePreferenceSaving)e.preventDefault()});
$("update-auto-check").onchange=async()=>{
  const enabled=$("update-auto-check").checked;
  updatePreferenceSaving=true;renderUpdate();
  try{await invoke("save_auto_check_update",{enabled});state.auto_check_update=enabled;}
  catch(error){$("update-auto-check").checked=Boolean(state.auto_check_update);$("update-status").textContent=String(error);log("update",String(error));}
  finally{updatePreferenceSaving=false;renderUpdate();}
};
$("update-install").onclick=async()=>{
  if(busy||updateInstalling||updateChecking||!updateInfo?.available)return;
  let closing=false;
  updateInstalling=true;setBusy(true);$("update-status").textContent="下載並驗證更新中…";renderUpdate();
  try{
    const staged=await invoke("install_update",{sha256:updateInfo.sha256});
    if(!staged){updateInfo=null;$("update-status").textContent="目前已是最新版本";}
    else{closing=true;$("update-status").textContent="正在重新啟動…";return}
  }catch(error){
    updateInfo=null;
    $("update-status").textContent="更新失敗："+String(error);
    log("update",String(error));
  }finally{if(!closing){updateInstalling=false;setBusy(false);renderUpdate();}}
};
// No network activity until explicitly requested or this preference is enabled.
function scheduleUpdateCheck(){
  if(updateStartupChecked||!state?.auto_check_update)return;
  updateStartupChecked=true;
  const setup=$("output-setup-dialog");
  if(setup.open)setup.addEventListener("close",()=>void checkToolkitUpdate(),{once:true});
  else void checkToolkitUpdate();
}

$("schedule-auto-update").onchange=()=>work(async()=>{
  const enabled=$("schedule-auto-update").checked;
  try{await invoke("save_auto_update_scheduler",{enabled});state.auto_update_scheduler=enabled;}
  catch(e){$("schedule-auto-update").checked=Boolean(state.auto_update_scheduler);throw e;}
});
$("schedule-update-pair").onclick=()=>work(async()=>{
  $("schedule-result").textContent="檢查及更新中…";
  const result=await invoke("install_update_pair");
  $("schedule-result").textContent=result.message;
  if(!result.restart)await refreshSchedule();
});
