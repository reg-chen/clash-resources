"use strict";
let editableSources=[],editingSource=-1;
function sourceDefinitions(){
  const boxes=[...$("sources").querySelectorAll("input[type=checkbox]")];
  return editableSources.map((s,i)=>({...s,enabled:boxes[i]?.checked??s.enabled}));
}
function renderSources(sources){
  editableSources=sources.map(s=>({...s}));
  $("sources").replaceChildren();
  editableSources.forEach((item,index)=>{
    const row=document.createElement("div"),label=document.createElement("label"),box=document.createElement("input"),name=document.createElement("span"),edit=document.createElement("button"),remove=document.createElement("button");
    row.className="source-row";box.type="checkbox";box.checked=item.enabled;name.textContent=item.name;name.title=item.source;
    label.append(box,name);edit.textContent="編輯";edit.title=item.source;remove.textContent="移除";
    edit.onclick=()=>openSource(index);remove.onclick=()=>work(async()=>{
      if(!await confirmAction("移除情報來源","確定移除 "+item.name+"？"))return;
      const sources=sourceDefinitions();sources.splice(index,1);renderSources(sources);
    });
    row.append(label,edit,remove);$("sources").append(row);
  });
}
function openSource(index){
  editableSources=sourceDefinitions();editingSource=index;
  const item=editableSources[index]??{};
  $("source-title").textContent=index<0?"新增情報來源":"編輯情報來源";
  $("source-name").value=item.name??"";$("source-url").value=item.source??"";
  $("source-format").value=(item.behavior||"domain")+":"+(item.format||"text");
  $("source-dialog").showModal();
}
$("source-add").onclick=()=>openSource(-1);
$("source-close").onclick=()=>$("source-dialog").close();
$("source-form").onsubmit=e=>{
  e.preventDefault();
  const name=$("source-name").value.trim(),source=$("source-url").value.trim(),[kind,format]=$("source-format").value.split(":");
  const behavior=kind==="domain"?"":kind;
  try{
    const url=new URL(source);
    if(url.protocol!=="https:"||url.username||url.password||url.hash||/\s/.test(source))throw Error("請輸入不含帳密或 fragment 的 HTTPS URL");
    if(editableSources.some((s,i)=>s.name===name&&i!==editingSource)||["security-custom","ads-custom","privacy-custom"].includes(name))throw Error("來源名稱重複或為保留名稱");
    if(behavior&& !name.startsWith("security-"))throw Error("IPv4 及混合來源須歸 security");
    const old=editableSources[editingSource];
    const unchanged=old&&old.name===name&&old.source===source&&old.format===format&&(old.behavior||"")===behavior;
    const item=unchanged?old:{name,source,format,...(behavior?{behavior}:{}),source_type:"custom",enabled:old?.enabled??true};
    if(editingSource<0)editableSources.push(item);else editableSources[editingSource]=item;
    $("source-dialog").close();renderSources(editableSources);
  }catch(error){log("ERROR",String(error));$("source-url").setCustomValidity(String(error));$("source-url").reportValidity();}
};
for(const id of ["source-name","source-url","source-format"])$(id).oninput=()=>$("source-url").setCustomValidity("");
$("source-reset").onclick=()=>work(async()=>{
  if(await confirmAction("恢復預設","取代目前情報來源清單？儲存設定後生效。"))renderSources(state.catalog);
});
$("source-export").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-save",initial:"mrs-sources.json"});
  if(!path)return;
  await invoke("export_sources",{path,sources:sourceDefinitions()});log("mrs","來源清單已匯出");
});
$("source-import").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-open",initial:""});
  if(!path||!await confirmAction("匯入情報來源","將驗證並取代目前來源 JSON；既有排程下次執行將使用新來源。"))return;
  renderSources(await invoke("import_sources",{path}));log("mrs","來源清單已匯入");
});
$("settings-open").onclick=()=>{
  for(const id of ["backup-accounts","backup-controller","backup-encrypted"])$(id).checked=false;
  $("backup-password-fields").hidden=true;$("settings-dialog").showModal();
};
$("backup-encrypted").onchange=()=>$("backup-password-fields").hidden=!$("backup-encrypted").checked;
$("backup-close").onclick=()=>$("settings-dialog").close();
$("settings-dialog").addEventListener("close",()=>{$("backup-password").value="";$("backup-repeat").value=""});
$("settings-dialog").addEventListener("cancel",e=>{if(busy)e.preventDefault()});
$("backup-export").onclick=()=>work(async()=>{
  const includeAccounts=$("backup-accounts").checked,includeController=$("backup-controller").checked;
  const encrypted=$("backup-encrypted").checked,password=encrypted?$("backup-password").value:null;
  if(encrypted&&(!password||password!==$("backup-repeat").value))throw Error("請輸入相同且非空白的備份密碼");
  $("settings-dialog").close();
  if(!encrypted&&(includeAccounts||includeController)&&!await confirmAction("明文匯出","匯出檔將含可直接讀取的帳密／Secret。確定繼續？"))return;
  const path=await invoke("pick_path",{kind:"json-save",initial:"toolkit-settings.json"});
  if(!path)return;
  await invoke("export_settings",{path,includeAccounts,includeController,password});log("settings","設定已匯出");
});
function unlockBackup(){
  return new Promise(resolve=>{
    const dlg=$("backup-unlock-dialog"),input=$("backup-unlock");
    let password=null;input.value="";
    $("backup-unlock-form").onsubmit=e=>{e.preventDefault();password=input.value;dlg.close()};
    $("backup-unlock-close").onclick=()=>dlg.close();
    dlg.addEventListener("close",()=>{input.value="";resolve(password)},{once:true});dlg.showModal();
  });
}
// Settings have already been saved; dismissing this dialog means cache only.
function chooseUwpImportMode(){
  return new Promise(resolve=>{
    const dialog=$("uwp-import-dialog");
    let mode="cache";
    for(const choice of ["cache","compare","restore"]){
      $("uwp-import-"+choice).onclick=()=>{mode=choice;dialog.close()};
    }
    dialog.addEventListener("close",()=>resolve(mode),{once:true});
    dialog.showModal();
  });
}
$("backup-import").onclick=()=>work(async()=>{
  $("settings-dialog").close();
  const path=await invoke("pick_path",{kind:"json-open",initial:""});
  if(!path||!await confirmAction("匯入設定","將取代已儲存設定與來源。未包含的帳密及 UWP 暫存保留；若有 UWP 備份，可在匯入設定後選擇僅暫存、比對或比對後匯入防火牆。既有排程不會重新安裝，但下次 MRS 執行會使用匯入的 URL、路徑及備援 EXE。請只匯入可信任的檔案。"))return;
  const encrypted=await invoke("settings_encrypted",{path});
  const password=encrypted?await unlockBackup():"";
  if(password===null)return;
  const importedUwp=await invoke("import_settings",{path,password});
  log("settings","設定已匯入；如需變更排程頻率或 WARP 路徑，請重新安裝／更新排程");
  state=await invoke("initial_state");
  await loadTheme(state.theme);
  for(const key of Object.keys(sessionCredentials))delete sessionCredentials[key];
  Object.assign(sessionCredentials,await invoke("load_accounts"));
  restoreProvider(["pia","surfshark","warp"].includes(state.provider)?state.provider:"pia");
  $("mrs-dir").value=state.mrs.directory??"";$("mrs-exe").value=state.mrs.mihomo??"";renderSources(state.mrs.sources??[]);
  if(typeof initSystem==="function")await initSystem(state.doh);
  if(importedUwp){
    const mode=await chooseUwpImportMode();
    if(mode==="cache"){log("uwp","匯入的豁免已暫存，未修改防火牆");return;}
    // The original preview / selective restore path is shared. A failed
    // comparison or a cancelled restore does not undo the settings import.
    try{await openUwpPreview(null,mode==="compare"?"compare":"restore")}
    catch(error){throw new Error("設定與 UWP 暫存已匯入；防火牆比對失敗："+error);}
  }
});
