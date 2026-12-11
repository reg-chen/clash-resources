"use strict";
let generatedCA=null,previewSequence=0,uwpPath=null,uwpCache=null,uwpPreviewMode="compare",uwpReady=false;
function refreshSystemControls(){
  $("doh-trust").disabled=busy||!generatedCA;
  for(const id of ["doh-yaml","doh-url","doh-hosts"]){
    document.querySelector('[data-copy="'+id+'"]').disabled=busy||!$(id).value;
  }
  for(const input of $("uwp-rows").querySelectorAll("input"))input.disabled=busy||input.dataset.available!=="true";
  updateUwpCount();
  $("uwp-compare-cache").disabled=busy;
  $("uwp-restore-cache").disabled=busy||!uwpCache;
}
async function updateDohPreview(){
  const sequence=++previewSequence,host=$("doh-host").value;
  generatedCA=null;$("doh-yaml").value="";$("doh-status").textContent="";
  $("doh-url").value="";$("doh-hosts").value="";refreshSystemControls();
  try{
    const result=await invoke("doh_preview",{host});
    if(sequence!==previewSequence)return;
    $("doh-url").value=result.url;$("doh-hosts").value=result.hosts;refreshSystemControls();
  }catch(e){if(sequence===previewSequence)$("doh-status").textContent=String(e)}
}
let previewTimer;
for(const id of ["doh-host","doh-dir"])$(id).addEventListener("input",()=>{
  ++previewSequence;generatedCA=null;$("doh-yaml").value="";$("doh-url").value="";$("doh-hosts").value="";refreshSystemControls();
  clearTimeout(previewTimer);previewTimer=setTimeout(updateDohPreview,180);
});
async function initSystem(data){
  $("doh-dir").value=data?.cert_root??"";$("doh-host").value=data?.host??"127.0.0.1";
  await updateDohPreview();
  await readUwpCache();
  resetUwpList();
  if(!$("uwp").hidden){try{await openUwpPreview(null,"compare")}catch(error){log("ERROR",String(error))}}
}
$("doh-generate").onclick=()=>work(async()=>{
  clearTimeout(previewTimer);++previewSequence;generatedCA=null;$("doh-yaml").value="";
  const addSafePath=$("doh-safe").checked;
  $("doh-safe").checked=false;
  const result=await invoke("doh_generate",{root:$("doh-dir").value.trim(),host:$("doh-host").value.trim(),addSafePath});
  generatedCA=result.files.ca_certificate;$("doh-yaml").value=result.yaml;$("doh-url").value=result.url;$("doh-hosts").value=result.hosts;
  const status=(result.files.renewed?"憑證已更新":"既有憑證有效")+(result.warning?"；"+result.warning:"");
  $("doh-status").textContent=status;log("doh",status);
});
$("doh-trust").onclick=()=>work(async()=>{
  if(!generatedCA||!await confirmAction("信任 CA","將此 Toolkit 本機 CA 加入目前 Windows 使用者的受信任根憑證存放區？"))return;
  await invoke("doh_trust",{root:generatedCA});$("doh-status").textContent="CA 已信任";log("doh","CA 已加入 CurrentUser Root");
});
document.querySelectorAll("[data-copy]").forEach(button=>button.onclick=async()=>{
  const node=$(button.dataset.copy);
  if(!node.value)return;
  try{await navigator.clipboard.writeText(node.value);log("clipboard","已複製")}
  catch{
    node.focus();node.select();
    if(document.execCommand("copy"))log("clipboard","已複製");
    else log("clipboard","請按 Ctrl+C 複製已選取文字");
  }
});
function showUwpCache(snapshot){
  uwpCache=snapshot;
  const date=snapshot?new Date(snapshot.ExportedAt):null;
  $("uwp-cache-status").textContent=snapshot
    ?"暫存："+(date&&Number.isFinite(date.getTime())?date.toLocaleString("zh-TW"):snapshot.ExportedAt)+" · 可攜身分 "+snapshot.Recognized+"／僅比對 "+snapshot.Unresolved+(snapshot.Unrecorded?"／舊版未記錄 "+snapshot.Unrecorded:"")
    :"尚未暫存；請按重新整理讀取目前豁免。";
  $("backup-uwp-status").textContent=snapshot?"匯出時包含 UWP Loopback 暫存（"+(snapshot.Recognized+snapshot.Unresolved)+" 項）。"+(snapshot.Unrecorded?" 舊版有 "+snapshot.Unrecorded+" 項未記錄，請先重新整理。":""):"未暫存 UWP Loopback；本次設定匯出不包含豁免。";
  refreshSystemControls();
}
async function readUwpCache(){
  try{showUwpCache(await invoke("uwp_cache_status"))}
  catch(error){showUwpCache(null);$("uwp-cache-status").textContent="暫存無法讀取："+error; $("backup-uwp-status").textContent="UWP 暫存無效，請先重新整理。";}
}
$("uwp-refresh").onclick=()=>work(async()=>{
  if(uwpCache&&!await confirmAction("重新整理豁免","以目前 Windows 已勾選項目取代暫存（包含由其他電腦匯入的備份）？"))return;
  const snapshot=await invoke("uwp_refresh");
  showUwpCache(snapshot);log("uwp","已重新整理豁免暫存");
  await openUwpPreview(null,"compare");
});
$("uwp-backup").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-save",initial:"uwp-loopback-exemptions.json"});
  if(!path)return;
  const snapshot=await invoke("uwp_backup",{path});
  showUwpCache(snapshot);
  const status="已匯出 "+(snapshot.Recognized+snapshot.Unresolved)+" 項（可攜 "+snapshot.Recognized+"／僅比對 "+snapshot.Unresolved+"）："+path+(snapshot.Unrecorded?"；舊版 "+snapshot.Unrecorded+" 項未記錄，請重新整理再匯出":"");
  $("uwp-status").textContent=status;log("uwp",status);
  await openUwpPreview(null,"compare");
});
const UWP_STATES={available:["可還原","cache"],existing:["已存在","same"],missing:["未安裝／無法比對","missing"],observation:["僅比對","missing"],cache:["暫存","cache"],current:["目前","current"],same:["一致","same"]};
function resetUwpList(message="進入頁面時讀取"){
  uwpPath=null;uwpReady=false;uwpPreviewMode="compare";
  $("uwp-rows").replaceChildren();
  $("uwp-count").textContent=message;$("uwp-list-hint").textContent="";
  for(const id of ["uwp-all","uwp-none","uwp-apply","uwp-close"])$(id).hidden=true;
}
function updateUwpCount(){
  const rows=$("uwp-rows").querySelectorAll("input");
  const selected=[...rows].filter(x=>x.checked&&x.dataset.available==="true").length;
  if(uwpReady&&uwpPreviewMode==="restore")$("uwp-count").textContent="已選 "+selected+" / "+rows.length;
  $("uwp-apply").disabled=busy||!uwpReady||selected===0||uwpPreviewMode!=="restore";
}
function uwpDescription(row){
  const description=document.createElement("div"),heading=document.createElement("div");
  description.className="uwp-description";heading.className="uwp-row-heading";
  const name=document.createElement("strong");name.textContent=row.DisplayName||row.PackageFamilyName||row.AppContainerName||row.PackageFullName||row.TargetSID||row.ObservedSID||"無法辨識";
  const [text,kind]=UWP_STATES[row.Status]??[row.Status,"missing"];
  const badge=document.createElement("span");badge.className="uwp-state uwp-state-"+kind;badge.textContent=text;
  heading.append(name,badge);
  const detail=document.createElement("small");
  detail.textContent=[row.PackageFamilyName||row.AppContainerName||row.PackageFullName,row.TargetSID||row.ObservedSID,row.ObservationOnly?"僅比對，不直接還原":""].filter(Boolean).join(" · ");
  description.append(heading,detail);
  return {description,name:name.textContent};
}
async function removeUwpRow(row,name){
  try{
    if(row.Status==="cache"||row.Status==="same"){
      showUwpCache(await invoke("uwp_remove_cache",{key:row.Key}));
      log("uwp","已移除暫存："+name);
    }
    if(row.Status!=="cache"&&await confirmAction("移除目前豁免","將移除以下 AppContainer 的實際 Loopback 豁免（不影響其他規則）：\n"+name+"\n"+row.TargetSID)){
      await invoke("uwp_remove_current",{sid:row.TargetSID});
      log("uwp","已移除目前豁免："+row.TargetSID);
    }
  }finally{
    try{await openUwpPreview(null,"compare")}catch(error){log("ERROR",String(error))}
  }
}
async function openUwpPreview(path,mode="restore"){
  selectPage("uwp");
  resetUwpList("讀取中…");
  const compare=mode==="compare";
  try{
    const comparison=compare?await invoke("uwp_compare"):null;
    const rows=compare?comparison.Rows:await invoke("uwp_preview",{path});
    uwpPath=path;uwpPreviewMode=mode;
    $("uwp-list-hint").textContent=compare?(comparison.Warning??""):"還原模式：只能選擇目前已安裝且尚未豁免的 App。";
    for(const id of ["uwp-all","uwp-none","uwp-apply","uwp-close"])$(id).hidden=compare;
    if(compare){
      const count=status=>rows.filter(row=>row.Status===status).length;
      $("uwp-count").textContent="暫存 "+count("cache")+"／目前 "+count("current")+"／一致 "+count("same");
    }
    const fragment=document.createDocumentFragment();
    for(const row of rows){
      const item=document.createElement(compare?"div":"label");
      item.className="uwp-row";
      const {description,name}=uwpDescription(row);
      if(!compare){
        const box=document.createElement("input");
        box.type="checkbox";box.value=row.Key;
        const available=row.Status==="available";
        box.dataset.available=String(available);box.disabled=busy||!available;box.checked=available;
        box.addEventListener("change",updateUwpCount);item.append(box);
      }
      item.append(description);
      if(compare){
        const remove=document.createElement("button");remove.type="button";remove.textContent="移除";
        remove.disabled=busy;remove.onclick=()=>work(()=>removeUwpRow(row,name));
        item.append(remove);
      }
      fragment.append(item);
    }
    if(!rows.length){const empty=document.createElement("p");empty.className="muted uwp-empty";empty.textContent=compare?"沒有暫存或目前豁免。":"沒有可列出的備份項目。";fragment.append(empty);}
    $("uwp-rows").replaceChildren(fragment);
    uwpReady=true;updateUwpCount();
  }catch(error){
    resetUwpList("無法讀取清單");$("uwp-list-hint").textContent=String(error);throw error;
  }
}
$("uwp-preview").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-open",initial:""});
  if(path)await openUwpPreview(path);
});
$("uwp-compare-cache").onclick=()=>work(()=>openUwpPreview(null,"compare"));
$("uwp-restore-cache").onclick=()=>work(()=>openUwpPreview(null,"restore"));
$("uwp-all").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=x.dataset.available==="true");updateUwpCount()};
$("uwp-none").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=false);updateUwpCount()};
$("uwp-close").onclick=()=>work(()=>openUwpPreview(null,"compare"));
$("uwp-apply").onclick=()=>work(async()=>{
  const selected=[...$("uwp-rows").querySelectorAll("input:checked")].filter(x=>x.dataset.available==="true").map(x=>x.value);
  if(!uwpReady||uwpPreviewMode!=="restore"||!selected.length)return;
  if(!await confirmAction("確認還原 UWP Loopback","將為 "+selected.length+" 個 App 新增豁免。保留其他 App 設定，並要求目前登入帳號的管理員授權。"))return;
  try{
    const result=await invoke("uwp_restore",{path:uwpPath,selected});
    const status="新增 "+result.Added+"／已存在 "+result.Existing+"／未安裝略過 "+result.MissingPackage;
    $("uwp-status").textContent=status;log("uwp",status);
  }finally{
    try{await openUwpPreview(null,"compare")}catch(error){log("ERROR",String(error))}
  }
});
