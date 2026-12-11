"use strict";
let generatedCA=null,previewSequence=0,uwpPath=null,uwpPreviewOpen=false,uwpCache=null,uwpPreviewMode="restore";
function refreshSystemControls(){
  $("doh-trust").disabled=busy||!generatedCA;
  for(const id of ["doh-yaml","doh-url","doh-hosts"]){
    document.querySelector('[data-copy="'+id+'"]').disabled=busy||!$(id).value;
  }
  for(const input of $("uwp-rows").querySelectorAll("input"))input.disabled=busy||input.dataset.available!=="true";
  updateUwpCount();
  for(const id of ["uwp-compare-cache","uwp-restore-cache"])$(id).disabled=busy||!uwpCache;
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
    ?"暫存："+(date&&Number.isFinite(date.getTime())?date.toLocaleString("zh-TW"):snapshot.ExportedAt)+" · 可攜身分 "+snapshot.Recognized+"／無法辨識 "+snapshot.Unresolved
    :"尚未暫存；請按重新整理讀取目前豁免。";
  $("backup-uwp-status").textContent=snapshot?"匯出時包含 UWP Loopback 暫存（"+snapshot.Recognized+" 項）。":"未暫存 UWP Loopback；本次設定匯出不包含豁免。";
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
});
$("uwp-backup").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-save",initial:"uwp-loopback-exemptions.json"});
  if(!path)return;
  const snapshot=await invoke("uwp_backup",{path});
  showUwpCache(snapshot);
  const status="已匯出 "+snapshot.Recognized+" 個可攜身分："+path;
  $("uwp-status").textContent=status;log("uwp",status);
});
function updateUwpCount(){
  const rows=$("uwp-rows").querySelectorAll("input");
  const selected=[...rows].filter(x=>x.checked&&x.dataset.available==="true").length;
  if(uwpPreviewMode==="restore")$("uwp-count").textContent="已選 "+selected+" / "+rows.length;
  $("uwp-apply").disabled=busy||selected===0||uwpPreviewMode!=="restore";
}
async function openUwpPreview(path,mode="restore"){
  const rows=await invoke("uwp_preview",{path});
  uwpPath=path;uwpPreviewOpen=true;uwpPreviewMode=mode;$("uwp-rows").replaceChildren();
  const compare=mode==="compare";
  $("uwp-dialog-title").textContent=compare?"比對 UWP Loopback 豁免":"選擇 UWP Loopback 還原項目";
  $("uwp-dialog-hint").textContent=compare?"僅顯示與本機防火牆的比對結果，不修改任何豁免。":"只能選擇目前已安裝且尚未豁免的 App。";
  for(const id of ["uwp-all","uwp-none","uwp-apply"])$(id).hidden=compare;
  $("uwp-close").textContent=compare?"關閉":"取消";
  if(compare){
    const count=status=>rows.filter(row=>row.Status===status).length;
    $("uwp-count").textContent="可新增 "+count("available")+"／已存在 "+count("existing")+"／未安裝或無法比對 "+count("missing");
  }
  for(const row of rows){
    const label=document.createElement("label"),box=document.createElement("input"),description=document.createElement("span");
    box.type="checkbox";box.value=row.Key;
    const available=row.Status==="available";
    box.dataset.available=String(available);box.disabled=!available;box.checked=available;
    box.addEventListener("change",updateUwpCount);
    const name=document.createElement("strong");name.textContent=row.DisplayName||row.AppContainerName||"無法辨識";
    const detail=document.createElement("small");detail.textContent=(row.PackageFamilyName||row.AppContainerName||"")+" · "+({available:"可還原",existing:"已存在",missing:"未安裝／無法比對"}[row.Status]??row.Status);
    description.append(name,detail);
    if(!compare)label.append(box);
    label.append(description);$("uwp-rows").append(label);
  }
  $("uwp-dialog").showModal();updateUwpCount();
}
$("uwp-preview").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-open",initial:""});
  if(path)await openUwpPreview(path);
});
$("uwp-compare-cache").onclick=()=>work(()=>openUwpPreview(null,"compare"));
$("uwp-restore-cache").onclick=()=>work(()=>openUwpPreview(null,"restore"));
$("uwp-all").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=x.dataset.available==="true");updateUwpCount()};
$("uwp-none").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=false);updateUwpCount()};
$("uwp-close").onclick=()=>$("uwp-dialog").close();
$("uwp-dialog").addEventListener("cancel",e=>{if(busy)e.preventDefault()});
$("uwp-dialog").addEventListener("close",()=>{uwpPath=null;uwpPreviewOpen=false;$("uwp-rows").replaceChildren()});
$("uwp-apply").onclick=()=>work(async()=>{
  const selected=[...$("uwp-rows").querySelectorAll("input:checked")].filter(x=>x.dataset.available==="true").map(x=>x.value);
  if(!uwpPreviewOpen||uwpPreviewMode!=="restore"||!selected.length)return;
  if(!await confirmAction("確認還原 UWP Loopback","將為 "+selected.length+" 個 App 新增豁免。保留其他 App 設定，並要求目前登入帳號的管理員授權。"))return;
  const result=await invoke("uwp_restore",{path:uwpPath,selected});
  const status="新增 "+result.Added+"／已存在 "+result.Existing+"／未安裝略過 "+result.MissingPackage;
  $("uwp-status").textContent=status;log("uwp",status);$("uwp-dialog").close();
});
