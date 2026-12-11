"use strict";
let generatedCA=null,previewSequence=0,uwpPath=null;
function refreshSystemControls(){
  $("doh-trust").disabled=busy||!generatedCA;
  for(const id of ["doh-yaml","doh-url","doh-hosts"]){
    document.querySelector('[data-copy="'+id+'"]').disabled=busy||!$(id).value;
  }
  for(const input of $("uwp-rows").querySelectorAll("input"))input.disabled=busy||input.dataset.available!=="true";
  updateUwpCount();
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
$("uwp-backup").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-save",initial:"uwp-loopback-exemptions.json"});
  if(!path)return;
  const result=await invoke("uwp_backup",{path});
  const status="已讀取 "+result.Total+" 個豁免；可攜身分 "+result.Recognized+"／無法辨識 "+result.Unresolved+"／重複 "+result.Duplicates+"："+path;
  $("uwp-status").textContent=status;log("uwp",status);
});
function updateUwpCount(){
  const rows=$("uwp-rows").querySelectorAll("input");
  const selected=[...rows].filter(x=>x.checked&&x.dataset.available==="true").length;
  $("uwp-count").textContent="已選 "+selected+" / "+rows.length;
  $("uwp-apply").disabled=busy||selected===0;
}
$("uwp-preview").onclick=()=>work(async()=>{
  const path=await invoke("pick_path",{kind:"json-open",initial:""});
  if(!path)return;
  const rows=await invoke("uwp_preview",{path});
  uwpPath=path;$("uwp-rows").replaceChildren();
  for(const row of rows){
    const label=document.createElement("label"),box=document.createElement("input"),description=document.createElement("span");
    box.type="checkbox";box.value=row.Key;
    const available=row.Status==="available";
    box.dataset.available=String(available);box.disabled=!available;box.checked=available;
    box.addEventListener("change",updateUwpCount);
    const name=document.createElement("strong");name.textContent=row.DisplayName||row.AppContainerName||"無法辨識";
    const detail=document.createElement("small");detail.textContent=(row.PackageFamilyName||row.AppContainerName||"")+" · "+({available:"可還原",existing:"已存在",missing:"未安裝／無法比對"}[row.Status]??row.Status);
    description.append(name,detail);label.append(box,description);$("uwp-rows").append(label);
  }
  $("uwp-dialog").showModal();updateUwpCount();
});
$("uwp-all").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=x.dataset.available==="true");updateUwpCount()};
$("uwp-none").onclick=()=>{$("uwp-rows").querySelectorAll("input").forEach(x=>x.checked=false);updateUwpCount()};
$("uwp-close").onclick=()=>$("uwp-dialog").close();
$("uwp-dialog").addEventListener("cancel",e=>{if(busy)e.preventDefault()});
$("uwp-dialog").addEventListener("close",()=>{uwpPath=null;$("uwp-rows").replaceChildren()});
$("uwp-apply").onclick=()=>work(async()=>{
  const selected=[...$("uwp-rows").querySelectorAll("input:checked")].filter(x=>x.dataset.available==="true").map(x=>x.value);
  if(!uwpPath||!selected.length)return;
  if(!await confirmAction("確認還原 UWP Loopback","將為 "+selected.length+" 個 App 新增豁免。保留其他 App 設定，並要求目前登入帳號的管理員授權。"))return;
  const result=await invoke("uwp_restore",{path:uwpPath,selected});
  const status="新增 "+result.Added+"／已存在 "+result.Existing+"／未安裝略過 "+result.MissingPackage;
  $("uwp-status").textContent=status;log("uwp",status);$("uwp-dialog").close();
});
