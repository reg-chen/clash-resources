"use strict";
const $=id=>document.getElementById(id);
const invoke=(command,args={})=>window.__TAURI__.core.invoke(command,args);
let state,task=null,busy=false,activeProvider="pia";let providerAccounts={};
const log=(scope,message)=>{
  const node=$("log");node.append(document.createTextNode("["+scope+"] "+message+"\n"));
  if(node.textContent.length>300000)node.textContent=node.textContent.slice(-240000);
  if(!$("log-panel").hidden)node.scrollTop=node.scrollHeight;
};
let summaryMode=false,summaryLoading=false;
function summaryText(records){
  if(!records.length)return "尚無 MRS 建置紀錄";
  const status={updated:"已更新",unchanged:"無 MRS 變更",failed:"失敗"};
  const phase={prepare:"準備",validate:"驗證",compiler:"編譯器",build:"建置",cleanup:"清理",controller:"Controller"};
  return records.map(r=>{
    const date=new Date(r.started),when=Number.isNaN(date.getTime())?r.started:date.toLocaleString("zh-TW",{hour12:false});
    const lines=[when+" · "+(r.trigger==="gui"?"手動":"CLI／排程"),(status[r.status]??r.status)+" · "+r.duration_secs+"s"+(r.sources===null?"":" · "+r.sources+" 來源")];
    if(r.root)lines.push(r.root);
    if(r.status==="failed")lines.push("失敗階段："+(phase[r.phase]??r.phase));
    for(const change of r.changes){
      const path=change.path.replace(/^rules\//,"").replace("/mrs/","/");
      const c=change.counts;
      lines.push(path);
      if(c){
        const net=c.added-c.removed;
        lines.push("  +"+c.added.toLocaleString()+" / -"+c.removed.toLocaleString()+" · "+(net>=0?"+":"")+net.toLocaleString()+" · Total "+c.total.toLocaleString());
      }else lines.push("  N/A（無法解碼比較）");
    }
    if(r.pending)lines.push("Controller 待重試："+r.pending);
    return lines.join("\n");
  }).join("\n\n──────────────────\n\n");
}
async function refreshSummary(){
  if(summaryLoading)return;
  summaryLoading=true;
  const node=$("summary-history");
  try{
    const next=summaryText(await invoke("mrs_summary_history"));
    if(node.textContent!==next){const top=node.scrollTop;node.textContent=next;node.scrollTop=top;}
  }catch(error){node.textContent="無法讀取 Summary："+String(error);}
  finally{summaryLoading=false;}
}
function selectLogMode(summary){
  summaryMode=summary;
  $("log").hidden=summary;$("summary-history").hidden=!summary;
  $("clear-log").hidden=summary;$("refresh-summary").hidden=!summary;
  for(const [id,selected] of [["log-live",!summary],["log-summary",summary]]){
    const el=$(id);el.classList.toggle("selected",selected);el.setAttribute("aria-pressed",String(selected));
  }
  if(summary)void refreshSummary();
  else $("log").scrollTop=$("log").scrollHeight;
}
$("log-live").onclick=()=>selectLogMode(false);
$("log-summary").onclick=()=>selectLogMode(true);
$("refresh-summary").onclick=refreshSummary;
// Scheduled builds share the same persisted records, even while GUI is open.
setInterval(()=>{if(summaryMode&&!$("log-panel").hidden)void refreshSummary();},15000);
window.addEventListener("focus",()=>{if(summaryMode&&!$("log-panel").hidden)void refreshSummary();});
function setLogVisible(visible){
  $("log-panel").hidden=!visible;
  const toggle=$("log-toggle");
  toggle.setAttribute("aria-expanded",String(visible));
  toggle.classList.toggle("selected",visible);
  toggle.title=visible?"隱藏 Log":"顯示 Log";
  toggle.setAttribute("aria-label",toggle.title);
  if(visible){
    if(summaryMode)void refreshSummary();
    else {const node=$("log");node.scrollTop=node.scrollHeight;}
  }
}
// Keep the main shell at its pre-toggle width while native resizing catches
// up. Reveal/clip the sidebar at the right edge instead of squeezing the
// main layout once before the resize and again afterwards.
let logLayoutPending=false,logResizeTimer;
function waitForViewport(target){
  return new Promise(resolve=>{
    let timer,frame;
    const finish=()=>{clearTimeout(timer);cancelAnimationFrame(frame);resolve();};
    const check=()=>{if(Math.abs(window.innerWidth-target)<=2)finish();else frame=requestAnimationFrame(check);};
    timer=setTimeout(finish,350);
    frame=requestAnimationFrame(check);
  });
}
async function syncLogLayout(visible,change=false){
  if(logLayoutPending)return;
  logLayoutPending=true;
  clearTimeout(logResizeTimer);
  const shell=document.querySelector(".main-shell");
  const before=window.innerWidth;
  const width=shell.getBoundingClientRect().width;
  shell.style.flex="0 0 "+width+"px";
  if(change&&visible)setLogVisible(true);
  try{
    const delta=await invoke("log_layout",{visible});
    if(Number.isFinite(delta)&&Math.abs(delta)>0.5)await waitForViewport(before+delta);
  }catch(error){log("WARN","Log 視窗配置："+error);}
  finally{
    if(change&&!visible)setLogVisible(false);
    shell.style.removeProperty("flex");
    if(visible){const node=$("log");node.scrollTop=node.scrollHeight;}
    logLayoutPending=false;
  }
}
$("log-toggle").onclick=()=>syncLogLayout($("log-panel").hidden,true);
window.addEventListener("resize",()=>{
  if(logLayoutPending)return;
  clearTimeout(logResizeTimer);
  logResizeTimer=setTimeout(()=>syncLogLayout(!$("log-panel").hidden),180);
});
const themeModes=["system","light","dark"];
const themeLabels={system:"跟隨系統",light:"淺色",dark:"深色"};
function nextTheme(mode){return themeModes[(themeModes.indexOf(mode)+1)%themeModes.length];}
function applyTheme(mode){
  mode=themeModes.includes(mode)?mode:"system";
  document.documentElement.dataset.theme=mode;
  const button=$("theme-toggle");
  button.dataset.mode=mode;
  for(const icon of button.querySelectorAll("[data-theme-icon]"))icon.toggleAttribute("hidden",icon.dataset.themeIcon!==mode);
  const description="主題："+themeLabels[mode]+"；切換至"+themeLabels[nextTheme(mode)];
  button.title=description;
  button.setAttribute("aria-label",description);
}
async function loadTheme(mode){
  applyTheme(mode);
  try{await invoke("apply_theme",{mode:$("theme-toggle").dataset.mode});}
  catch(error){log("WARN","視窗主題："+error);}
}
$("theme-toggle").onclick=()=>work(async()=>{
  const mode=nextTheme($("theme-toggle").dataset.mode),previous=state.theme??"system";
  try{await invoke("save_theme",{mode});state.theme=mode;applyTheme(mode);await invoke("apply_theme",{mode});}
  catch(error){applyTheme(state.theme??previous);throw error;}
});
function setBusy(value){
  busy=value;
  document.querySelectorAll("main button,#clear-log,nav button,main input,main select,main textarea,header button:not(#log-toggle),dialog#schedule-dialog button,dialog#schedule-dialog input,dialog#schedule-dialog select,dialog#controller-dialog button,dialog#controller-dialog input,dialog#source-dialog button,dialog#source-dialog input,dialog#source-dialog select,dialog#settings-dialog button,dialog#settings-dialog input,dialog#output-setup-dialog button,dialog#output-setup-dialog input").forEach(el=>el.disabled=value||el.dataset.sourceMissing==="true");
  refreshOutputSetupControls();
  $("app-status").textContent=value?"執行中":"就緒";if(!value&&state){refreshProvider();if(typeof refreshSystemControls==="function")refreshSystemControls()}
}
async function work(fn){
  if(busy)return;
  setBusy(true);
  let failed=false;
  try{await fn()}catch(error){failed=true;log("ERROR",String(error));if($("schedule-dialog").open)$("schedule-result").textContent=String(error)}
  finally{setBusy(false);if(failed)$("app-status").textContent="操作失敗"}
}
function confirmAction(title,message){
  const dlg=$("confirm-dialog");$("confirm-title").textContent=title;$("confirm-text").textContent=message;
  return new Promise(resolve=>{
    let answer=false;
    $("confirm-yes").onclick=()=>{answer=true;dlg.close()};
    $("confirm-no").onclick=()=>dlg.close();
    dlg.addEventListener("close",()=>resolve(answer),{once:true});dlg.showModal();
  });
}
function mrsForm(hours=state.mrs.hours??2){
  return {directory:$("mrs-dir").value.trim(),mihomo:$("mrs-exe").value.trim(),hours:Number(hours),sources:sourceDefinitions()};
}
async function confirmTakeover(form){
  const root=await invoke("mrs_takeover",{directory:form.directory});
  if(root&&!await confirmAction("接管現有 MRS","此目錄已有 MRS。請先將四個同名 HTTP provider 改為 type: file，移除 url，保留原 path。\n\n"+root+"\n\n確認已切換並允許本機建置接管？"))throw new Error("未確認接管既有 MRS");
  return root;
}
const field=(label,id,type,value,attrs={})=>{
  const l=document.createElement("label");l.htmlFor=id;l.textContent=label;
  const el=document.createElement(type==="select"?"select":"input");el.id=id;
  if(type!=="select")el.type=type;
  Object.assign(el,attrs);el.value=value;
  $("schedule-fields").append(l,el);return el;
};
function toggleInterval(){
  const input=$("schedule-days"),label=document.querySelector('label[for="schedule-days"]');
  const show=$("schedule-mode").value==="interval";input.hidden=!show;label.hidden=!show;input.required=show;
}
async function refreshSchedule(){
  try{
    const rows=await invoke("schedule_status");
    const name={mrs:"Clash Local MRS Refresh",warp:"Clash WARP Refresh",warp_network:"Clash WARP Network Refresh"}[task];
    const row=rows.find(x=>x.name===name);
    const status=$("schedule-status");
    status.textContent=!row?.installed?"尚未安裝":("已安裝 · "+(["未知","停用","排隊中","就緒","執行中"][row.state]??row.state)+" · Last result: "+(row.last_result??"—")+"\n"+(!row.executable_ready?"排程 EXE 路徑不符或檔案遺失":row.executable_matches?"排程 EXE 與主程式一致":"排程 EXE 與主程式內容不同"));
    status.title=row?.action_path??"";
  }catch(e){$("schedule-status").textContent="狀態查詢失敗："+e}
}
async function openSchedule(kind){
  $("schedule-auto-update").checked=Boolean(state.auto_update_scheduler);
  task=kind;$("schedule-title").textContent=(kind==="mrs"?"MRS":kind==="warp_network"?"WARP 網路變更":"WARP")+" 工作排程";
  $("schedule-fields").replaceChildren();$("schedule-result").textContent="";$("schedule-status").textContent="查詢中";
  if(kind==="mrs"){
    field("執行頻率（小時）","schedule-hours","number",state.mrs.hours??2,{min:1,max:744,required:true});
    $("schedule-hint").textContent="每 24 小時：03:20；其他間隔從下一個 :32 開始。輸出目錄沿用 MRS 設定。";
  }else if(kind==="warp_network"){
    field("WAN IP 檢查間隔（分鐘）","schedule-minutes","number",state.warp_network_schedule?.poll_minutes??15,{min:0,max:1440,required:true});
    field("輸出目錄","schedule-dir","text",state.warp_network_schedule?.out_dir||$("warp-dir").value.trim()||"",{required:true});
    $("schedule-hint").textContent="登入、網路連線變更後檢查直連公網 IPv4；僅 IP 改變時重新生成。0 = 不定期檢查。首次建立基準時重新生成。";
  }else{
    const mode=field("執行頻率","schedule-mode","select","");
    for(const [value,label] of [["monthly","每月 5、10、15、20、25、30 日（預設）"],["interval","每 N 天"]]){const option=new Option(label,value);mode.add(option)}
    mode.value=state.warp_schedule?.mode==="interval"?"interval":"monthly";
    field("間隔天數 N","schedule-days","number",state.warp_schedule?.interval??5,{min:1,max:365});
    field("執行時間","schedule-time","time",state.warp_schedule?.time??"03:00",{required:true});
    field("輸出目錄","schedule-dir","text",$("warp-dir").value.trim()||"",{required:true});
    mode.onchange=toggleInterval;toggleInterval();
    $("schedule-hint").textContent="使用 P: 映射磁碟時，Windows 使用者必須已登入。";
  }
  $("schedule-dialog").showModal();await refreshSchedule();
}
$("schedule-form").onsubmit=event=>{
  event.preventDefault();
  work(async()=>{
    let request;
    if(task==="mrs"){
      const form=mrsForm($("schedule-hours").value);
      const confirmed_root=await confirmTakeover(form);
      request={task,form,confirmed_root};
    }else if(task==="warp_network"){
      request={task,out_dir:$("schedule-dir").value.trim(),poll_minutes:Number($("schedule-minutes").value)};
    }else{
      request={task,out_dir:$("schedule-dir").value.trim(),mode:$("schedule-mode").value,time:$("schedule-time").value,interval_days:$("schedule-mode").value==="interval"?Number($("schedule-days").value):5};
    }
    const result=await invoke("schedule_install",{request});
    if(task==="mrs")state.mrs.hours=request.form.hours;
    else if(task==="warp_network"){state.warp_network_schedule={out_dir:request.out_dir,poll_minutes:request.poll_minutes}}
    else{state.warp_schedule={mode:request.mode,time:request.time,interval:request.interval_days};$("warp-dir").value=request.out_dir;storeProvider()}
    $("schedule-result").textContent=result;await refreshSchedule();
  });
};
$("schedule-remove").onclick=()=>work(async()=>{
  if(!await confirmAction("移除排程","確定移除 "+task.toUpperCase()+" 工作排程？"))return;
  $("schedule-result").textContent=await invoke("schedule_remove",{task});await refreshSchedule();
});
$("schedule-close").onclick=()=>$("schedule-dialog").close();
$("schedule-dialog").addEventListener("cancel",e=>{if(busy)e.preventDefault()});
document.querySelectorAll("[data-schedule]").forEach(b=>b.onclick=()=>openSchedule(b.dataset.schedule));
function selectPage(tab){
  document.querySelectorAll("[data-tab]").forEach(x=>x.classList.toggle("selected",x.dataset.tab===tab));
  document.querySelectorAll(".page").forEach(x=>x.hidden=x.id!==tab);
  if(tab==="licenses"&&!$("license-text").dataset.loaded){invoke("license_notices").then(value=>{$("license-text").textContent=value;$("license-text").dataset.loaded="true"}).catch(e=>{$("license-text").textContent=String(e)})}
}
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>{
  if(b.dataset.tab==="uwp"){work(()=>openUwpPreview(null,"compare"));return;}
  selectPage(b.dataset.tab);
});
$("select-all").onclick=()=>$("sources").querySelectorAll("input[type=checkbox]:not(:disabled)").forEach(x=>x.checked=true);
$("clear-all").onclick=()=>$("sources").querySelectorAll("input[type=checkbox]").forEach(x=>x.checked=false);
$("clear-log").onclick=()=>$("log").replaceChildren();
$("mrs-save").onclick=()=>work(async()=>{
  const form=mrsForm();const confirmedRoot=await confirmTakeover(form);
  await invoke("save_mrs",{form,confirmedRoot});log("mrs","設定已儲存");
});
$("mrs-run").onclick=()=>work(async()=>{
  const form=mrsForm();const confirmedRoot=await confirmTakeover(form);
  try{
    const result=await invoke("build_mrs",{form,confirmedRoot});
    log("mrs",result.pending.length?"MRS 有效；Controller 通知待重試："+result.pending.join(", "):"建置成功："+result.root);
  }finally{if(summaryMode&&!$("log-panel").hidden)void refreshSummary();}
});
function providerForm(){
  return {provider:activeProvider,openvpn:$("provider-ov").checked,wireguard:$("provider-wg").checked,udp_zip:$("provider-udp").value.trim(),tcp_zip:$("provider-tcp").value.trim(),out_dir:$("warp-dir").value.trim(),single_file:$("provider-single").value==="true",exclude_streaming:$("provider-exclude").checked,safe_paths:$("provider-safe").checked,...(activeProvider==="warp"?{warp_port:Number($("warp-port").value)}:{})};
}
function storeProvider(){
  const {safe_paths,provider,...settings}=providerForm();
  state.providers[provider]={...settings,remember_credentials:$("provider-remember").checked};
}
function restoreProvider(provider){
  activeProvider=provider;const p=state.providers[provider]??{};
  $("provider").value=provider;$("provider-ov").checked=p.openvpn??provider!=="warp";$("provider-wg").checked=p.wireguard??provider!=="surfshark";
  $("provider-udp").value=p.udp_zip??"";$("provider-tcp").value=p.tcp_zip??"";$("warp-dir").value=p.out_dir??"";
  $("provider-safe").checked=false;$("provider-remember").checked=p.remember_credentials??providerAccounts[provider]?.saved??false;
  const ports=state.warp_ports??[];
  $("warp-port").replaceChildren(...ports.map(port=>new Option(port===ports[0]?`${port}（預設）`:String(port),String(port))));
  $("warp-port").value=String(p.warp_port??ports[0]??"");
  $("provider-single").value=String(p.single_file??false);$("provider-exclude").checked=p.exclude_streaming??true;
  refreshProvider();
}
function refreshProvider(){
  const warp=activeProvider==="warp",ss=activeProvider==="surfshark";
  if(warp){$("provider-ov").checked=false;$("provider-wg").checked=true}
  if(ss)$("provider-wg").checked=false;
  $("provider-ov").disabled=busy||warp;$("provider-wg").disabled=busy||warp||ss;
  for(const id of ["provider-udp-row","provider-udp-label","provider-auth","provider-auth-label","provider-single","provider-mode-label","provider-filter","provider-filter-label"])$(id).hidden=warp;
  for(const id of ["provider-tcp-label","provider-tcp-row"])$(id).hidden=warp||ss;
  $("provider-udp-label").textContent=ss?"OpenVPN ZIP":"OpenVPN UDP ZIP";
  for(const id of ["provider-udp","provider-tcp"])$(id).disabled=busy||!$("provider-ov").checked;
  document.querySelectorAll('[data-kind="zip"]').forEach(b=>b.disabled=busy||!$("provider-ov").checked);
  $("warp-port-label").hidden=!warp;$("warp-port").hidden=!warp;$("warp-port").disabled=busy||!warp;
  $("warp-schedule").disabled=busy||!warp;
  $("warp-network-schedule").hidden=!warp;$("warp-network-schedule").disabled=busy||!warp;
  const account=providerAccounts[activeProvider]??{};
  $("provider-credential-status").textContent=account.saved?"已儲存":account.session?"本次已設定":"未設定";
  $("provider-credential-edit").disabled=busy||warp;
  $("provider-credential-clear").disabled=busy||warp||!(account.saved||account.session);
}
$("provider").onchange=()=>{storeProvider();restoreProvider($("provider").value)};
$("provider-ov").onchange=refreshProvider;
async function reloadAccounts(){providerAccounts=await invoke("account_status");refreshProvider();}
$("provider-credential-edit").onclick=()=>work(async()=>{
  if(await invoke("edit_account",{provider:activeProvider,remember:$("provider-remember").checked})){
    await reloadAccounts();storeProvider();log("provider","帳密已設定");
  }
});
$("provider-credential-clear").onclick=()=>work(async()=>{
  if(await invoke("forget_account",{provider:activeProvider})){
    $("provider-remember").checked=false;await reloadAccounts();storeProvider();log("provider","已清除帳密");
  }
});
document.querySelectorAll("[data-pick]").forEach(b=>b.onclick=()=>work(async()=>{
  const target=$(b.dataset.pick),path=await invoke("pick_path",{kind:b.dataset.kind,initial:target.value});
  if(path!==null){target.value=path;target.dispatchEvent(new Event("input"))}
}));
$("warp-run").onclick=()=>work(async()=>{
  const form=providerForm();storeProvider();
  const result=await invoke("generate_provider",{form});
  if(result===null)return;
  log("provider","生成成功："+result.root);
  if(result.pending.length)log("WARN","Controller 通知待重試："+result.pending.join(", "));
  for(const message of result.warnings)log("WARN",message);
  $("provider-safe").checked=false;
});
$("controller-open").onclick=()=>work(async()=>{
  const p=await invoke("controller_settings");
  $("controller-mrs").checked=p.mrs;$("controller-warp").checked=p.warp;$("controller-url").value=p.url;$("controller-url").dataset.original=p.url;
  $("controller-secret-status").textContent=p.secret_configured?"已設定":"未設定";
  $("controller-secret-action").value="keep";
  $("controller-warning").textContent="MRS、WARP 通知與 DoH 共用 Controller URL；通知開關獨立。";
  $("controller-dialog").showModal();
});
$("controller-close").onclick=()=>$("controller-dialog").close();
$("controller-form").onsubmit=e=>{e.preventDefault();work(async()=>{
  if(!await invoke("save_controller",{form:{mrs:$("controller-mrs").checked,warp:$("controller-warp").checked,url:$("controller-url").value,action:$("controller-secret-action").value}}))return;
  $("controller-dialog").close();log("controller","設定已儲存");
  if($("controller-url").value.trim()!==$("controller-url").dataset.original)await updateDohPreview();
})};
const OUTPUT_PATH_FIELDS=["pia","surfshark","warp","mrs","doh"];
const DEFAULT_OUTPUT_ROOT="P:\\Clash";
function refreshOutputSetupControls(){
  if(!$("output-setup-dialog").open)return;
  const unified=$("output-setup-unified").checked;
  for(const [id,visible] of [["output-setup-common",unified],["output-setup-fields",!unified]]){
    const group=$(id);group.hidden=!visible;
    group.querySelectorAll("input,button").forEach(el=>el.disabled=busy||!visible);
  }
}
function applyInitialOutput(result){
  state.output_setup=null;
  state.mrs.directory=result.mrs;
  $("mrs-dir").value=result.mrs;
  for(const name of ["pia","surfshark","warp"]){
    state.providers[name]={...state.providers[name],out_dir:result[name]};
  }
  $("warp-dir").value=result[activeProvider];
  state.doh.cert_root=result.doh;
  $("doh-dir").value=result.doh;
}
async function showOutputSetup(){
  if(!state?.output_setup)return;
  const setup=await invoke("begin_output_setup");
  state.output_setup=setup;
  if(!setup)return;
  const values=OUTPUT_PATH_FIELDS.map(name=>setup[name]||DEFAULT_OUTPUT_ROOT);
  OUTPUT_PATH_FIELDS.forEach((name,i)=>{$("output-setup-"+name).value=values[i]});
  const unified=values.every(path=>path===values[0]);
  $("output-setup-unified").checked=unified;
  $("output-setup-root").value=unified?values[0]:DEFAULT_OUTPUT_ROOT;
  $("output-setup-status").textContent="";
  $("output-setup-dialog").showModal();
  refreshOutputSetupControls();
}
$("output-setup-unified").onchange=refreshOutputSetupControls;
let closeAppAfterSetup=false;
$("output-setup-form").onsubmit=e=>{
  e.preventDefault();
  if(busy)return;
  const closeApp=closeAppAfterSetup;closeAppAfterSetup=false;
  const unified=$("output-setup-unified").checked;
  const paths=Object.fromEntries(OUTPUT_PATH_FIELDS.map(name=>[name,$(unified?"output-setup-root":"output-setup-"+name).value.trim()]));
  work(async()=>{
    try{
      $("output-setup-status").textContent="";
      const result=await invoke("save_initial_output",{paths});
      applyInitialOutput(result);
      $("output-setup-dialog").close();
    }catch(error){$("output-setup-status").textContent=String(error);throw error;}
    if(closeApp)await window.__TAURI__.window.getCurrentWindow().close();
  });
};
$("output-setup-dialog").addEventListener("cancel",e=>{
  e.preventDefault();
  if(!busy)$("output-setup-form").requestSubmit();
});
// A hidden WebView may throttle animation frames; bound the paint barrier.
function firstPaint(){
  return new Promise(resolve=>{
    let first,second,timer;
    const finish=()=>{clearTimeout(timer);cancelAnimationFrame(first);cancelAnimationFrame(second);resolve();};
    timer=setTimeout(finish,180);
    first=requestAnimationFrame(()=>{second=requestAnimationFrame(finish);});
  });
}
window.addEventListener('DOMContentLoaded',async()=>{
  setBusy(true);
  try{
    state=await invoke("initial_state");
    await loadTheme(state.theme);
    // Event registration uses local capability permissions only.
    await window.__TAURI__.event.listen("toolkit-log",event=>log(event.payload.scope,event.payload.message));
    await window.__TAURI__.event.listen("output-setup-close-requested",()=>{
      if(!$("output-setup-dialog").open||busy)return;
      closeAppAfterSetup=true;
      $("output-setup-form").requestSubmit();
    });
    restoreProvider(["pia","surfshark","warp"].includes(state.provider)?state.provider:"pia");$("mrs-dir").value=state.mrs.directory??"";$("mrs-exe").value=state.mrs.mihomo??"";
    await reloadAccounts();
    restoreProvider(activeProvider);
    renderSources(state.mrs.sources??[]);
    if(typeof initSystem==="function")await initSystem(state.doh);
    setBusy(false);
    await showOutputSetup();
    if(typeof scheduleUpdateCheck==="function")scheduleUpdateCheck();
  }catch(error){
    log("ERROR",String(error));$("app-status").textContent="初始化失敗";
    setLogVisible(true);
  }finally{
    await firstPaint();
    try{
      await invoke("reveal_window");
    }catch(error){log("ERROR",String(error));}
  }
});
$("controller-dialog").addEventListener("cancel",e=>{if(busy)e.preventDefault()});

$("provider-save").onclick=()=>work(async()=>{
  const form=providerForm();await invoke("save_provider",{form});storeProvider();log("provider","設定已儲存");
});
$("provider-remember").onchange=storeProvider;
