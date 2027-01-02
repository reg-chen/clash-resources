// Exercise the actual updater controller, without network or native IPC.
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../ui/update.js"), "utf8");
function fixture(enabled=false) {
  const els=new Map(), calls=[];
  const $=id=>{
    if(!els.has(id))els.set(id,{hidden:false,disabled:false,checked:false,open:false,textContent:"",title:"",
      classList:{toggle(){}},setAttribute(){},addEventListener(){},showModal(){this.open=true;},close(){this.open=false;}});
    return els.get(id);
  };
  const context={$,state:{auto_check_update:enabled,auto_update_scheduler:false},busy:false,log(){},setBusy(value){context.busy=value;},
    work:async fn=>fn(),refreshSchedule:async()=>{},
    invoke:async(command,args)=>{
      calls.push({command,args});
      if(command==="check_update")return {available:true,published_at:"2027-01-01T00:00:00Z",size:19308544,sha256:"ab".repeat(32)};
      if(command==="install_update")return true;
      if(command==="install_update_pair")return {restart:false,message:"排程 EXE 已更新"};
    }};
  vm.createContext(context);vm.runInContext(source,context);
  return {context,$,calls,flush:()=>new Promise(resolve=>setImmediate(resolve))};
}
test("updater startup is offline by default and opt-in checks never install",async()=>{
  const f=fixture(false);f.context.scheduleUpdateCheck();await f.flush();
  assert.deepEqual(f.calls,[]);
  f.context.state.auto_check_update=true;f.context.scheduleUpdateCheck();await f.flush();
  assert.deepEqual(f.calls.map(c=>c.command),["check_update"]);
  assert.equal(f.$("update-dialog").open,false);
  assert.equal(f.$("update-open").title,"有可用更新");
  f.context.scheduleUpdateCheck();await f.flush();
  assert.equal(f.calls.length,1);
});
test("explicit update checks, persists preference, and sends only the selected digest",async()=>{
  const f=fixture();
  f.$("update-open").onclick();await f.flush();
  assert.equal(f.$("update-dialog").open,true);
  assert.match(f.$("update-status").textContent,/有可用更新/);
  f.$("update-auto-check").checked=true;await f.$("update-auto-check").onchange();
  assert.equal(f.context.state.auto_check_update,true);
  assert.equal(f.calls[1].command,"save_auto_check_update");
  assert.equal(f.calls[1].args.enabled,true);
  await f.$("update-install").onclick();
  assert.equal(f.calls[2].command,"install_update");
  assert.equal(f.calls[2].args.sha256,"ab".repeat(32));
  assert.equal(Object.keys(f.calls[2].args).length,1);
  assert.equal(f.context.busy,true);
});

test("schedule dialog saves shared opt-in and can update both executable copies",async()=>{
  const f=fixture();
  f.$("schedule-auto-update").checked=true;
  await f.$("schedule-auto-update").onchange();
  assert.equal(f.context.state.auto_update_scheduler,true);
  assert.equal(f.calls[0].command,"save_auto_update_scheduler");
  assert.equal(f.calls[0].args.enabled,true);
  await f.$("schedule-update-pair").onclick();
  assert.equal(f.calls[1].command,"install_update_pair");
  assert.equal(f.calls[1].args,undefined);
  assert.equal(f.$("schedule-result").textContent,"排程 EXE 已更新");
});
