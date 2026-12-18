const fs = require("node:fs"), vm = require("node:vm"), assert = require("node:assert/strict");
const test = require("node:test");
class E {
  children=[]; dataset={}; value=""; classList={toggle(){},remove(){},add(){}};
  appendChild(c){this.children.push(c);return c}
  append(...c){this.children.push(...c)}
  replaceChildren(...c){this.children=c}
  setAttribute(){}
  addEventListener(k,f){this[k]=f}
  querySelectorAll(){return []}
}
test("monitor tabs, filter and simultaneous IP alert",()=>{
  const nodes={};
  const byId=id=>nodes[id]??=new E();
  const document={getElementById:byId,createElement:()=>new E(),querySelectorAll:()=>[]};
  const ctx=vm.createContext({document,Option:E,setInterval(){},fetch:()=>new Promise(()=>{})});
  for(const f of ["monitor","app"])vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  const at=Math.floor(Date.now()/1000);
  const d={id:1,user:"test",label:"mobile",enabled:true,today:[22,11],month:[24,12],total:[26,13]};
  const c={device_id:1,ip:"192.0.2.5",source:"hy-primary",peers:1,active:true,started:at-300,seen:at};
  ctx.renderIP({monitor:{at,rates:{1:[1,2]}},devices:[d,{...d,id:2}],connections:[c,{...c,ip:"192.0.2.7"}],interval:15,sessions:[]});
  assert.match(byId("monitor-alert").textContent,/2 个来源 IP/);
  assert.equal(byId("monitor-body").children.length,2);
  for(const mode of ["live","history","bytes"]){
    vm.runInContext('monitorMode="'+mode+'";renderMonitor()',ctx);
    assert.equal(byId("monitor-body").children.length,2);
  }
  byId("monitor-device").value="2";
  byId("monitor-device").change();
  assert.equal(byId("monitor-body").children.length,1);
  assert.equal(byId("monitor-alert").textContent,"");
});

test("selecting an overview row scopes only downloads by unique device id",()=>{
  const nodes={};
  const byId=id=>nodes[id]??=new E();
  const document={getElementById:byId,createElement:()=>new E(),querySelectorAll:()=>[]};
  const ctx=vm.createContext({document,Option:E,setInterval(){},fetch:()=>new Promise(()=>{})});
  for(const f of ["monitor","app"]) vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  const devices=["alice","bob","carol"].map((user,i)=>({user,id:i+1,label:"phone",enabled:true}));
  const sessions=Array.from({length:102},(_,i)=>({
    device_id:i<101?1:2, username:i<101?"alice":"bob", device_label:"phone",
    last_seen_at:new Date().toISOString(),client_ip:"192.0.2.1",client_ua:"Client/"+i,protocol:"sub-fetch",fetch_count:1
  }));
  const data={devices,sessions,monitor:{at:Date.now()/1000},interval:15};
  ctx.renderIP(data);
  const click=i=>byId("monitor-body").children[i].click();
  const rows=()=>byId("online-tbody").children;
  const summary=()=>byId("online-summary").textContent;
  assert.equal(summary(),"102 条来源记录");
  assert.equal(rows().length,200);
  byId("more-sources").click();
  assert.equal(rows().length,204);
  click(1);
  assert.equal(byId("monitor-body").children.length,3);
  assert.equal(summary(),"1 条来源记录");
  assert.equal(rows()[0].children[0].children[0].textContent,"bob");
  ctx.renderIP(data);
  assert.match(byId("monitor-body").children[1].className,/source-selected/);
  assert.match(byId("ip-total").textContent,/bob \/ phone · 1 个独立 IP/);
  click(0);
  assert.equal(summary(),"101 条来源记录");
  click(0);
  assert.equal(summary(),"102 条来源记录");
  click(2);
  assert.equal(summary(),"0 条来源记录");
  byId("clear-source").click();
  assert.equal(summary(),"102 条来源记录");
  click(0);
  ctx.renderIP({...data,devices:devices.slice(1)});
  assert.match(byId("ip-total").textContent,/全部设备/);
});

test("user traffic sums device rates but retains earlier account totals",()=>{
  const ctx=vm.createContext({});
  vm.runInContext(fs.readFileSync(__dirname+"/dist/monitor.js","utf8"),ctx);
  const users=[{user_id:7,total:[130,220]},{user_id:9,total:[0,0]}];
  const devices=[{user_id:7,id:2},{user_id:7,id:3},{user_id:9,id:7}];
  const groups=ctx.usageRows(users,devices,{2:[1,2],3:[4,8],7:[10,10]});
  assert.equal(groups.length,2);
  assert.equal(groups[0].count,2);
  assert.deepEqual([...groups[0].rate],[5,10]);
  assert.deepEqual(groups[0].total,[130,220]);
  assert.deepEqual([...groups[1].rate],[10,10]);
});

test("audit shows localized reasons, signed links, and page navigation", async () => {
  const nodes = {};
  const byId = id => nodes[id] ??= new E();
  const document = {getElementById:byId,createElement:()=>new E(),querySelectorAll:()=>[]};
  const ctx = vm.createContext({document,URLSearchParams,Option:E,setInterval(){},fetch:()=>new Promise(()=>{})});
  for (const f of ["monitor","app"]) vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  const row = {id:37,action:"auth.login",created_at:"2026-12-15T03:21:07Z",username:"tester",reason:"invalid_credentials"};
  ctx.renderSecurity({audits:[row,{...row,id:36,reason:"wrong_password"},{...row,id:35,action:"sub.create",success:true,detail:"已签发独立订阅链接"}],more:true});
  const rows = byId("audits-tbody").children;
  const summary = i => rows[i].children[5].children[0].children[0].textContent;
  assert.equal(summary(0),"用户名或密码错误（旧记录）");
  assert.equal(summary(1),"密码错误");
  assert.equal(rows[2].children[2].textContent,"创建订阅链接");
  assert.equal(summary(2),"已签发独立订阅链接");
  let request;
  ctx.apiFetch = async url => {request=url;return {audits:[]}};
  await byId("audit-next").click();
  assert.match(request,/before=35/);
  assert.equal(byId("audit-next").disabled,true);
  assert.equal(byId("audit-prev").disabled,false);
  byId("audit-status").value="0";
  await byId("audit-status").change();
  assert.match(request,/status=0.*before=0/);
});

test("connection states use node observations; source windows compose with device selection",()=>{
  const nodes={}, byId=id=>nodes[id]??=new E();
  const ranges=[7,30,90].map(days=>Object.assign(new E(),{dataset:{days:String(days)}}));
  const document={getElementById:byId,createElement:()=>new E(),
    querySelectorAll:q=>q==="#source-range button"?ranges:[]};
  const ctx=vm.createContext({document,Option:E,setInterval(){},fetch:()=>new Promise(()=>{})});
  for(const f of ["monitor","app"])vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  const at=Math.floor(Date.now()/1000), now=Date.UTC(2026,11,15);
  const devices=[1,2,3,4].map(id=>({id,user:"alice",label:"device"+id,enabled:id!==4,last:id===2?at-500:0}));
  const sessions=[7,7.01,30,31,90,90.1].map((days,i)=>({
    device_id:i===3?2:3,username:"alice",device_label:"phone",client_ip:"192.0.2."+i,
    client_ua:"Clash/1",protocol:"sub-fetch",fetch_count:3,last_seen_at:new Date(now-days*86400000).toISOString()
  }));
  const data={devices,interval:15,monitor:{at},connections:[{device_id:1,active:true,seen:at}],sessions,source_now_ms:now};
  const states=()=>byId("monitor-body").children.map(row=>row.children[1].children[0].textContent);
  const count=n=>assert.equal(byId("online-summary").textContent,n+" 条来源记录");
  ctx.renderIP(data);
  assert.deepEqual(states(),["在线","离线","从未连接","已禁用"]);
  count(1);
  ranges[1].click();
  count(3);
  ranges[2].click();
  count(5);
  byId("monitor-body").children[2].click();
  count(4);
  ctx.renderIP(data);
  count(4);
  assert.match(byId("ip-total").textContent,/4 个独立 IP/);
  ranges[0].click();
  count(1);
  ctx.renderIP({...data,monitor:{at,missing:["Xray 在线状态"]}});
  assert.deepEqual(states(),["在线","待确认","待确认","已禁用"]);
  ctx.renderIP({...data,monitor:{at:at-60}});
  assert.deepEqual(states(),["待确认","待确认","待确认","已禁用"]);
});

test("removal confirms the scope, cancels safely and sends one request", async () => {
  const nodes = {}, sent = [];
  const byId = id => nodes[id] ??= new E();
  const document = {getElementById:byId, createElement:()=>new E(), querySelectorAll:()=>[]};
  const ctx = vm.createContext({document, Option:E, setInterval(){}, fetch:()=>new Promise(()=>{})});
  for (const f of ["monitor","app"]) vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  ctx.refreshAll = async () => {};
  ctx.toast = () => {};
  ctx.apiFetch = async (path,opts) => sent.push([path,opts.method]);
  const dialog = byId("delete-dialog");
  dialog.showModal = () => dialog.open = true;
  dialog.close = () => dialog.open = false;
  const d = {id:4, label:"tablet", primary:true};
  const u = {id:7, username:String(7), devices:[d]};
  const panel = ctx.devicePanel(u);
  const deviceName = panel.children[0].children[1].children[0];
  assert.equal(deviceName.textContent, d.label);
  assert.equal(deviceName.children.length, 0);
  const remove = panel.children[0].children[1].children.at(-1);
  assert.equal(remove.textContent,"删除");
  remove.click();
  assert.match(byId("delete-detail").textContent,/原始订阅/);
  byId("delete-cancel").onclick();
  assert.equal(dialog.open,false);
  assert.equal(sent.length,0);
  remove.click();
  const submit = byId("delete-confirm");
  await Promise.all([submit.onclick(),submit.onclick()]);
  assert.deepEqual(sent,[["/api/v1/users/7/devices/4","DELETE"]]);
  ctx.confirmRemoval(u);
  assert.match(byId("delete-detail").textContent,/全部 1 台设备/);
  await submit.onclick();
  assert.deepEqual(sent[1],["/api/v1/users/7","DELETE"]);
  assert.doesNotThrow(()=>ctx.devicePanel({...u,devices:[]}));
});

test("archived devices appear in usage and history only", () => {
  const nodes = {};
  const byId = id => nodes[id] ??= new E();
  const document = {getElementById:byId, createElement:()=>new E(), querySelectorAll:()=>[]};
  const ctx = vm.createContext({document, Option:E, setInterval(){}, fetch:()=>new Promise(()=>{})});
  for (const f of ["monitor","app"]) vm.runInContext(fs.readFileSync(__dirname+"/dist/"+f+".js","utf8"),ctx);
  const at = Math.floor(Date.now()/1000);
  const archived = {id:3,user_id:2,deleted:true,label:"tablet",today:[3,4],month:[3,4],total:[3,4]};
  ctx.renderIP({monitor:{at}, devices:[archived],interval:15,
    connections:[{device_id:3,started:at-30,seen:at,active:false}]});
  assert.equal(byId("b-online").textContent,"0");
  assert.equal(byId("monitor-device").children.length,1);
  for (const mode of ["bytes","history","live","overview"]) {
    vm.runInContext('monitorMode="'+mode+'";renderMonitor()',ctx);
    assert.equal(byId("monitor-device").children.length,["bytes","history"].includes(mode)?2:1);
  }
});
