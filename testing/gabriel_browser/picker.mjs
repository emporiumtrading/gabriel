// Exercise the real worker entry point with synthetic browser metadata only.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
const text=name=>fs.readFileSync(new URL("../../gabriel/browser_extension/"+name,import.meta.url),"utf8");
const base="https://localhost:51000", path="/cases/11111111-2222-3333-4444-555555555555/connect-tab";
let listener,focus,injects=0,permit=true;
const session={},event={addListener(){}};
const work={id:1,windowId:1,active:true,url:base+path,status:"complete"};
const source={id:2,windowId:1,active:true,url:"https://console.example/alerts",title:"Alerts",status:"complete"};
const tabs=[work,source,...[
 {incognito:true},{url:"http://console.example/"},{url:undefined},{windowId:2},{pendingUrl:"https://other.example/"},
 {url:"https://console.example/?token=secret"},{url:"https://console.example/login"},{discarded:true}
].map((x,i)=>({...source,id:i+3,...x}))];
const chrome={
  runtime:{id:"test",getURL:x=>x,onMessage:{addListener(f){listener=f;}}},
  storage:{session:{get:async()=>session,set:async v=>Object.assign(session,v),setAccessLevel(){}},local:{setAccessLevel(){}}},
  tabs:{get:async id=>tabs.find(t=>t.id===id),query:async()=>tabs,update:async id=>{focus=id;},onUpdated:event,onRemoved:event},
  scripting:{executeScript:async()=>{injects++;return [{documentId:"doc",result:true}];}},
  permissions:{contains:async()=>permit,onRemoved:event},alarms:{onAlarm:event,get:async()=>true}
};
const env=vm.createContext({chrome,URL,URLSearchParams});
vm.runInContext(text("navigator.js").replaceAll("export ",""),env);
vm.runInContext(text("worker.js").replace(/^(?:import .*?;\n)+/,""),env);
const popup={id:"test",url:"popup.html"};
const sender={id:"test",tab:work,url:work.url,frameId:0,documentId:"wb"};
const send=(m,s)=>new Promise(resolve=>{if(!listener(m,s,resolve))resolve({ok:false});});
const list={operation:"case-picker",action:"sources"};
const open={operation:"bring-case",id:source.id,url:source.url};
assert.equal((await send(list,sender)).ok,false);
assert.equal((await send(open,sender)).ok,false);
permit=false;
assert.equal((await send(open,popup)).ok,false);
permit=true;
tabs.push({...work,id:21});
assert.equal((await send(open,popup)).ok,false);
tabs.pop();
assert.equal(injects,0);
assert.equal((await send(open,popup)).ok,true);
assert.equal(focus,1);
assert.equal(injects,2);
assert.equal(JSON.stringify((await send(list,sender)).result.map(t=>t.id)),"[2]");
for(const change of [{frameId:1},{id:"foreign"},{documentId:""},{url:base+path+"?data"},
 {url:"https://localhost:52000"+path,tab:{...work,url:"https://localhost:52000"+path}}])
 assert.equal((await send(list,{...sender,...change})).ok,false);
for(const action of ["save","preview","monitor-start","navigation-run","ai-review","claim","offer"])
 assert.equal((await send({...list,action,id:source.id,url:"https://changed.example/"},sender)).ok,false);
console.log("Passed picker consent, window, endpoint, sensitive URL, stale selection and scope checks");
