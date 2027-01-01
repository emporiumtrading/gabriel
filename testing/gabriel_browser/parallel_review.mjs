// Exercise worker dispatch with synthetic pairings. No browser or gateway traffic.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

let listener, started=[], ticks=0;
const event={addListener(){}};
const store={setAccessLevel(){},get:async()=>records};
const records={};
for (let i=1;i<=8;i++) {
  records["gabriel.channel."+i]={selected:{},session:{
    lease_id:"lease"+i,endpoint:"https://localhost",organization_id:"org",case_id:"case",
    expires_at:new Date(Date.now()+60000).toISOString(),discovery_enabled:true,
    scheduled_review_enabled:true,sharing_approved:true,ai_review_enabled:i===8
  }};
}
const chrome={
  storage:{session:store,local:store},permissions:{onRemoved:event},
  runtime:{id:"test",getURL:x=>x,onMessage:{addListener(fn){listener=fn;}}},
  tabs:{onRemoved:event,onUpdated:event},alarms:{onAlarm:event,get:async()=>true}
};
function createChannel(storage,id) {
  return {
    async handle(message) {
      if(message.operation==="state")return {monitoring:{enabled:true}};
      assert.equal(message.expectedLease,"lease"+id);
      assert.equal(message.mode,"discover");
      started.push(id);
      await Promise.resolve();
    },
    async tick(){assert.equal(started.length,8);ticks++;}
  };
}
const code=readFileSync(new URL("../../gabriel/browser_extension/worker.js",import.meta.url),"utf8");
vm.runInNewContext(code.replace(/^(?:import .*?;\n)+/,""),{chrome,createChannel});
const run=(leases,approved=true,ai_approved=false)=>new Promise(resolve=>{
  listener({operation:"group-start",leases,approved,ai_approved},{url:"popup.html",id:"test"},resolve);
});
for(const args of [["lease1,lease1"],["lease1,lease2",false],["lease1,lease8"],["lease1,missing"]])
  assert.equal((await run(...args)).ok,false);
const second=records["gabriel.channel.2"].session;
for (const [key,value] of Object.entries({case_id:"other",organization_id:"other",endpoint:"https://example.invalid",expires_at:"bad",sharing_approved:false})) {
  const old=second[key];
  second[key]=value;
  assert.equal((await run("lease1,lease2")).ok,false);
  second[key]=old;
}
assert.equal(started.length,0);
const result=await run(Object.values(records).map(r=>r.session.lease_id).join(","),true,true);
assert.equal(result.ok,true);
assert.match(result.result.message,/Scheduled 8 of 8/);
assert.equal(ticks,8);
console.log("Parallel review passed · eight channels and nine refused combinations");
