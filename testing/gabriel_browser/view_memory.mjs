// Generated metadata only. Recreate the service worker while keeping local storage.
import assert from "node:assert/strict";
import {webcrypto} from "node:crypto";
import {readFileSync} from "node:fs";
import vm from "node:vm";

let now=1800000000000;
const state={installation_id:"synthetic-installation"};
const chrome={storage:{local:{
  async get(key){return key?{[key]:state[key]}:{...state};},
  async set(items){Object.assign(state,items);},
  async remove(key){delete state[key];}
}}};
function restart(){
  const ctx=vm.createContext({chrome,crypto:webcrypto,TextEncoder,Date:{now:()=>now}});
  const code=readFileSync(new URL("../../gabriel/browser_extension/channel.js",import.meta.url),"utf8");
  vm.runInContext(code.replace(/^import .*;$/gm,"").replaceAll("export ",""),ctx);
  return ctx;
}
const session={case_id:"case-a",endpoint:"https://localhost:1234",organization_id:"test-org"};
const page={account_label:"operator-17",page_url:"https://test.invalid/alerts"};
const links=[page.page_url,"https://test.invalid/metrics"];
const fresh=()=>{};
let api=restart();
await Promise.all(links.map(page_url=>api.prioritizeViews(session,{...page,page_url},[],fresh)));
const key=Object.keys(state).find(k=>k.startsWith("gabriel.view-map."));
assert.equal(Object.keys(state[key].visits).length,2);
for (const text of [...Object.values(session),...Object.values(page),...links]) assert(!JSON.stringify(state).includes(text));
api=restart();
const unseen="https://test.invalid/logs";
const ordered=async(s,p)=>[...await api.prioritizeViews(s,p,[links[0],unseen],fresh)];
assert.deepEqual(await ordered(session,page),[unseen,links[0]]);
assert.deepEqual(await ordered(session,{...page,account_label:"other"}),[links[0],unseen]);
assert.deepEqual(await ordered({...session,case_id:"case-b"},page),[links[0],unseen]);
assert.deepEqual(await ordered({...session,organization_id:"other"},page),[links[0],unseen]);
assert.deepEqual([...await api.prioritizeViews(session,page,[],fresh)],[]);
const snapshot=JSON.stringify(state);
await assert.rejects(api.prioritizeViews(session,page,links,()=>{throw Error("Stopped")}));
assert.equal(JSON.stringify(state),snapshot);
await api.forgetViewHistory(session.endpoint,session.case_id);
assert(!state[key]);
assert.equal(Object.keys(state).length,2);
now+=7*86400000;
await api.pruneViewHistory();
assert.deepEqual(Object.keys(state),["installation_id"]);
console.log("Coverage memory passed · restart, concurrent writes, scope, Stop, expiry and case clearing");
const queue=["first","current","plain","visited","logs","alerts"];
api.orderPending(queue,1,{visited:"layout"},["outside","alerts","logs","visited","first"]);
assert.deepEqual(queue,["first","current","alerts","visited","logs","plain"]);

// An answer received after the previous two-page tick may influence its successor.
const next=["dashboard","alerts","plain","visited","logs","audit"];
api.applyReviewHints(next,2,{visited:"layout"},["other-tab","dashboard","audit","audit","logs"]);
assert.deepEqual(next,["dashboard","alerts","audit","visited","plain","logs"]);
for(const bad of [null,"plain",[{}],Array(21).fill("plain")]) {
  api.applyReviewHints(next,2,{},bad);
  assert.deepEqual(next,["dashboard","alerts","audit","visited","plain","logs"]);
}
console.log("Delayed review reordered only existing unvisited slots");

// A secondary request may disappear while the selected page is being read.
api.applyReviewHints(next,3,{visited:"layout"},["logs"]);
api.applyReviewHints(next,4,{visited:"layout"},[]);
assert.deepEqual(next,["dashboard","alerts","audit","visited","plain","logs"]);
api.applyReviewHints(next,4,{visited:"layout"},["logs"]);
assert.deepEqual(next,["dashboard","alerts","audit","visited","logs","plain"]);
console.log("Secondary hints require fresh confirmation at the next move");
