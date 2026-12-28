// Real channel scheduling and case-room decisions. Simulated browser, network and clock ticks.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {randomUUID,randomInt} from "node:crypto";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {createChannel} from "../../gabriel/browser_extension/channel.js";

const [variant="denied",queue,priority]=process.argv.slice(2);
const timing=["sync","retry","shuffled","reordered"].includes(variant);
const delivery=["delivered","mismatch","refused","permitted"].includes(variant);
assert(timing||delivery||["denied","disputed","blocked","vault"].includes(variant));
const extra=[];
for(const [dir,name] of [[queue,"DEVICE"],[priority,"HERMES"]]) {
  if(!dir) continue;
  assert.match(dir,/^\/private\/tmp\/tmp[a-zA-Z0-9_-]+$/);
  extra.push("-v",dir+":/"+name,"-e","GABRIEL_"+name+"_QUEUE=/"+name);
}
const child=spawn("docker",["run","-i","--rm","--pull=never","--network=none","--read-only","--cap-drop=ALL","--user",process.getuid()+":"+process.getgid(),...extra,
  "-v",process.cwd()+":/src:ro","-w","/src","-e","PYTHONPATH=/src","--entrypoint","python","gabriel-identity-tests:dev","-B","testing/gabriel_browser/channel_room.py"],{stdio:["pipe","pipe","inherit"]});
const done=once(child,"exit");
const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
let tail=Promise.resolve();
function rpc(tab,op,values={}) {
  const job=tail.then(async()=>{
    child.stdin.write(JSON.stringify({tab:String(tab),op,...values})+"\n");
    const line=await lines.next();
    assert(!line.done,"Case room disconnected");
    return JSON.parse(line.value);
  });
  tail=job.catch(()=>{});
  return job;
}
const host="unit-"+randomUUID().slice(0,8);
const trace=randomUUID().replaceAll("-","");
const offset=randomInt(1,40);
function event(category,minute,result="Observed",account="review-81"){
  return "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\ttrace.id\n\t"+[host,"2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z",account,category,result,trace].join("\t");
}
const change="\t\tHost\tIncident ID\tIdentity event\tAuthorized\n\t"+host+"\tgrant-087\tPrivilege grant\t";
const finalRecord={
  denied:change+"No",
  vault:"\t\tHost\tIncident ID\tIdentity event\tAuthorized\n\t"+host+"\tchg-093\tMFA disabled\tNo",
  disputed:event("Process",4,"Observed","other-74"),
  blocked:event("Network",11,"Blocked")
}[variant];
const sources=[
  {overview:"Warehouse inventory",assets:"Current holdings",audit:change+"Yes",history:event("Authentication",1,"Success"),reports:"Weekly summary",details:"Source inventory",traffic:"Overview",alerts:"Overview",trends:"Quarterly chart",metrics:"Archive index",reference:finalRecord},
  {overview:"Batch processing",logs:event("File",6),events:event("Process",4),cloud:"Overview",policies:"Overview",devices:"Overview"}
];
if (variant==="vault"||delivery||timing){
  const archive="unit-"+randomUUID().slice(0,8);
  const source="\t\tHost\tLog source\tCoverage\n\t"+archive+"\tJournal\t";
  sources[0].overview+="\n"+source+"Available";
  sources[1].overview+="\nHigh alert open\nFailed login: 14\n"+source+"Missing";
  sources[1].policies="Policy drift detected";
  sources[0].assets="High exposure: reachable";
  sources[0].traffic=event("Network",10,"Blocked");
  sources.push({
    overview:"Backup integrity review\n"+source+"Stale",
    backups:"Restore check failed",
    dependencies:"Response dependency check failed",
    threats:"Indicator match valid until 2028-04-18T00:00:00Z",
    detections:"Benign detection trial: expected miss, observed match",
    endpoints:"Memory dump SHA256: "+randomUUID().replaceAll("-","").repeat(2)
  });
}
const minutes={network:variant==="sync"?1:6,file:5,process:8,authentication:12};
const blocked=variant==="sync"?null:variant==="retry"?"network":"process";
if(variant==="reordered"){
  // A blocked background process precedes the interactive session. Leave the
  // relationship between file and network events variable.
  minutes.process=randomInt(1,4);
  minutes.authentication=randomInt(11,16);
  minutes.network=randomInt(4,7);
  minutes.file=randomInt(7,11);
  if(randomInt(2))[minutes.file,minutes.network]=[minutes.network,minutes.file];
}
if(variant==="shuffled"){
  // Draw a fresh chronology independently of the page discovery order.
  const clock=[1,2,randomInt(5,9),randomInt(13,17)];
  for(const key of Object.keys(minutes))minutes[key]=clock.splice(randomInt(clock.length),1)[0];
}
function observation(key){
  const category=key[0].toUpperCase()+key.slice(1);
  const result=blocked===key?"Blocked":["network","authentication"].includes(key)?"Success":"Observed";
  return event(category,minutes[key],result);
}
if(timing){
  sources[0].overview+="\n"+observation("network");
  sources[1].overview+="\n"+observation("file");
  sources[2].overview+="\n"+observation("process");
  sources[0].history="Monthly index";
  sources[1].logs="Service history";
  sources[1].events="Application inventory";
  sources[0].traffic="Throughput review";
  sources[0].reference=observation("authentication");
}
const job=randomUUID();
if(delivery){
  const size=randomInt(5000,900000);
  function audit(side,result,minute,bytes){
    return "\t\tEvent time\tHost\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tOutcome\tBytes\ttrace.id\n\t"+
      ["2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z",host,job,"bundle-"+offset,"store-"+offset,"external",side,result,bytes,trace].join("\t");
  }
  sources[0].traffic=audit("sender",variant==="refused"?"blocked":"sent",10,size);
  sources[1].cloud=audit("approval",variant==="permitted"?"approved":"denied",7,0);
  sources[0].reference="Archive retention";
  sources[2].metrics="Receipt index";
  sources[2].reference=audit("receiver",variant==="refused"?"rejected":"received",12,variant==="mismatch"?size+1:size);
}
const tabs=new Map(),visits=[];
const expiry=new Date(Date.now()+600000).toISOString();
const origin=id=>"https://desk-"+id+".invalid/";
const leaf=url=>new URL(url).pathname.slice(1);
function links(tab){
  const pages=tab.pages;
  // The last record is hidden behind a second level and has no role-specific URL.
  const visible=tab.page==="overview"?pages.filter(x=>x!=="reference"):tab.page==="metrics"?["reference"]:[];
  return [...visible.map(p=>origin(tab.id)+p),origin(tab.id)+"delete","https://other.invalid/audit"];
}
globalThis.chrome={
  runtime:{id:"synthetic"},
  tabs:{
    async get(id){const t=tabs.get(id);return {id,url:origin(id)+t.page,status:"complete"};},
    async update(id,{url}){
      const t=tabs.get(id);
      assert.equal(url,origin(id)+leaf(url));
      assert(Object.hasOwn(sources[id],leaf(url)));
      t.page=leaf(url);t.doc=randomUUID();
    }
  },
  scripting:{async executeScript({target,func}){
    const t=tabs.get(target.tabId),page_url=origin(t.id)+t.page;
    const results={
      inspectConsole:{title:"Review",headings:["Summary"],links:links(t),identification:"page-reported, unverified",coverage:"partial; visible top-frame links only"},
      inspectEventSection:null,
      inspectPage:{page_url,content:"Observer\n"+sources[t.id][t.page]},
      inspectNavigationIdentity:{page_url,account_label:"Observer"}
    };
    assert(Object.hasOwn(results,func.name));
    return [{frameId:0,documentId:t.doc,result:results[func.name]}];
  }}
};
globalThis.fetch=async(url,options)=>{
  assert(url.startsWith("https://test.invalid/v1/browser/"));
  const body=JSON.parse(options.body),op=url.split("/").at(-1);
  const id=Number(options.headers.Authorization.slice(-1)),tab=tabs.get(id);
  let result={};
  switch(op){
    case "navigation-plan":
      tab.hints=await rpc(id,"hints");
      result={id:"plan",contract_version:"operator-discovered-readonly-v1",destinations:[origin(id)+"overview"],max_moves:1000,monitoring_approved:true,sharing_approved:true,expires_at:expiry,pending_views:tab.hints};
      break;
    case "navigation-prepare":
      await rpc(id,"authorize",{url:body.destination_url});
      result={id:randomUUID(),destination_url:body.destination_url,state:"prepared",source_context:body.context,expires_at:expiry};
      break;
    case "navigation-complete": result={current:true,context:body.context};break;
    case "heartbeat":case "text-review":case "disconnect": break;
    case "observe":
      tab.receipt={observation_id:randomUUID(),evidence_id:randomUUID()};
      tab.content=body.content;
      visits.push([id,tab.page,tab.hints.includes(body.context.page_url)]);
      result=tab.receipt;break;
    case "orientation-review":
      assert.equal(body.observation_id,tab.receipt.observation_id);
      result=await rpc(id,"review",{url:body.context.page_url,survey:body.snapshot,content:tab.content});break;
    default:throw Error(op);
  }
  return {ok:true,text:async()=>JSON.stringify({status:"ok",result})};
};
try {
  for (const [id,source] of sources.entries()){
    const doc=randomUUID(),pages=Object.keys(source).slice(1);
    for(let i=pages.length-1;i>0;i--){const j=randomInt(i+1);[pages[i],pages[j]]=[pages[j],pages[i]];}
    const data={selected:{tab_id:id,page_url:origin(id)+"overview",account_label:"Observer",document_id:doc},
      session:{endpoint:"https://test.invalid",token:"session"+id,lease_id:"lease"+id,expires_at:expiry,sequence:0,sharing_approved:true,scheduled_review_enabled:true,discovery_enabled:true,local_investigation:true}};
    const storage={get:async()=>structuredClone(data),set:async values=>Object.assign(data,structuredClone(values)),
      remove:async key=>{delete data[key];},clear:async()=>{for(const key in data)delete data[key];}};
    const api=createChannel(storage,id);
    tabs.set(id,{id,doc,pages,page:"overview",api,data});
    await api.handle({operation:"monitor-start",mode:"discover",approved:true});
  }
  for(let tick=0;tick<12;tick++){
    const pending=[...tabs.values()].filter(t=>t.data.monitoring.captures<Object.keys(sources[t.id]).length);
    if(!pending.length)break;
    await Promise.all(pending.map(t=>t.api.tick()));
    for(const t of pending) assert(t.data.monitoring.enabled,t.data.monitoring.error);
  }
  let output;
  const limit=Date.now()+120000;
  do{
    output=await rpc(0,"report");
    if(!output.pending)break;
    await new Promise(resolve=>setTimeout(resolve,250));
  }while(Date.now()<limit);
  const {report,captures,...evidence}=output;
  console.log(JSON.stringify({variant,visits,...evidence,...(timing?{minutes,blocked}:{})}));
  assert(!report.includes(host)&&!report.includes(trace));
  assert.equal(output.status,"unknown");
  assert.deepEqual(output.coverage,{candidates:delivery?22:(timing||variant==="vault")?20:15,uncaptured:0,unassigned:0,roles:{}});
  const decisive=visits.findIndex(([id,page])=>id===(delivery?2:0)&&page==="reference")+1;
  assert(decisive>0);
  for(const t of tabs.values())assert.equal(t.data.monitoring.captures,Object.keys(sources[t.id]).length);
  if(timing){
    if(queue){
      assert.equal(output.ready,13);
      assert(output.tests.length>=1);
      if(variant==="reordered"){
        assert(output.tests.some(t=>t.reviewer==="dfir_evidence" && t.result==="interrupted"),
          "Expected a verified specialist return on the interrupted sequence");
      }
      const seen=new Set();
      let previous;
      for(const test of output.tests){
        assert(report.includes(test.summary));
        const [,a,b,seconds]=test.summary.match(/tested (\w+) before (\w+) within (\d+)/);
        const key=[a,b].sort().join("/");
        if(test.revision){
          assert(previous && previous.key===key && previous.result==="unsupported" && !previous.revision);
          assert(previous.a!==a || Number(seconds)>previous.seconds);
          if(test.reviewer){
            assert.equal(test.reviewer,"dfir_evidence");
            assert.equal(previous.peer,"verified");
            assert.notEqual(test.result,"unsupported");
            assert(report.includes("Digital forensics"));
          }
        }else{
          assert(!seen.has(key));
          seen.add(key);
        }
        previous={key,a,seconds:Number(seconds),...test};
        const delta=60*(minutes[b]-minutes[a]);
        if(test.revision)assert.equal(Number(seconds),[60,300,900].find(limit=>Math.abs(delta)<=limit));
        assert.equal(test.result,delta<=0||delta>Number(seconds)?"unsupported":[a,b].includes(blocked)?"interrupted":"observed");
        assert.deepEqual(test.cited.sort((a,b)=>a-b),[a,b].map(x=>({network:1,file:2,process:3,authentication:decisive})[x]).sort((a,b)=>a-b));
      }
    }
  }else if(delivery){
    assert(!report.includes(job));
    if(queue) assert.equal(output.ready,13);
    assert.equal(output.pending,0);
    assert.deepEqual(output.deliveries,[{delivered:"reported_delivery",permitted:"reported_delivery",refused:"interrupted",mismatch:"disputed"}[variant]]);
    const receiver=report.match(/Receiver \[(\d+)\]/);
    assert(receiver);
    assert(report.includes("\n["+receiver[1]+"] "+captures[decisive-1]+" · captured"));
    assert.equal(output.action==="Prompt review",variant==="delivered");
    if(variant==="mismatch")assert.equal(output.action,"Reconcile sources");
    if(variant==="delivered")assert(output.cited.includes(decisive));
    if(variant==="permitted")assert(report.includes("authorization is approved"));
  }else if(variant==="vault"){
    assert.equal(output.action,"Prompt review");
    assert(output.cited.includes(decisive));
    assert(report.includes("Sensor delivery stale"));
    assert(report.includes("network (blocked)"));
    assert(report.includes("cannot establish a transfer"));
  }else if(variant==="denied"){
    assert.equal(output.action,"Prompt review");
    assert(output.cited.includes(decisive));
    assert(report.includes("Reported as unauthorized"));
  }else if(variant==="disputed"){
    assert.equal(output.action,"Reconcile sources");
    assert(output.sequences[0].events.length===0 && report.includes("Ordering withheld"));
  }else{
    assert.equal(output.action,"Investigate sequence");
    assert.deepEqual(output.sequences[0].events.at(-1),["network","blocked"]);
    assert(report.includes("cannot establish a transfer"));
  }
} finally {
  child.stdin.end();
  const [code]=await done;
  assert.equal(code,0);
}
