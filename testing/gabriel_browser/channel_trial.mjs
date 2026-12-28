// Real channel scheduling and case-room decisions. Simulated browser, network and clock ticks.
import assert from "node:assert/strict";
import {spawn,spawnSync} from "node:child_process";
import {randomUUID,randomInt} from "node:crypto";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {createChannel} from "../../gabriel/browser_extension/channel.js";

const [variant="denied",queue,priority]=process.argv.slice(2);
const distributed=["relay","collision","orphan","branching","siblings","separate-parents"].includes(variant);
const challengeFields=variant==="field-challenge";
const dispute=variant==="field-dispute";
const pivot=dispute||variant==="field-pivot";
const anonymous=pivot||challengeFields||variant==="field-discovery";
const changedGrant=variant==="grant-change";
const restored=variant==="token-restored";
const mixedTokens=variant==="token-mixed";
const simultaneous=mixedTokens||variant==="token-parallel";
const tokenTrial=simultaneous||restored||["token-after","token-before"].includes(variant);
const solo=tokenTrial||changedGrant||anonymous||variant==="ledger-solo";
const oneTable=solo||["ledger","ledger-conflict"].includes(variant);
const timing=oneTable||["sync","retry","shuffled","reordered"].includes(variant);
const control=variant==="audit-control"||variant==="audit-sections-control";
const near=variant==="audit-sections-near";
const grouped=near||variant==="audit-sections"||variant==="audit-sections-control";
const labeled=grouped||control||variant==="audit-labels";
const mixed=labeled||variant==="audit-mixed";
const jobs=Array.from({length:3},()=>randomUUID());
const keys=[0,1,2];
const receivers=[1,2,0];
const permission=control||near?[0,1,2]:[0,1];
const returning=mixed||["audit-approved","audit-denied","audit-unrelated"].includes(variant);
const decoys=variant==="verify-decoys";
const verifying=decoys||["verify-same","verify-different"].includes(variant);
const retry=variant==="retry-access";
const refused=retry||variant==="refused-access";
const accessTrial=refused||["linked-access","separate-access"].includes(variant);
const pathTrial=accessTrial||verifying||["path-delivered","parallel-delivered"].includes(variant);
const separate=returning||pathTrial||variant.startsWith("decision-");
const exercise=pathTrial?"delivered":separate?variant.slice(9):variant;
const delivery=returning||["delivered","mismatch","refused","permitted","unverified"].includes(exercise);
assert(distributed||timing||delivery||["denied","disputed","blocked","vault"].includes(variant));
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
if (variant==="vault"||delivery||timing||distributed){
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
if(variant==="shuffled"||oneTable){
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
if(oneTable){
  // One late table with shuffled event times and a different session on the same host.
  sources[0].overview=sources[0].overview.split(observation("network"))[0];
  sources[1].overview=sources[1].overview.split(observation("file"))[0];
  sources[2].overview=sources[2].overview.split(observation("process"))[0];
  const rows=["process","authentication","network","file"].map(key=>observation(key).split("\n")[1]);
  rows.splice(1,0,event("Network",3,"Success").split("\n")[1].replace(trace,randomUUID().replaceAll("-","")));
  if(variant==="ledger-conflict")rows.push(event("Process",minutes.process,"Success").split("\n")[1]);
  sources[0].reference=[observation("file").split("\n")[0],...rows].join("\n");
}
if(anonymous){
  const columns=[0,1,2,3,4,5];
  for(let i=5;i>0;i--){
    const j=randomInt(i+1);
    [columns[i],columns[j]]=[columns[j],columns[i]];
  }
  const heading=["Device","Field"+randomInt(100,200),"User","Field"+randomInt(200,300),"Field"+randomInt(300,400),"TraceId"];
  const records=sources[0].reference.split("\n").slice(1).map(line=>line.slice(1).split("\t"));
  sources[0].reference=[heading,...records].map((values,i)=>
    (i?"\t":"\t\t")+columns.map(n=>values[n]).join("\t")).join("\n");
  if(challengeFields){
    sources[0].metrics=sources[0].reference;
    sources[0].reference=event("Process",minutes.process,"Success");
  }
}
if(solo){
  // The only approved console must expose the activity table through a second-level view.
  const all=Object.assign({},...sources);
  all.overview=sources.map(source=>source.overview).join("\n");
  if(pivot){
    all.overview+="\n"+all.reference;
    all.reference="Data inventory";
    const pair=(a,b)=>observation(a)+"\n"+observation(b).split("\n")[1];
    [all.logs,all.evidence]=[pair("process","network"),pair("file","authentication")];
    if(randomInt(2))[all.logs,all.evidence]=[all.evidence,all.logs];
    if(dispute){
      all.monitoring=observation("network");
      all.logs=observation("file");
      all.evidence=event("Process",minutes.process,"Success");
      if(randomInt(2))[all.logs,all.evidence]=[all.evidence,all.logs];
      delete all.details;
    }
    delete all.traffic;
    all.statistics=all.events;
    delete all.events;
  }
  if(tokenTrial){
    // The review receives only generated telemetry. Time order is scored here.
    const line=(subject,key,minute,state,result)=>[subject,
      "2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z",key,state,result,"expected"].join("\t");
    const header="\t\tEntity ID\tEvent time\tToken ID\tState\tOutcome\tAudience\n\t";
    all.overview+="\n"+header+line(host,trace,8,"unknown","success");
    const records=[
      line(host,trace,restored?randomInt(1,4):variant==="token-after"?randomInt(2,8):randomInt(9,17),"revoked","unknown"),
      line("other-"+randomUUID().slice(0,6),trace,1,"revoked","unknown"),
      line(host,randomUUID().replaceAll("-",""),1,"revoked","unknown")
    ];
    if(simultaneous){
      const second=randomUUID().replaceAll("-","");
      const extra=line(host,second,8,"unknown","success");
      all.overview+="\n\t"+extra;
      if(randomInt(2))all.overview=all.overview.replace(line(host,trace,8,"unknown","success")+"\n\t"+extra,extra+"\n\t"+line(host,trace,8,"unknown","success"));
      records.push(line(host,second,randomInt(2,8),"revoked","unknown"));
    }
    if(mixedTokens){
      const contested=randomUUID().replaceAll("-","");
      const denied=randomUUID().replaceAll("-","");
      records.push(line(host,contested,6,"active","denied"),
                   line(host,contested,6,"revoked","denied"),
                   line(host,denied,9,"active","denied"));
      for(let i=records.length-1;i>0;i--){
        const j=randomInt(i+1);
        [records[i],records[j]]=[records[j],records[i]];
      }
    }
    const index=randomInt(records.length);
    [records[index],records[0]]=[records[0],records[index]];
    all.audit=header+records.join("\n\t");
    all.reference="Service reference";
    all.evidence=restored?header+line(host,trace,randomInt(4,8),"active","unknown"):"Collection summary";
    delete all.details;
  }
  sources.splice(0,sources.length,all);
}
const challenge=[];
const spans=Array.from({length:7},()=>randomUUID().replaceAll("-","").slice(0,16));
const services=Array.from({length:7},()=>"svc-"+randomUUID().slice(0,8));
if(distributed||pathTrial){
  // A job coordinator fans out to workers. Arrival order differs from event time.
  function span(id,parent,category,minute,outcome="Observed"){
    const stamp="2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z";
    return "\t\ttrace.id\tspan.id\tParentSpanId\tHostname\tAccount\tTimestamp\tCategory\tOutcome\n\t"+
       [trace,spans[id],parent===null?"root":spans[parent],services[id],id===3?"operator-81":"job-90",stamp,category,outcome].join("\t");
  }
  if(pathTrial){
    sources[0].history=span(0,null,"Authentication",1,"Success");
    sources[1].events=span(1,0,"Process",4);
    sources[1].logs=span(2,0,"File",5);
    sources[0].reference=span(3,1,"Network",10,"Success").replace(services[3],host);
    if(variant==="parallel-delivered")sources[0].reference+="\n"+span(4,1,"Network",10,"Success").replace(services[4],host).replace("job-90","operator-81");
  }else if(variant==="siblings"||variant==="separate-parents"){
    for(const source of sources)source.overview=source.overview.replace(/unit-[a-f0-9]{8}/,"unit-"+randomUUID().slice(0,8));
    sources[0].overview+="\n"+span(3,variant==="siblings"?1:0,"Network",randomInt(9,14),"Success");
    sources[1].overview+="\n"+span(2,1,"Network",randomInt(5,9),"Blocked");
    sources[2].overview+="\n"+span(0,null,"Authentication",1,"Success");
    sources[0].reference=span(1,0,"Process",randomInt(2,5));
    sources[0].history="Event index";
    sources[0].traffic="Service directory";
    sources[1].logs="Batch log";
    sources[1].events="Worker utilization";
  }else if(variant==="branching"){
    // Build the expected tree before any captures. Only event rows reach the room.
    const sites=[[0,"reference"],[1,"events"],[1,"logs"],[0,"history"],[0,"traffic"],[1,"overview"],[0,"overview"]];
    const kinds=["Process","File","Network","Authentication"];
    const blocked=Boolean(randomInt(2));
    for(let id=0;id<7;id++){
      const [tab,page]=sites.splice(id===6?0:randomInt(sites.length-1),1)[0];
      const parent=id?randomInt(id):null;
      const kind=kinds[randomInt(kinds.length)];
      const outcome=id===6&&blocked?"Blocked":"Observed";
      challenge.push({tab,page,parent:parent===null?null:parent+1,category:kind.toLowerCase(),outcome:outcome.toLowerCase()});
      const row=span(id,parent,kind,id+1,outcome);
      sources[tab][page]=page==="overview"?sources[tab][page]+"\n"+row:row;
    }
  }else{
    sources[0].overview+="\n"+span(3,1,"Network",10);
    sources[1].overview+="\n"+span(2,0,"File",6);
    sources[2].overview+="\n"+span(0,null,"Authentication",1,"Success");
    sources[0].history="Quarterly totals";
    sources[0].traffic="Service directory";
    sources[1].logs=variant==="collision"?span(1,0,"Process",3):"Batch log";
    sources[1].events="Worker utilization";
    sources[0].reference=variant==="orphan"?span(1,4,"Process",3):span(1,0,"Process",3,variant==="collision"?"Blocked":"Observed");
  }
}
const tokenIdentifier=randomUUID();
const job=randomUUID();
if(delivery){
  if(separate){
    // Independent sensors, so their different states cannot explain a conflict.
    for(const source of sources)
      source.overview=source.overview.replace(/unit-[a-f0-9]{8}/,"unit-"+randomUUID().slice(0,8));
  }
  const size=randomInt(5000,900000);
  function audit(side,result,minute,bytes){
    return "\t\tEvent time\tHost\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tOutcome\tBytes\ttrace.id\n\t"+
      ["2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z",host,job,"bundle-"+offset,"store-"+offset,"external",side,result,bytes,trace].join("\t");
  }
  sources[0].traffic=audit("sender",exercise==="refused"?"blocked":"sent",10,size);
  if(pathTrial)sources[0].traffic=sources[0].traffic.replace("trace.id\n","trace.id\tAccount\n")+"\toperator-81";
  sources[1].cloud=exercise==="unverified"?"No authorization record":audit("approval",exercise==="permitted"?"approved":"denied",7,0);
  if(!pathTrial)sources[0].reference="Archive retention";
  sources[2].metrics="Receipt index";
  sources[2].reference=audit("receiver",exercise==="refused"?"rejected":"received",12,exercise==="mismatch"?size+1:size);
  if(accessTrial){
    const subject="principal-"+randomUUID().slice(0,8);
    const stamp=minute=>"2026-02-01T16:"+String(offset+minute).padStart(2,"0")+":00Z";
    const identity=(minute,state,outcome)=>"\t\tEntity ID\tEvent time\tToken ID\tState\tOutcome\tAudience\n\t"+
      [subject,stamp(minute),tokenIdentifier,state,outcome,"expected"].join("\t");
    sources[0].traffic=sources[0].traffic.replace("Account\n","Account\tToken subject ID\tToken ID\n")+
      "\t"+(variant==="separate-access"?subject.toUpperCase():subject)+"\t"+tokenIdentifier;
    sources[1].cloud=audit("approval","approved",7,0);
    sources[1].overview+="\n"+identity(10,"unknown",refused?"denied":"success");
    sources[0].audit=identity(randomInt(2,7),"revoked","unknown");
    if(retry) sources[2].metrics=identity(randomInt(13,18),"unknown","success");
  }
  if(mixed){
    for(const list of [keys,receivers,permission]){
      for(let i=list.length-1;i>0;i--){const j=randomInt(i+1);[list[i],list[j]]=[list[j],list[i]];}
    }
    function table(rows){
      return rows[0].split("\n")[0]+"\n"+rows.map(row=>row.split("\n")[1]).join("\n");
    }
    sources[0].traffic=table(keys.map(k=>sources[0].traffic.replace(job,jobs[k])));
    sources[2].reference=table(receivers.map(k=>sources[2].reference.replace(job,jobs[k])));
  }
  if(returning){
    sources[0].overview+="\n"+sources[0].traffic;
    sources[0].traffic="Transfer totals";
    sources[2].overview+="\n"+sources[2].reference;
    sources[2].reference="Archive retention";
    sources[1].cloud="Policy records";
    const approval=audit("approval",variant==="audit-approved"?"approved":"denied",7,0);
    sources[0].audit=variant==="audit-unrelated"?approval.replace(job,randomUUID()):approval;
    if(control) sources[2].reference=approval.replace(job,randomUUID());
    if(mixed) sources[0].audit=approval.split("\n")[0]+"\n"+permission.map(k=>{
      const decoy=near&&k===2;
      const id=decoy?jobs[k].slice(0,-1)+(jobs[k].endsWith("0")?"1":"0"):jobs[k];
      const state=decoy||(!control&&!near&&k===0)?"denied":"approved";
      return audit("approval",state,7,0).replace(job,id).split("\n")[1];
    }).join("\n");
  }
}
if(verifying){
  // The extra approved tab becomes available only after the first review.
  for(const name of ["trends","details","reports"])delete sources[0][name];
  delete sources[1].devices;
  const stamp="2026-02-01T16:"+String(offset+12).padStart(2,"0")+":00Z";
  const object=variant==="verify-same"?"bundle-"+offset:"other-"+randomUUID().slice(0,8);
  const receipt="\t\tVerification source\tOrigin host\tTransfer ID\tTraceId\tAccount\tTimestamp\tObject ID\n\t"+
    ["receipt",host,job,trace,"operator-81",stamp,object].join("\t");
  const unrelated=[
    ["receipt",host,job,trace,"operator-82",stamp,"bundle-"+offset],
    ["receipt",host,job,randomUUID().replaceAll("-",""),"operator-81",stamp,object],
  ].map(row=>row.join("\t"));
  const records=decoys?[receipt.split("\n")[0],...unrelated].join("\n\t"):receipt;
  sources.push({overview:"Additional records",timeline:"Read only",audit:"Decision inventory",evidence:records});
}
const labels={alerts:"Critical alerts",assets:"Patch findings",audit:"Entitlement decisions",history:"Incident timeline",
  reports:"Evidence integrity",traffic:"Network flows",trends:"Sensor coverage",cloud:"Build provenance",
  logs:"Activity records",events:"Security events",policies:"Cloud compliance",devices:"Asset inventory",
  backups:"Restore readiness",dependencies:"Response dependencies",threats:"Indicator matches",
  detections:"Rule validation",endpoints:"Memory artifacts"};
if(grouped&&control) Object.assign(labels,{
  alerts:"Active alerts",assets:"Vulnerability findings",audit:"Authorization records",history:"Case history",
  reports:"Custody chain",traffic:"Connection records",trends:"Collector availability",cloud:"Workload posture",
  logs:"Network events",events:"Traffic history",policies:"Dependency policies",devices:"Exposure overview",
  backups:"Backup status",dependencies:"Containment readiness",threats:"Reputation feeds",
  detections:"Analytic quality",endpoints:"Process tree"
});
const aliases={},captions={},surveys={};
for(const name of Object.keys(labels)){
  aliases[name]=labeled?"docs/view-"+randomUUID().slice(0,8):name;
  captions[aliases[name]]=labels[name];
}
if(labeled)for(const source of sources)for(const name of Object.keys(source)){
  if(!aliases[name])continue;
  source[aliases[name]]=source[name];delete source[name];
}
const tabs=new Map(),visits=[];
const expiry=new Date(Date.now()+600000).toISOString();
const origin=id=>"https://desk-"+id+".invalid/";
const leaf=url=>new URL(url).pathname.slice(1);
function links(tab){
  const pages=tab.pages;
  // The last record is hidden behind a second level and has no role-specific URL.
  const visible=returning&&tab.id===0&&tab.page==="overview"?[aliases.alerts]:
    returning&&tab.id===0&&tab.page===aliases.alerts?pages.filter(p=>![aliases.alerts,"reference"].includes(p)):
    tab.page==="overview"?pages.filter(x=>x!=="reference"):tab.page==="metrics"?["reference"]:[];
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
  scripting:{async executeScript({target,func,args}){
    const t=tabs.get(target.tabId),page_url=origin(t.id)+t.page;
    if(labeled&&func.name==="inspectConsole")assert.deepEqual(args,[true]);
    const results={
      inspectConsole:labeled?surveys[page_url]:{title:"Review",headings:["Summary"],links:links(t),identification:"page-reported, unverified",coverage:"partial; visible top-frame links only"},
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
      result={id:changedGrant&&visits.length?"replacement":"plan",contract_version:"operator-discovered-readonly-v1",destinations:[origin(id)+"overview"],max_moves:1000,monitoring_approved:true,sharing_approved:true,expires_at:expiry,pending_views:tab.hints};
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
      result=tab.receipt;break;
    case "orientation-review":
      assert.equal(body.observation_id,tab.receipt.observation_id);
      // Receipt order across tabs can differ from the order of review publication.
      visits.push([id,tab.page,tab.hints.includes(body.context.page_url)]);
      result=await rpc(id,"review",{url:body.context.page_url,survey:body.snapshot,content:tab.content});break;
    default:throw Error(op);
  }
  return {ok:true,text:async()=>JSON.stringify({status:"ok",result})};
};
trial: try {
  for (const [id,source] of sources.entries()){
    const doc=randomUUID(),pages=Object.keys(source).slice(1);
    for(let i=pages.length-1;i>0;i--){const j=randomInt(i+1);[pages[i],pages[j]]=[pages[j],pages[i]];}
    const data={selected:{tab_id:id,page_url:origin(id)+"overview",account_label:"Observer",document_id:doc},
      session:{endpoint:"https://test.invalid",token:"session"+id,lease_id:"lease"+id,expires_at:expiry,sequence:0,sharing_approved:true,scheduled_review_enabled:true,discovery_enabled:true,local_investigation:true}};
    const storage={get:async()=>structuredClone(data),set:async values=>Object.assign(data,structuredClone(values)),
      remove:async key=>{delete data[key];},clear:async()=>{for(const key in data)delete data[key];}};
    const api=createChannel(storage,id);
    tabs.set(id,{id,doc,pages,page:"overview",api,data});
    if(labeled){
      const pagesToRender=Object.fromEntries(Object.keys(source).map(page=>[
        origin(id)+page,links({id,pages,page}).map(url=>{
          const text=captions[leaf(url)]||"Permission history";
          return [url,grouped?text.split(" "):text];
        })
      ]));
      const result=spawnSync("python3",["-B","testing/gabriel_browser/navigation_labels.py"],{input:JSON.stringify(pagesToRender),encoding:"utf8"});
      assert.equal(result.status,0,result.stderr);
      Object.assign(surveys,JSON.parse(result.stdout));
    }
    if(solo)await rpc(id,"extended");
    await api.handle({operation:"monitor-start",mode:"discover",approved:true,
      ...(solo?{approvedViews:32,expectedLease:data.session.lease_id}:{})});
    assert.equal(data.monitoring.approvedViews,solo?32:20);
  }
  if(changedGrant){
    const tab=tabs.get(0);
    await tab.api.tick();
    assert.match(tab.data.monitoring.error,/Automatic scope changed/);
    assert.equal(visits.length,1);
    assert.equal(tab.page,"overview");
    assert.equal(tab.data.monitoring.enabled,false);
    console.log("Changed grant stopped navigation after one view");
    break trial;
  }
  for(let tick=0;tick<12;tick++){
    const pending=[...tabs.values()].filter(t=>t.data.monitoring.captures<Object.keys(sources[t.id]).length);
    if(verifying){
      const initial=pending.filter(t=>t.id!==3);
      if(initial.length){
        await Promise.all(initial.map(t=>t.api.tick()));
        for(const t of initial)assert(t.data.monitoring.enabled,t.data.monitoring.error);
        continue;
      }
      break;
    }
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
  if(verifying){
    if(queue)assert.equal(output.path_inquiries[0]?.owner,"dfir_evidence");
    assert.equal(output.fields.length,0);
    const extra=tabs.get(3);
    for(let i=0;i<Object.keys(sources[3]).length;i++){
      await extra.api.tick();
      assert(extra.data.monitoring.enabled,extra.data.monitoring.error);
    }
    const end=Date.now()+120000;
    do{
      output=await rpc(0,"report");
      if(!output.pending)break;
      await new Promise(resolve=>setTimeout(resolve,250));
    }while(Date.now()<end);
  }
  if((verifying||pivot)&&queue)output.resumed=await rpc(0,"resume");
  const {report,captures,...evidence}=output;
  if(labeled){
    const roles=new Set(Object.values(surveys).flatMap(s=>s.link_roles||[]).filter(Boolean));
    assert.equal(roles.size,13);
    assert(!JSON.stringify(surveys).includes("Entitlement decisions"));
    evidence.label_roles=[...roles].sort();
    evidence.requested_audit=aliases.audit;
  }
  console.log(JSON.stringify({variant,visits,...evidence,...(timing&&!tokenTrial?{minutes,blocked}:{})}));
  assert(!report.includes(host)&&!report.includes(trace));
  assert.equal(output.status,"unknown");
  if(solo){
    assert(visits.every(([id])=>id===0));
    assert.equal(visits.length,21);
    assert.equal(output.pending,0);
  }
  assert.deepEqual(output.coverage,{candidates:verifying?21:delivery?22:(timing||distributed||variant==="vault")?20:15,uncaptured:0,unassigned:0,roles:{}});
  const decisive=visits.findIndex(([id,page])=>id===(delivery?2:0)&&page==="reference")+1;
  assert(decisive>0);
  for(const t of tabs.values())assert.equal(t.data.monitoring.captures,Object.keys(sources[t.id]).length);
  if(accessTrial){
    const ref=(tab,name)=>visits.findIndex(([n,p])=>n===tab&&p===name)+1;
    const uses=[ref(0,"audit"),ref(1,"overview")];
    assert.equal(output.action,refused&&!retry?"Reconcile sources":"Prompt review");
    const subsequent=[uses[0],ref(2,"metrics")];
    if(retry){
      assert.deepEqual(output.token_reviews,[{code:"after",cited:subsequent},{code:"denied",cited:uses}]);
      if(queue){
        assert.deepEqual(output.later_attempts,[{state:"success",cited:[subsequent[1]]}]);
        assert(report.includes("Later success reported"));
        assert.equal(output.identity_assessments[0].choice,"escalate");
      }
    }else assert.deepEqual(output.token_reviews,[{code:refused?"denied":"after",cited:uses}]);
    assert.equal(output.trace_leads.length,1);
    assert(report.includes("Reported authorization is approved"));
    assert(!report.includes(tokenIdentifier));
    if(variant!=="separate-access"){
      const [link]=output.linked_access;
      assert.equal(link.state,refused?"conflict":"urgent");
      assert.deepEqual(link.use,uses);
      assert.deepEqual(link.steps,[1,2,4]);
      assert.deepEqual(link.timeline.map(t=>t.time),link.timeline.map(t=>t.time).sort());
      assert.equal(link.timeline.length,8);
      assert(!link.timeline.some(t=>t.description.includes("file")));
      assert(report.includes("Equal timestamps do not establish order"));
      assert.deepEqual(new Set(link.timeline.flatMap(t=>t.cited)),new Set(link.cited));
      const expected=new Set([...uses,...output.trace_leads[0].cited,ref(1,"cloud")]);
      assert.deepEqual(new Set(link.cited),expected);
      assert.deepEqual(new Set(output.cited),retry?new Set(subsequent):expected);
      assert(report.includes(refused?"denied or disputed token use":"Delivery approval does not authorize token use"));
    }else{
      assert.deepEqual(output.linked_access,[]);
      assert.deepEqual(output.cited,uses);
      assert(!report.includes("Token and delivery review"));
    }
    if(queue){
      assert.equal(output.ready,13);
      assert.equal(output.pending,0);
      assert.equal(output.identity_assessments[retry?1:0].choice,refused?"retry":"escalate");
      assert.equal(output.dispositions[0].choice,"scope");
    }
  }else if(tokenTrial){
    const audit=visits.findIndex(([,page])=>page==="audit")+1;
    const after=simultaneous||variant==="token-after";
    if(mixedTokens){
      const scores={after:"escalate",before:"verify",conflict:"reconcile",denied:"retry"};
      assert.deepEqual(output.token_reviews.map(x=>x.code).sort(),Object.keys(scores).sort());
      for(const [i,review] of output.token_reviews.entries()){
        const citations=review.code==="after"?[audit,1]:review.code==="before"?[1,audit]:[audit];
        assert.deepEqual(review.cited,citations);
        if(queue){
          const result=output.identity_assessments[i];
          assert.equal(result.choice,scores[review.code]);
          assert.equal(result.agreement,true);
          assert.deepEqual(result.cited,citations);
        }
      }
    }else if(simultaneous){
      assert.deepEqual(output.token_reviews,[{code:"after",cited:[audit,1]},{code:"before",cited:[1,audit]}]);
      if(queue){
        assert.deepEqual(output.identity_assessments.map(x=>[x.choice,x.agreement,x.cited]),
          [["escalate",true,[audit,1]],["verify",true,[1,audit]]]);
      }
    }else if(restored){
      const evidence=visits.findIndex(([,page])=>page==="evidence")+1;
      assert.deepEqual(output.token_reviews,[{code:"reactivated",cited:[audit,evidence,1]}]);
      assert(report.includes("authorized reinstatement"));
      if(queue){
        assert.equal(evidence,3);
        assert.deepEqual(output.token_routes[1],[2,"after","dfir_evidence"]);
        assert.deepEqual(output.token_history,[[1,"unknown","Verify token history"],[2,"after","Prompt review"],[3,"reactivated","Verify token history"]]);
      }
    }else assert.deepEqual(output.token_reviews,[{code:after?"after":"before",cited:after?[audit,1]:[1,audit]}]);
    assert(output.token_skills.some(refs=>refs.includes(1)&&refs.includes(audit)));
    assert.equal(output.action,after?"Prompt review":"Verify token history");
    assert(report.includes("Token history"));
    assert.equal(report.includes("Token misuse is unconfirmed"),after);
    if(queue){
      assert.equal(output.ready,13);
      assert.equal(output.identity_assessments[0].choice,after?"escalate":"verify");
      assert.equal(output.identity_assessments[0].agreement,true);
      assert(report.includes("On-device recommendation"));
      const [view,state,lead]=output.token_routes[0];
      assert.equal(view,1);
      assert.equal(state,"unknown");
      assert.equal(lead,"identity_access");
      assert.equal(audit,2);
    }
  }else if(distributed){
    if(queue) assert.equal(output.ready,13);
    assert.equal(output.pending,0);
    assert.deepEqual(output.trace_history[0],[1,["incomplete"]]);
    assert(![...services,...spans,"operator-81","job-90"].some(x=>report.includes(x)));
    const [group]=output.traces;
    assert.equal(output.traces.length,1);
    assert(group.cited.includes(decisive));
    assert(report.includes("Reported system traces"));
    if(variant==="separate-parents"){
      assert.equal(group.state,"interrupted");
      assert.deepEqual(group.steps.map(x=>x.parent),[null,1,2,1]);
      assert.equal(output.action,"Review cross-system trace");
      assert(!report.includes("Successful steps"));
      assert(!output.branch_reviews.threat_hunting&&!output.branch_reviews.incident_scoping);
      if(queue)assert(output.branch_reviews.identity_access);
    }else if(variant==="siblings"){
      const refs=[0,1,2].map(id=>visits.findIndex(([t,p])=>t===id&&p==="overview")+1);
      assert.equal(group.state,"mixed_outcomes");
      if(queue){
        for(const role of ["identity_access","threat_hunting","incident_scoping"]){
          const review=output.branch_reviews[role];
          assert(review?.cited.includes(decisive)&&review.cited.includes(refs[0]));
          if(role!=="identity_access")assert(review.cited.includes(refs[1]));
        }
      }
      assert.deepEqual(group.steps.map(x=>x.parent),[null,1,2,2]);
      assert.deepEqual(group.steps.map(x=>x.cited),[[refs[2]],[decisive],[refs[1]],[refs[0]]]);
      assert.equal(output.action,"Verify successful branches");
      assert.deepEqual(output.cited.slice().sort((a,b)=>a-b),[refs[0],refs[1],decisive].sort((a,b)=>a-b));
      assert(report.includes("Successful steps 4")&&report.includes("account change from step 2 to step 4"));
    }else if(variant==="branching"){
      const interrupted=challenge.at(-1).outcome==="blocked";
      assert.equal(group.state,interrupted?"interrupted":"identity_change");
      assert.equal(group.owner,interrupted?"threat_hunting":"identity_access");
      assert.deepEqual(group.steps,challenge.map(({tab,page,...step})=>({
        ...step,cited:[visits.findIndex(([t,p])=>t===tab&&p===page)+1]
      })));
    }else if(variant==="relay"){
      assert.equal(group.state,"identity_change");
      assert.equal(group.owner,"identity_access");
      assert.deepEqual(group.steps.map(x=>x.parent),[null,1,1,2]);
      assert.deepEqual(group.steps.map(x=>x.category),["authentication","process","file","network"]);
      assert.deepEqual(group.steps.map(x=>x.cited),[[3],[decisive],[2],[1]]);
      assert(report.includes("4. from step 2"));
    }else{
      assert.equal(group.state,variant==="orphan"?"incomplete":"disputed");
      assert.equal(group.steps.length,0);
      assert(!report.includes("from step"));
      if(variant==="collision")assert(output.trace_history.some(([,states])=>states.includes("identity_change")));
    }
  }else if(dispute){
    if(queue){
      assert.equal(output.resumed.check,"activityRecord");
      assert.equal(output.resumed.lead,"dfir_evidence");
      assert.equal(output.resumed.first,"evidence");
      assert.equal(output.ready,13);
      const owners={logs:"threat_hunting",evidence:"dfir_evidence",monitoring:"telemetry_health"};
      assert.deepEqual(visits.slice(1,4).map(v=>v[1]).sort(),Object.keys(owners).sort());
      for(const i of [1,2,3]){
        assert.equal(output.decisions[i-1][1],owners[visits[i][1]]);
        if(i>1)assert(visits[i][2]);
      }
    }
    const conflict=output.mapping_history.at(-1);
    assert.equal(conflict.state,"conflict");
    assert.equal(conflict.steps,0);
    assert(output.tests.every(t=>!t.cited.includes(1)));
    assert.equal(output.action,"Reconcile sources");
    assert(output.sequences.some(g=>g.state==="disputed"&&!g.events.length));
    assert(!output.sequences.some(g=>g.state==="provisional"));
    assert(report.includes("Explicitly labeled activity disagrees"));
  }else if(pivot){
    if(queue){
      assert.equal(output.resumed.check,null);
      assert.equal(output.ready,13);
      const owners={logs:"threat_hunting",evidence:"dfir_evidence"};
      assert.deepEqual(visits.slice(1,3).map(v=>v[1]).sort(),["evidence","logs"]);
      for(const i of [1,2]) assert.equal(output.decisions[i-1][1],owners[visits[i][1]]);
      assert(visits[2][2]);
      assert.deepEqual(output.mapping_history.map(h=>[h.view,h.state]),[[1,"unverified"],[2,"partial"],[3,"consistent"]]);
    }
    assert(report.includes("Labeled records agree on every step"));
    assert(output.sequences.some(g=>g.state==="provisional"&&g.events.length===4));
    assert.equal(output.action,"Investigate sequence");
  }else if(challengeFields||variant==="ledger-conflict"){
    if(challengeFields){
      const [before,after]=output.mapping_history;
      assert.equal(before.state,"unverified");
      assert.equal(before.steps,4);
      if(queue)assert(before.tests>0);
      assert.equal(after.state,"conflict");
      assert.equal(after.steps+after.tests,0);
      assert.deepEqual(after.cited,[before.view,after.view]);
      assert(report.includes("Explicitly labeled activity disagrees"));
    }
    if(queue)assert.equal(output.ready,13);
    assert.equal(output.tests.length,0);
    assert.deepEqual(output.sequences,[{state:"disputed",events:[]}]);
    assert.equal(output.action,"Reconcile sources");
    assert(report.includes("Ordering withheld"));
  }else if(timing){
    if(oneTable){
      assert(report.includes("One tab only."));
      if(anonymous){
        assert(report.includes("Inferred columns"));
        assert(report.includes("Provisional table rows 5"));
        assert(!report.includes("Provisional table rows 2"));
        assert.equal(output.action,"Verify field mapping");
      }else assert(report.includes("Validated activity rows 5"));
      assert(!report.includes("Validated activity rows 2 "));
      const order=Object.keys(minutes).sort((a,b)=>minutes[a]-minutes[b]);
      assert.deepEqual(output.sequences,[{state:anonymous?"provisional":"ordered",events:order.map(k=>[k,k===blocked?"blocked":k==="file"?"observed":"success"])}]);
    }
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
          assert(previous && previous.key===key && previous.result==="unsupported" && (!previous.revision || (test.reviewer==="dfir_evidence" && !previous.reviewer)));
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
        if(oneTable)assert.deepEqual(test.cited,[decisive]);
        else assert.deepEqual(test.cited.sort((a,b)=>a-b),[a,b].map(x=>({network:1,file:2,process:3,authentication:decisive})[x]).sort((a,b)=>a-b));
      }
    }
  }else if(mixed){
    const i=visits.findIndex(([id,page])=>id===0&&page===aliases.audit);
    assert(i>2&&visits[i][2]);
    assert.equal(output.ready,13);
    assert.equal(output.pending,0);
    assert.equal(output.action,near?"Verify authorization":control?"Verify approved scope":"Prompt review");
    if(control)assert(visits.some(([id,page])=>id===2&&page==="reference"));
    const sender=visits.findIndex(([id,page])=>id===0&&page==="overview")+1;
    const receiver=visits.findIndex(([id,page])=>id===2&&page==="overview")+1;
    const requested=[sender,receiver].sort((a,b)=>a-b);
    assert.deepEqual(output.cited,near?requested:[...requested,i+1]);
    assert.equal(output.transfer_records.length,near?4:3);
    if(near){
      const separate=output.transfer_records.filter(r=>!r.positions[sender]);
      assert.deepEqual(separate,[{
        positions:{[i+1]:[permission.indexOf(2)+1]},authority:"unknown",choice:null
      }]);
    }
    const checks=output.authorization_checks.filter(x=>x.returned===i+1);
    const expected=near?["approved","approved","unknown"]:
      control?["approved","approved","approved"]:["denied","approved","unknown"];
    assert.deepEqual(checks,keys.map(k=>({
      state:expected[k]==="unknown"?"unanswered":expected[k],requested,returned:i+1
    })));
    for(const check of output.authorization_checks.filter(x=>x.returned!==i+1)){
      assert(labeled && ["reference","details","metrics"].includes(visits[check.returned-1][1]));
      assert.equal(check.state,"unanswered");
      assert(!output.cited.includes(check.returned));
    }
    for(const k of keys){
      const record=output.transfer_records.find(r=>r.positions[sender]?.[0]===keys.indexOf(k)+1);
      assert.equal(record.authority,expected[k]);
      assert.equal(record.choice,{denied:"escalate",approved:"scope",unknown:"authority"}[expected[k]]);
      assert.deepEqual(record.positions[receiver],[receivers.indexOf(k)+1]);
      if(!control&&k===2)assert.equal(record.positions[i+1],undefined);
      else assert.deepEqual(record.positions[i+1],[permission.indexOf(k)+1]);
      assert(!report.includes(jobs[k]));
    }
    assert(report.includes("Validated transfer records"));
  }else if(returning){
    const visit=visits.findIndex(([id,page])=>id===0&&page===aliases.audit);
    assert(visit>2);
    assert.equal(output.ready,13);
    assert.equal(output.pending,0);
    assert(visits[visit][2]);
    const state=variant==="audit-unrelated"?"unanswered":variant.slice(6);
    assert.deepEqual(output.authorization_checks,[{state,requested:[1,3],returned:visit+1}]);
    assert(report.includes("Identity follow-up"));
    assert.deepEqual(output.identity_citations.slice().sort((a,b)=>a-b),state==="unanswered"?[1,3]:[1,3,visit+1]);
    assert(!report.includes(job));
    assert.equal(output.action,{denied:"Prompt review",approved:"Verify approved scope",unanswered:"Verify authorization"}[state]);
    assert.deepEqual(output.cited,state==="unanswered"?[1,3]:[1,3,visit+1]);
    assert.equal(output.dispositions[0].choice,{denied:"escalate",approved:"scope",unanswered:"authority"}[state]);
  }else if(delivery){
    assert(!report.includes(job));
    if(queue) assert.equal(output.ready,13);
    assert.equal(output.pending,0);
    assert.deepEqual(output.deliveries,[{delivered:"reported_delivery",permitted:"reported_delivery",refused:"interrupted",mismatch:"disputed",unverified:"reported_delivery"}[exercise]]);
    const receiver=report.match(/Receiver \[(\d+)\]/);
    assert(receiver);
    assert(report.includes("\n["+receiver[1]+"] "+captures[decisive-1]+" · captured"));
    assert.equal(output.action==="Prompt review",exercise==="delivered");
    if(exercise==="mismatch")assert.equal(output.action,"Reconcile sources");
    if(exercise==="delivered")assert(output.cited.includes(decisive));
    if(exercise==="permitted")assert(report.includes("authorization is approved"));
    if(separate){
      const expected={delivered:"Prompt review",mismatch:"Reconcile sources",refused:"Check for retries",permitted:"Verify approved scope",unverified:"Verify authorization"};
      assert.equal(output.action,expected[exercise]);
      const sender=visits.findIndex(([tab,page])=>tab===0&&page==="traffic")+1;
      if(pathTrial){
        const unique=verifying||variant==="path-delivered";
        const view=(tab,name)=>visits.findIndex(([t,p])=>t===tab&&p===name)+1;
        if(verifying){
          const result=decoys?"unlinked":variant==="verify-same"?"field_match":"conflict";
          const returned=view(3,"evidence");
          assert.deepEqual(output.fields,decoys?[]:[{comparison:"receiptObject",state:result,cited:[sender,returned]}]);
          if(decoys)assert(!/reported value (matches|differs)/.test(report));
          else assert(report.includes(result==="field_match"?"reported value matches":"reported value differs"));
          if(queue){
            assert.equal(report.includes("Open comparison"),result!=="field_match");
            if(result!=="field_match"){
              assert.equal(output.resumed.check,"receiptObject");
              assert.equal(output.resumed.lead,"dfir_evidence");
              assert.equal(output.resumed.first,"evidence");
            }else assert.equal(output.resumed.check,null);
            assert.equal(returned,view(3,"overview")+1);
            assert.deepEqual(output.path_returns,[{owner:"dfir_evidence",result,returned}]);
          }
        }
        assert.deepEqual(output.trace_leads,unique?[{trace:1,steps:[1,2,4],cited:[
          view(0,"history"),view(1,"events"),view(0,"reference"),sender,decisive
        ]}]:[]);
        assert.equal(report.includes("Trace 1, path 1 → 2 → 4"),unique);
        if(queue){
          assert.equal(output.forensic_checks.includes("matched_trace_and_delivery"),unique);
          assert.equal(output.path_inquiries.length,unique?1:0);
          if(unique){
            const [draft]=output.path_inquiries;
            assert(["dfir_evidence","identity_access","incident_scoping"].includes(draft.owner));
            assert.deepEqual(draft.citations[0],output.trace_leads[0].cited);
            assert.deepEqual(draft.citations[1].slice().sort((a,b)=>a-b),[sender,decisive,view(1,"cloud")].sort((a,b)=>a-b));
            assert(draft.routine!==draft.concern&&draft.question.endsWith("?"));
          }
        }
        assert(![...services,...spans,"operator-81","job-90"].some(x=>report.includes(x)));
      }
      const approval=visits.findIndex(([tab,page])=>tab===1&&page==="cloud")+1;
      assert.deepEqual(output.cited.slice().sort((a,b)=>a-b),
        [sender,decisive,...(exercise==="unverified"?[]:[approval])].sort((a,b)=>a-b));
      if(queue){
        assert.equal(output.dispositions.length,1);
        assert(output.dispositions[0].agreement);
        assert(report.includes("Local model recommendation"));
      }
    }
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
