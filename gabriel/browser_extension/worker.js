import {approvedURL,inspectNavigationIdentity,readOnlyURL} from "./navigator.js";
import {createChannel, recoveryStatus, forgetViewHistory, pruneViewHistory} from "./channel.js";

const trusted = chrome.runtime.getURL("popup.html");
const PREFIX = "gabriel.channel.";
const MESSAGE_SCHEMA = Object.freeze({
  state: {}, select: {browser:"string",account:"string"}, "channel-select": {channel_id:"string"},
  offer: {endpoint:"string",ticket:"string"}, pair: {endpoint:"string",ticket:"string"},
  preview: {}, share: {content:"string",observed_at:"string",preview_id:"string",approved:"boolean"}, status: {}, receipts: {},
  pause: {}, resume: {}, stop: {}, "stop-tab": {},
  "group-start": {leases:"string",approved:"boolean",ai_approved:"boolean"},
  "monitor-start": {mode:"string",approved:"boolean",ai_approved:"boolean"},
  "monitor-stop": {}, "navigation-plan": {}, "navigation-run": {approved:"boolean"}
});
const channels = new Map();
let stopAllPending = null;
let epoch = 0;
let rosterQueue = Promise.resolve();
const ready = Promise.all([
  chrome.storage.session.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"}),
  chrome.storage.local.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"})
]);

function channel(id) {
  if (!channels.has(id)) {
    const key = PREFIX + id;
    let writes = Promise.resolve();
    const update = fn => {
      const next = writes.then(async () => {
        const record = (await chrome.storage.session.get(key))[key] || {};
        const value = fn(record);
        if (value === null) await chrome.storage.session.remove(key);
        else await chrome.storage.session.set({[key]: value});
      });
      writes = next.catch(()=>{});
      return next;
    };
    const storage = {
      get: async keys => {
        await writes;
        const record = (await chrome.storage.session.get(key))[key] || {};
        return Object.fromEntries((typeof keys === "string" ? [keys] : keys).map(k=>[k,record[k]]));
      },
      set: values => update(record=>({...record,...values})),
      remove: keys => update(record=>Object.fromEntries(Object.entries(record).filter(([k])=>!(typeof keys === "string" ? [keys] : keys).includes(k)))),
      clear: () => update(()=>null)
    };
    channels.set(id,createChannel(storage,Number(id)));
  }
  return channels.get(id);
}
async function records() {
  const all = await chrome.storage.session.get(null);
  return Object.entries(all).filter(([key,value])=>key.startsWith(PREFIX) && value.selected).map(([key,value])=>({id:key.slice(PREFIX.length),...value}));
}
async function stopAll() {
  epoch++;
  if (stopAllPending) return stopAllPending;
  const work = (async()=>{
    const current = await records();
    const ids = new Set(current.map(row=>row.id));
    await Promise.all([...channels.entries()].filter(([id])=>!ids.has(id)).map(([,engine])=>engine.stop()));
    const results = await Promise.all(current.map(row=>channel(row.id).stop()));
    return {message: results.length===1 ? results[0].message : "Stopped all "+results.length+" selected tabs. "+
      (results.some(r=>r.message.includes("unconfirmed")) ? "Some gateway disconnects are unconfirmed; server revocation/expiry remains authoritative." : "Gateway disconnects confirmed.")};
  })();
  stopAllPending = work;
  try { return await work; } finally { if (stopAllPending===work) stopAllPending=null; }
}
function eligible(row) {
  const s=row.session;
  return !!(s?.lease_id && s.organization_id && s.case_id && s.endpoint && s.discovery_enabled &&
    s.scheduled_review_enabled && s.sharing_approved && Date.parse(s.expires_at)>Date.now() &&
    !row.paused && !row.pending && !row.navigation && !row.monitoring);
}

async function startGroup(current,message,revision,minimum=2) {
  const leases=message.leases.split(",");
  const rows=leases.map(id=>current.find(row=>row.session?.lease_id===id));
  const first=rows[0]?.session;
  if (!message.approved || leases.length<minimum || leases.length>8 || new Set(leases).size!==leases.length ||
      rows.some(row=>!row || !eligible(row) || row.session.case_id!==first.case_id ||
        row.session.organization_id!==first.organization_id || row.session.endpoint!==first.endpoint ||
        (row.session.ai_review_enabled && !message.ai_approved)) || revision!==epoch || stopAllPending)
    throw new Error("Refresh tabs and approve two or more fresh discovery pairings from the same case. Check AI consent.");
  const results=await Promise.allSettled(rows.map(async row=>{
    const engine=channel(row.id);
    await engine.handle({operation:"monitor-start",mode:"discover",approved:true,
      approvedViews:message.approvedViews,rememberViews:message.rememberViews===true,inspectMenus:message.inspectMenus===true,ai_approved:message.ai_approved,expectedLease:row.session.lease_id});
    await engine.tick();
    const state=await engine.handle({operation:"state"});
    if (!state.monitoring?.enabled || state.paused) throw new Error("Interrupted");
  }));
  const failed=rows.filter((_,i)=>results[i].status==="rejected");
  return {failed:failed.length,message:"Scheduled "+(rows.length-failed.length)+" of "+rows.length+" tabs."+
    (failed.length ? " Check tabs "+failed.map(row=>row.id).join(", ")+" for interruptions." : "")+
    " Refresh tab status to inspect coverage."};
}

async function dispatch(message) {
  if (!message || typeof message !== "object" || Array.isArray(message) || typeof message.operation !== "string")
    throw new Error("Unsupported operation.");
  const schema = Object.hasOwn(MESSAGE_SCHEMA, message.operation) ? MESSAGE_SCHEMA[message.operation] : null;
  const keys = Object.keys(message);
  if (!schema || keys.length !== Object.keys(schema).length + 1 ||
      keys.some(key => key !== "operation" && !Object.hasOwn(schema, key)) ||
      Object.entries(schema).some(([key, type]) => typeof message[key] !== type))
    throw new Error("Unsupported operation.");
  if (message.operation==="stop") return stopAll();
  if (stopAllPending) throw new Error("Stopping all tabs. Wait before selecting another source.");
  const revision=epoch;
  const current = await records();
  if (message.operation==="group-start") return startGroup(current,message,revision);
  if (message.operation==="select") {
    const revision = epoch;
    const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
    if (!tab || tab.incognito) throw new Error("Select a normal HTTPS console tab.");
    const id = String(tab.id);
    if (!current.some(r=>r.id===id) && current.length>=8) throw new Error("Eight-tab limit reached. Stop a tab before adding another.");
    const result = await channel(id).handle(message);
    if (revision!==epoch) { await channel(id).stop(); throw new Error("Selection was stopped."); }
    await chrome.storage.session.set({selectedChannel:id});
    return result;
  }
  if (message.operation==="channel-select") {
    if (!current.some(r=>r.id===message.channel_id)) throw new Error("Unknown selected tab.");
    await chrome.storage.session.set({selectedChannel:message.channel_id});
    return dispatch({operation:"state"});
  }
  const {selectedChannel} = await chrome.storage.session.get("selectedChannel");
  if (message.operation==="state") {
    const result = selectedChannel ? await channel(selectedChannel).handle(message) : {};
    return {...result, interruptions:await recoveryStatus(current), selected_channel: selectedChannel, channels:current.map(row=>({id:row.id,
      account_label:row.selected.account_label, page_url:row.selected.page_url, paired:Boolean(row.session),
      discovery_lease:eligible(row) ? row.session.lease_id : null, ai:!!row.session?.ai_review_enabled,
      organization_id:row.session?.organization_id,case_id:row.session?.case_id,
      monitoring:row.monitoring ? {state:row.monitoring.state,enabled:row.monitoring.enabled,
        scheduling_gap:Boolean(row.monitoring.enabled && Date.now()-row.monitoring.last_tick>45000)} : null}))};
  }
  if (!selectedChannel) throw new Error("Select a page first.");
  if (message.operation==="stop-tab") {
    const stopped=await channel(selectedChannel).stop();
    return {...await dispatch({operation:"state"}),message:stopped.message};
  }
  if (message.operation==="pause") {
    const results = await Promise.all(current.map(row=>channel(row.id).handle(message)));
    return {message: results[0]?.message || "Paused all selected tabs."};
  }
  const result=await channel(selectedChannel).handle(message);
  if (message.operation==="monitor-start") await channel(selectedChannel).tick();
  return result;
}
chrome.runtime.onMessage.addListener((message,sender,respond)=>{
  if (message?.operation==="case-picker") {
    // A case stop must interrupt the current tick, including an in-flight navigation.
    const next = (message.action==="halt" ? ready : rosterQueue.then(()=>ready)).then(()=>caseAction(message,sender));
    if (message.action!=="halt") rosterQueue = next.catch(()=>{});
    next.then(result=>respond({ok:true,result})).catch(()=>respond({ok:false}));
    return true;
  }
  if (sender.id!==chrome.runtime.id || sender.url!==trusted || sender.tab && sender.tab.url!==trusted) return false;
  // Selection changes are serialized; Stop remains able to interrupt active operations.
  const result = ready.then(()=>{
    if (message?.operation==="bring-case") return bringCase(message);
    if (message?.operation==="enable-picker") return enablePicker(message);
    if (!["select","channel-select"].includes(message?.operation)) return dispatch(message);
    const next = rosterQueue.then(()=>dispatch(message));
    rosterQueue = next.catch(()=>{});
    return next;
  });
  result.then(result=>respond({ok:true,result})).catch(error=>respond({ok:false,error:error.message}));
  return true;
});
chrome.tabs.onRemoved.addListener(tabId=>{ready.then(async()=>{if ((await records()).some(r=>r.id===String(tabId))) await channel(String(tabId)).stop();});});
chrome.tabs.onUpdated.addListener((tabId,change)=>{ready.then(async()=>{if ((await records()).some(r=>r.id===String(tabId))) await channel(String(tabId)).onUpdated(tabId,change);});});
chrome.permissions.onRemoved.addListener(()=>ready.then(stopAll));
chrome.alarms.onAlarm.addListener(alarm=>{
  if (alarm.name==="gabriel-memory-expiry") {
    ready.then(pruneViewHistory).catch(()=>{});
    return;
  }
  if (alarm.name!=="gabriel-review") return;
  ready.then(async()=>{await Promise.allSettled((await records()).map(row=>eligible(row)
    ? channel(row.id).handle({operation:"status"}) : channel(row.id).tick()));});
});
ready.then(async()=>{
  if (typeof pruneViewHistory==="function") {
    await pruneViewHistory();
    if (!await chrome.alarms.get("gabriel-memory-expiry")) await chrome.alarms.create("gabriel-memory-expiry",{periodInMinutes:60});
  }
  if (!await chrome.alarms.get("gabriel-review")) await chrome.alarms.create("gabriel-review",{periodInMinutes:0.5});
});

// Only a user-enabled loopback Workbench can host the picker. Never bridge
// window messages, page scripts or external extension messages to the channel.
function casePage(value) {
  return /^https:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/cases\/[a-f0-9-]{36}\/connect-tab$/.test(value);
}
async function bringCase(message) {
  const source=await chrome.tabs.get(message.id);
  if (!source.active || source.incognito || source.pendingUrl || source.url!==message.url ||
      casePage(source.url) || !approvedURL(source.url)) throw Error();
  const choices=(await chrome.tabs.query({windowId:source.windowId})).filter(t=>
      !t.incognito && !t.pendingUrl && t.status==="complete" && casePage(t.url) &&
      new URL(t.url).hostname==="localhost");
  if (choices.length!==1) throw Error();
  const target=choices[0], origin=new URL(target.url).origin;
  if (!await chrome.permissions.contains({origins:[origin+"/*"]})) throw Error();
  // Verify the picker shell before exposing any approved source metadata.
  const [view]=await chrome.scripting.executeScript({target:{tabId:target.id,frameIds:[0]},
    func:expected=>location.href===expected && !!document.querySelector("#gabriel-picker #picker-connect") &&
      !!document.querySelector('form[action="'+location.pathname+'/start"] input[name=csrf]'),args:[target.url]});
  if (!view?.result || !view.documentId) throw Error();
  await chrome.storage.session.set({pickerOrigin:origin});
  await chrome.tabs.update(target.id,{active:true});
  await chrome.scripting.executeScript({target:{tabId:target.id,documentIds:[view.documentId]},
    func:casePicker,args:[target.url,source.id]});
}
async function enablePicker(message) {
  const tab = await chrome.tabs.get(message.id);
  if (!tab.active || tab.incognito || tab.url!==message.url || !casePage(tab.url)) throw Error();
  const origin = new URL(tab.url).origin;
  if (!await chrome.permissions.contains({origins:[origin+"/*"]})) throw Error();
  await chrome.storage.session.set({pickerOrigin:origin});
  await mountPicker(tab);
}
async function mountPicker(tab) {
  if (tab.incognito || !casePage(tab.url)) return;
  const {pickerOrigin} = await chrome.storage.session.get("pickerOrigin");
  if (new URL(tab.url).origin!==pickerOrigin) return;
  await chrome.scripting.executeScript({target:{tabId:tab.id,frameIds:[0]},func:casePicker,args:[tab.url]});
}
chrome.tabs.onUpdated.addListener((id,change,tab)=>{
  if (change.status==="complete" && tab && casePage(tab.url)) ready.then(()=>mountPicker(tab)).catch(()=>{});
});

async function caseAction(m,sender) {
  const endpoint = (await chrome.storage.session.get("pickerOrigin")).pickerOrigin;
  if (sender.id!==chrome.runtime.id || sender.frameId!==0 || !sender.documentId || !sender.tab ||
      sender.tab.incognito || sender.tab.url!==sender.url || !casePage(sender.url) ||
      new URL(sender.url).origin!==endpoint || stopAllPending) throw Error();
  const caseId = sender.url.split("/")[4];
  const rows = await records();
  const sessionRow = rows.find(r=>r.session?.case_id===caseId && r.session.endpoint===endpoint &&
    !r.session.ai_review_enabled && !r.session.scheduled_review_enabled && !r.session.discovery_enabled);
  if (m.action==="forget-views") {
    if (!sender.tab.active || rows.some(r=>r.session?.case_id===caseId && r.session.endpoint===endpoint)) throw Error();
    await forgetViewHistory(endpoint,caseId);
    return true;
  }
  if (m.action==="halt") {
    const related=rows.filter(r=>r.session?.local_investigation && r.session.case_id===caseId && r.session.endpoint===endpoint);
    await Promise.allSettled(related.map(row=>channel(row.id).stop()));
    return true;
  }
  if (m.action==="sources") {
    if (!sender.tab.active) return [];
    const tabs = await chrome.tabs.query({});
    const available = [];
    for (const t of tabs) {
      if (!t.url || t.windowId!==sender.tab.windowId || t.incognito || t.pendingUrl || t.discarded || t.status!=="complete" || t.id===sender.tab.id) continue;
      try {
        const url = new URL(approvedURL(t.url));
        if (url.origin!==endpoint && !rows.some(r=>r.id===String(t.id) && r.session))
          available.push({id:t.id,url:t.url,label:url.host+" · "+(t.title||"Untitled").replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g,"").slice(0,80)+" · #"+t.id});
      } catch { /* No unsupported URLs in the picker. */ }
    }
    return available;
  }
  if (m.action==="investigate") {
    const leases=m.leases;
    if (!sender.tab.active || !Array.isArray(leases) || !leases.length || leases.length>8) throw Error();
    for (const lease of leases) {
      const row=rows.find(r=>r.session?.lease_id===lease);
      if (!row?.session?.local_investigation || row.session.case_id!==caseId || row.session.endpoint!==endpoint ||
          row.session.ai_review_enabled || (await chrome.tabs.get(Number(row.id))).windowId!==sender.tab.windowId) throw Error();
    }
    return startGroup(rows,{approved:true,ai_approved:false,approvedViews:m.approvedViews,rememberViews:m.rememberViews===true,inspectMenus:m.inspectMenus===true,leases:leases.join(",")},epoch,1);
  }
  if (m.action==="identify") {
    const tab=await chrome.tabs.get(m.id);
    if (!sender.tab.active || tab.windowId!==sender.tab.windowId || tab.incognito || tab.pendingUrl ||
        tab.url!==m.url || new URL(readOnlyURL(tab.url)).origin===endpoint || rows.some(r=>r.id===String(tab.id) && r.session)) throw Error();
    const target={tabId:tab.id,frameIds:[0]};
    let account=m.account;
    if (!account) {
      const [view]=await chrome.scripting.executeScript({target,func:()=>{
        const nodes=document.querySelectorAll('[data-gabriel-account],[data-testid="username"],[aria-label="Account"]');
        if (nodes.length===1 && !nodes[0].closest('form,input,textarea,select,[contenteditable]') && !nodes[0].children.length)
          return nodes[0].textContent.trim().slice(0,65);
      }});
      account=view.result;
    }
    if (!account || account.length>64 || /[\x00-\x1f\x7f]/.test(account)) throw Error();
    const [check]=await chrome.scripting.executeScript({target,func:inspectNavigationIdentity,args:[account,"operator-discovered-readonly-v1"]});
    if (!check?.documentId || check.result?.page_url!==tab.url || check.result.account_label!==account) throw Error();
    return {account,document:check.documentId};
  }
  if (m.action==="offer" || m.action==="claim") {
    const id = String(m.id);
    const engine = channel(id);
    const existing = rows.find(r=>r.id===id);
    const tab = await chrome.tabs.get(m.id);
    if (!sender.tab.active || existing?.session || tab.windowId!==sender.tab.windowId || tab.incognito || tab.pendingUrl || tab.url!==m.url ||
        new URL(approvedURL(tab.url)).origin===endpoint || !/^gbc1_[A-Za-z0-9_-]{43}$/.test(m.ticket)) throw Error();
    if (m.action==="offer") {
      if (!existing && rows.length>=8) throw Error();
      const rev=epoch;
      const {context} = await engine.handle({operation:"select",browser:m.browser,account:m.account || "Local tab "+id});
      if (epoch!==rev || context.page_url!==m.url || (m.account && context.document_id!==m.document)) throw Error();
      await engine.handle({operation:"offer",endpoint,ticket:m.ticket});
      return true;
    }
    if (existing?.selected.page_url!==m.url || existing.workbench_endpoint!==endpoint) throw Error();
    const result = await engine.handle({operation:"pair",endpoint,ticket:m.ticket});
    if (result.case_id!==caseId) { await engine.stop(); throw Error(); }
    await chrome.storage.session.set({selectedChannel:id});
    if (m.automatic) {
      const row=(await records()).find(r=>r.id===id);
      if (!eligible(row) || !row.session.local_investigation || row.session.ai_review_enabled) {
        await engine.stop();
        throw Error();
      }
      return row.session.lease_id;
    }
    return true;
  }
  if (!sessionRow) throw Error();
  const engine=channel(sessionRow.id);
  if (m.action==="preview") return engine.handle({operation:"preview"});
  if (m.action==="save") {
    const {content,observed_at,preview_id}=m;
    await engine.handle({operation:"share",content,observed_at,preview_id,approved:true});
    return true;
  }
  throw Error();
}

// Executed only in the extension's isolated world in the top Workbench document.
async function casePicker(expected,selectedId) {
  if (location.href!==expected || top!==window) return;
  if (globalThis.gabrielPickerMounted) {
    if (selectedId) await globalThis.gabrielPickTab?.(selectedId);
    return;
  }
  const el = name=>document.getElementById("picker-"+name);
  const byId=id=>document.getElementById(id);
  function node(parent,tag,text) {
    const part=document.createElement(tag);
    part.textContent=text;
    parent.append(part);
    return part;
  }
  if (byId("local-room")) {
    globalThis.gabrielPickerMounted=true;
    document.querySelector('form[action="'+location.pathname+'/stop"]')?.addEventListener("submit",event=>{
      if (event.isTrusted) void chrome.runtime.sendMessage({operation:"case-picker",action:"halt"}).catch(()=>{});
    });
    let last="",timer,closed=false;
    const status=byId("room-status"), results=byId("room-results");
    const name=s=>s.replaceAll("_"," ");
    const cite=(parent,refs)=>{
      for (const id of refs) if (/^[a-f0-9-]{36}$/.test(id)) {
        const link=node(parent,"a"," Evidence "+id.slice(0,8)+" ");
        link.href=location.pathname.replace(/connect-tab$/,"evidence/")+id;
      }
    };
    function render({tabs,report:r}) {
      const current=tabs.filter(t=>t.current).length;
      const skills=x=>[x.skill,...(x.additional_skills||[])].filter(Boolean);
      const executed=x=>skills(x).filter(s=>s.executed && s.evidence?.length);
      const roles=Object.values(r?.roles||{});
      const active=roles.filter(x=>executed(x).length);
      const calls=active.reduce((total,x)=>total+executed(x).length,0);
      const line=current+" of "+tabs.length+" connections current · "+(r?.revision||0)+" views processed · "+(r?.model_used?"Gabriel · on-device coordination":"local rules only")+
        (roles.length?" · "+active.length+" of "+roles.length+" specialists ran evidence-linked skills ("+calls+" calls)":"");
      if (status.textContent!==line) status.textContent=line;
      const signature=JSON.stringify([tabs,r?.revision,r?.device_reviews]);
      if (last===signature) return;
      const panel=document.createDocumentFragment();
      node(panel,"p","Partial coverage. Platform names come from page labels. Confidence is unqualified. Check the evidence before acting.");
      for (const [i,t] of tabs.entries()) {
        const items=r?.sources.filter(x=>x.tab===t.id) || [];
        node(panel,"h3","Tab "+(i+1)+" · "+(items.at(-1)?.platform || "Awaiting first view"));
        node(panel,"p",(t.current?"Connected":"Interrupted or expired")+" · "+t.captures+" captures · expires "+t.expires);
        for (const view of items) {
          if (view.overview) {
            node(panel,"strong",view.overview.topic);
            node(panel,"p",view.overview.summary);
            if (view.overview.highlights.length) node(panel,"p",view.overview.highlights.join(" · "));
          }
          if (view.table_stats && (view.table_stats.accepted || view.table_stats.skipped))
            node(panel,"p",view.table_stats.accepted+" visible table rows interpreted · "+view.table_stats.skipped+" excluded from validated results");
          if (view.table_stats?.provisional)
            node(panel,"p",view.table_stats.provisional+" rows examined provisionally. Verify inferred columns before use.");
          const text=[...view.capabilities,...view.leads,...view.counts.map(([code,n])=>"Code "+code+" × "+n)].map(name).join(", ");
          const routes=view.routing;
          const coverage=routes ? routes.observed+" links seen · "+routes.eligible+" eligible destinations" : view.links+" candidate links";
          cite(node(panel,"p",view.when+" · "+(text||"No recognized signals")+" · "+coverage),[view.evidence]);
          const plan=routes?.supervision;
          if (plan) node(panel,"p",(plan.lead ? "Gabriel · "+name(plan.lead)+" → "+name(plan.recipient) :
            plan.focus==="none" ? "Gabriel · No specialist task identified for this view" : "Gabriel · local rules used for this view")+" · "+plan.prior.length+" previous gaps · "+plan.gaps.length+" current gaps");
          if (plan?.specialist_question) {
            const q=plan.specialist_question;
            const alternative=plan.lead&&plan.lead!==q.recipient ? " Gabriel also suggested "+name(plan.lead)+"." : "";
            cite(node(panel,"p",(plan.resumed_referral?"Resumed from prior case evidence · ":"")+name(q.sender)+" asked "+name(q.recipient)+" · "+q.step+"."+alternative),[view.evidence]);
          }
          if (plan?.resume_question)
            cite(node(panel,"p","Prior case question · "+plan.resume_question),[view.evidence]);
          if (plan?.mapping)
            cite(node(panel,"p","Field verification at capture · "+name(plan.mapping)+" · Gabriel requested labeled records from "+name(plan.lead)+"."),[view.evidence]);
          if (routes?.alert_history)
            node(panel,"p","Review priority at capture · check alert history because two tabs reported different states.");
          else if (routes?.missing_role)
            node(panel,"p","Review priority at capture · "+name(routes.missing_role)+" needed evidence for its primary skill.");
        }
      }
      if (r) {
        if (r.view_coverage) {
          const c=r.view_coverage;
          node(panel,"h3","Linked views");
          node(panel,"p",c.candidates+" identified across tabs · "+c.uncaptured+" without a recorded capture. Hidden controls and unseen links are excluded.");
          const areas=Object.entries(c.roles).map(([role,n])=>name(role)+" ("+n+")");
          if (c.unassigned) areas.push("Other views ("+c.unassigned+")");
          if (areas.length) node(panel,"p","Remaining areas · "+areas.join(", "));
        }
        if (r.incident_brief) {
          const brief=r.incident_brief;
          node(panel,"h3","Investigation summary");
          cite(node(panel,"p",brief.action+" · "+brief.detail),brief.evidence);
          if (brief.coverage_gap) node(panel,"p","Some telemetry is missing or stale. The timeline may be incomplete.");
          for (const [i,group] of brief.sequences.entries()) {
            node(panel,"strong","Group "+(i+1)+" · Same host and "+group.binding);
            cite(node(panel,"p",group.detail),group.evidence);
            for (const check of group.outcome_checks || [])
              cite(node(panel,"p",name(check.owner)+" · "+check.summary),check.evidence);
            for (const [position,step] of group.steps.entries()) {
              if (position===6 && group.omitted)
                node(panel,"p",group.omitted+" intervening event times in the downloaded report.");
              cite(node(panel,"p",step.time+" · "+step.category+" ("+step.outcome+")"),step.evidence);
              for (const [ref,rows] of Object.entries(step.activity_rows || {}))
                cite(node(panel,"p",(group.inferred?"Provisional table rows ":"Validated activity rows ")+rows.join(", ")),[ref]);
            }
          }
          if (brief.omitted) node(panel,"p",brief.omitted+" additional groups omitted.");
        }
        if (r.token_reviews?.length) {
          node(panel,"h3","Token history");
          for (const item of r.token_reviews) {
            cite(node(panel,"strong",item.summary),item.evidence);
            if (item.model_review) cite(node(panel,"p",item.model_review),item.evidence);
            if (item.later_attempt) cite(node(panel,"p",item.later_attempt.summary),item.later_attempt.evidence);
            for (const step of item.timeline)
              cite(node(panel,"p",step.time+" · "+step.description),step.evidence);
          }
          if (r.token_reviews_omitted) node(panel,"p",r.token_reviews_omitted+" additional token checks omitted.");
        }
        if (r.deliveries?.length) {
          node(panel,"h3","Transfer review");
          node(panel,"p","Separate tabs may mirror one source. Verify provenance before concluding data loss.");
          for (const item of r.deliveries) {
            cite(node(panel,"p",item.summary),item.evidence);
            for (const link of [item.identity_link,item.operation_link]) {
              if (!link) continue;
              cite(node(panel,"p",link.summary),link.evidence);
              node(panel,"p","Linked observations · Equal timestamps do not establish order.");
              for (const step of link.timeline)
                cite(node(panel,"p",step.time+" · "+step.description),step.evidence);
            }
            if (item.trace_lead) cite(node(panel,"p",item.trace_lead.summary),item.trace_lead.evidence);
            for (const check of item.field_checks || []) cite(node(panel,"p",check.summary),check.evidence);
            const question=item.open_comparison;
            if (question) cite(node(panel,"p","Open comparison · "+name(question.owner)+" · "+question.question),question.evidence);
            for (const [ref, positions] of Object.entries(item.positions || {}))
              cite(node(panel,"p","Validated transfer records "+positions.join(", ")),[ref]);
          }
          for (const check of r.authorization_checks || [])
            cite(node(panel,"p","Identity follow-up · "+check.summary),check.evidence);
          if (r.deliveries_omitted) node(panel,"p",r.deliveries_omitted+" additional transfer groups omitted.");
        }
        if (r.traces?.length) {
          node(panel,"h3","Reported system traces");
          node(panel,"p","Verify service dependencies and clocks before inferring movement.");
          for(const [i,trace] of r.traces.entries()){
            cite(node(panel,"strong","Trace "+(i+1)+" · "+trace.summary),trace.evidence);
            for(const step of trace.steps) cite(node(panel,"p",step.description),step.evidence);
          }
          if(r.traces_omitted) node(panel,"p",r.traces_omitted+" additional traces omitted.");
        }
        if (r.timing_checks?.length) {
          node(panel,"h3","Timing hypotheses");
          node(panel,"p","A timing match alone does not establish cause or intent.");
          for (const item of r.timing_checks) {
            const label=item.reviewer==="dfir_evidence"?"Digital forensics · ":"";
            cite(node(panel,"p",label+item.summary),item.evidence);
          }
        }
        const priorities=(r.priorities||[]).filter(item=>!item.result ||
          !r.timing_checks?.some(test=>test.summary===item.summary));
        if (priorities.length) {
          node(panel,"h3","Review priorities");
          for (const item of priorities)
            cite(node(panel,"p",name(item.owner)+" · "+item.summary),item.evidence);
        }
        node(panel,"h3","Across tabs");
        for (const c of r.alert_conflicts||[]) cite(node(panel,"p",c.challenge),c.evidence);
        if (r.comparisons_omitted) node(panel,"p",r.comparisons_omitted+" additional comparisons omitted.");
        if (!r.correlations.length && !r.comparisons?.length && !r.deliveries?.length && !r.timing_checks?.length && !r.traces?.length) node(panel,"p","No shared identifiers observed yet.");
        for (const c of r.correlations) cite(node(panel,"p",c.distinct_sites+" sites · "+c.challenge),c.evidence);
        if (r.device_reviews) {
          const {pending,results}=r.device_reviews;
          node(panel,"h3","On-device specialist advice");
          node(panel,"p",pending+" pending · Questions can prioritize approved views. Evidence still requires review.");
          for (const [role,advice] of Object.entries(results)) {
            const line=node(panel,"p",name(role)+" · "+(advice.step || "On-device review unavailable"));
            if (advice.evidence) cite(line,advice.evidence);
          }
          const {inquiries=[],inquiry_pending=0,inquiry_unavailable=0}=r.device_reviews;
          if (inquiries.length || inquiry_pending || inquiry_unavailable) {
            node(panel,"h3","Questions from paired observations");
            node(panel,"p",inquiry_pending+" pending · "+inquiry_unavailable+" unavailable · Unverified model hypotheses");
            for (const q of inquiries) {
              node(panel,"strong","Review by "+name(q.recipient));
              q.observations.forEach((text,i)=>cite(node(panel,"p",text),q.observation_evidence?.[i] ?? [q.evidence[i]]));
              for (const [ref,rows] of Object.entries(q.transfer_positions ?? {}))
                cite(node(panel,"p","Validated transfer records "+rows.join(", ")),[ref]);
              node(panel,"p","Routine possibility · "+q.routine);
              node(panel,"p","Concern · "+q.concern);
              node(panel,"p",q.step);
            }
          }
          const {challenges=[],challenge_pending=0,challenge_unavailable=0}=r.device_reviews;
          if (challenges.length || challenge_pending || challenge_unavailable) {
            node(panel,"h3","Alternative explanations");
            node(panel,"p",challenge_pending+" pending · "+challenge_unavailable+" unavailable · Questions for review");
            for (const [index,q] of challenges.entries()) {
              node(panel,"strong",name(q.sender)+" → "+name(q.recipient));
              cite(node(panel,"p",q.step),q.evidence);
              const comparison=r.device_reviews.comparisons?.[index];
              if (comparison) {
                const line=node(panel,"p","Retained evidence · "+name(comparison.state)+" · "+comparison.summary);
                if (comparison.evidence.length) cite(line,comparison.evidence);
              }
            }
          }
          const {handoffs=[],handoff_pending=0,handoff_unavailable=0}=r.device_reviews;
          if (handoffs.length || handoff_pending || handoff_unavailable) {
            node(panel,"h3","Delegation after review");
            node(panel,"p",handoff_pending+" pending · "+handoff_unavailable+" unavailable · Suggested checks based on new observations");
            const groups=new Map();
            for (const q of handoffs) {
              const key=JSON.stringify([q.sender,q.recipient,q.step,q.evidence.at(-1)]);
              if (!groups.has(key)) groups.set(key,[]);
              groups.get(key).push(q);
            }
            for (const group of groups.values()) {
              const q=group[0];
              node(panel,"strong",name(q.sender)+" → "+name(q.recipient));
              node(panel,"p",q.step);
              for (const [index,request] of group.entries()) {
                const label=group.length>1 ? "Evidence path "+(index+1) : "Supporting evidence";
                cite(node(panel,"p",label),request.evidence);
              }
            }
          }
          const followups=r.device_reviews.followups||[];
          if (followups.length) node(panel,"h3","Follow-up evidence");
          for (const q of followups) {
            node(panel,"strong",q.inquiry ? name(q.recipient)+(q.return_review?.state==="field_match"?" · Field checked":" · Open question") : name(q.sender)+" → "+name(q.recipient));
            cite(node(panel,"p",q.step),q.evidence);
            if (q.return_review) {
              const review=q.return_review;
              const status={
                ambiguous:"Cannot isolate one comparison",
                unlinked:"No match to the original subject",
                repeated:"Previously observed record",
                uncited:"Same subject, no specialist citation",
                field_match:"Reported fields agree",
                conflict:"Conflicting observations · verify original records",
                additional:"New observation for this subject · explanation still open"
              }[review.state];
              cite(node(panel,"p",status+(review.observation ? " · "+review.observation : "")),review.evidence || []);
            }
            if (!q.returned) node(panel,"p","View prioritized · awaiting evidence");
            else cite(node(panel,"p",q.checks.length
              ? "Checks citing this view · "+q.checks.map(name).join(", ")
              : q.return_review && !q.inquiry ? "View received · no check linked to this request"
              : "View received · no check cited this evidence"),[q.returned]);
          }
        }
        node(panel,"h3","Specialist handoffs");
        if (!r.exchanges.length) node(panel,"p","Waiting for supported evidence.");
        for (const x of r.exchanges) {
          node(panel,"strong",name(x.sender)+" → "+name(x.recipient));
          cite(node(panel,"p",x.finding+" Review: "+x.reply),x.evidence);
        }
        node(panel,"h3","All specialist checks");
        for (const [role,x] of Object.entries(r.roles)) {
          const detail=node(panel,"details","");
          detail.open=!!results.querySelector('details[data-role="'+role+'"][open]');
          detail.dataset.role=role;
          const count=executed(x).length;
          const state=count?count+(count===1?" skill ran":" skills ran"):
            "No skill ran · "+(x.skill?.executed===false?name(x.skill.status):"waiting for evidence");
          node(detail,"summary",name(role)+" · "+state+(x.evidence.length?" · "+name(x.priority):""));
          for (const s of skills(x)) {
            node(detail,"p",(s.executed?"Ran ":"Skipped ")+s.name.replaceAll("_"," ")+" · "+s.status.replaceAll("_"," "));
            if (s.executed) cite(node(detail,"p",Object.entries(s.metrics).map(([k,v])=>k.replaceAll("_"," ")+" "+v).join(" · ")),s.evidence);
          }
          cite(node(detail,"p",x.finding+" "+x.challenge+" Confidence: "+x.confidence),x.evidence);
        }
      }
      results.replaceChildren(panel);
      last=signature;
    }
    async function poll() {
      if (closed || location.href!==expected) return;
      try {
        if (!document.hidden) {
          const response=await fetch(expected+"/feed",{mode:"same-origin",cache:"no-store",redirect:"error"});
          if (!response.ok) throw Error();
          render(await response.json());
        }
      } catch {
        results.replaceChildren();
        last="";
        status.textContent="Live review unavailable. Check connection and case access.";
      }
      if (!closed) timer=setTimeout(poll,4000);
    }
    window.addEventListener("pagehide",()=>{closed=true;clearTimeout(timer);results.replaceChildren();});
    void poll();
    return;
  }
  if (!el("status")) return;
  globalThis.gabrielPickerMounted=true;
  const say = text=>{el("status").textContent=text;};
  const send = async (action,fields={})=>{
    if (location.href!==expected) throw Error();
    const reply = await chrome.runtime.sendMessage({operation:"case-picker",action,...fields});
    if (!reply?.ok) throw Error();
    return reply.result;
  };
  if (el("preview")) {
    let pending;
    const clear = ()=>{
      pending=null;
      el("text").value="";
      el("review").hidden=true;
    };
    document.addEventListener("visibilitychange",()=>{if(document.hidden) clear();});
    el("preview").disabled=false;
    el("preview").onclick=async event=>{
      if (!event.isTrusted) return;
      clear();
      el("preview").disabled=true;
      try {
        const view=await send("preview");
        if (document.hidden || !view.content) throw Error();
        pending={observed_at:view.observed_at,preview_id:view.preview_id};
        el("text").value=view.content;
        el("review").hidden=false;
        say("Partial view. Remove sensitive details before saving. Preview expires in 55 seconds.");
        const ref=pending;
        setTimeout(()=>{if (pending===ref) {clear();say("Preview expired. Preview again to continue.");}},55000);
      } catch {say("No preview available. Check the tab, its permission and connection status.");}
      finally {el("preview").disabled=false;}
    };
    el("save").onclick=async event=>{
      if (!event.isTrusted || !pending || !el("text").value.trim()) return;
      const data={...pending,content:el("text").value};
      clear();
      el("preview").disabled=true;
      try {await send("save",data);location.reload();}
      catch {say("Save unconfirmed. Refresh and inspect the case receipt before retrying.");}
    };
    return;
  }
  const source=el("source"), connect=el("connect");
  let options=[], busy=false, generation=0;
  el("browser").value=await navigator.brave?.isBrave?.()?"brave":"chrome";
  const post=async (op,data)=>{
      const form=document.querySelector('form[action="'+location.pathname+'/start"]');
      const csrf=form.elements.csrf.value;
      const response=await fetch(expected+"/"+op,{method:"POST",mode:"same-origin",credentials:"same-origin",
        headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({csrf,...data}).toString()});
      if (!response.ok) throw Error();
      return response.text();
    };
  const auto=byId("auto-start");
  let choices=[],remember=false;
  if (auto && byId("auto-section")?.dataset.viewMemory==="allowed") {
    const box=document.createElement("div");
    auto.before(box);
    const label=node(box,"label","");
    const memory=node(label,"input","");
    memory.type="checkbox";
    memory.autocomplete="off";
    memory.addEventListener("change",event=>{if(event.isTrusted) remember=memory.checked;});
    label.append(document.createTextNode(" Prioritize unvisited views across sessions. Keep hashed page identifiers and visit times in this profile for seven days. Leave off for a blind review."));
    const forget=node(box,"button","Forget this case’s view history");
    forget.type="button";
    forget.onclick=async event=>{
      if (!event.isTrusted || busy) return;
      try {
        await send("forget-views");
        memory.checked=remember=false;
        say("Local view history cleared. Case evidence is unchanged.");
      } catch {say("Stop active connections before clearing view history.");}
    };
  }
  function populate(list) {
    if (!auto) return;
    const container=byId("auto-tabs");
    container.replaceChildren();
    const previous=choices;
    choices=list.map(t=>{
      const old=previous.find(c=>c.t.id===t.id && c.t.url===t.url);
      const row=node(container,"div","");
      const title=node(row,"label","");
      const check=node(title,"input","");
      check.type="checkbox";
      check.checked=!!old?.check.checked;
      title.append(document.createTextNode(t.label));
      const account=node(row,"input","");
      account.placeholder="Visible account label (auto-detect if blank)";
      account.setAttribute("aria-label","Non-secret account label for tab "+t.id);
      account.autocomplete="off";
      account.maxLength=64;
      account.value=old?.account.value || "";
      check.onchange=()=>{
        const count=choices.filter(c=>c.check.checked).length;
        auto.disabled=busy || !count || count>8;
      };
      return {t,check,account};
    });
    auto.disabled=true;
    choices[0]?.check.onchange();
  }
  if (auto) auto.onclick=async event=>{
    if (!event.isTrusted || busy) return;
    const selected=choices.filter(c=>c.check.checked).map(c=>({...c.t,account:c.account.value.trim()}));
    const rememberViews=remember;
    if (!selected.length || selected.length>8 || !confirm("Allow automatic read-only investigation?\n"+
        selected.map(t=>t.label+" · "+(t.account||"detect account")).join("\n")+
        "\n\nEach tab may expand native navigation sections, load observed same-site list views and save visible content, URLs and account labels locally without preview for up to 15 minutes (up to 32 views and 32 changed captures per tab). Use read-only accounts. Opening sections or pages may have side effects. No external AI."+
        (rememberViews?"\nUse local seven-day view history.":"\nView history is off."))) return;
    busy=true;
    auto.disabled=true;
    el("fields").disabled=true;
    const browser=el("browser").value;
    const leases=[];
    let started=false,stopped=false;
    const stop=node(byId("auto-section"),"button","Stop investigation");
    stop.type="button";
    const cancel=async()=>{
      stopped=true;
      stop.disabled=true;
      void send("halt").catch(()=>{});
      try {await post("stop",{});location.reload();}
      catch {say("Stop unconfirmed. Open the extension and stop sharing now. Refresh to verify.");}
    };
    stop.onclick=event=>{if (event.isTrusted) void cancel();};
    stop.hidden=true;
    try {
      for (const t of selected) {
        say("Checking visible account on tab "+t.id+"…");
        Object.assign(t,await send("identify",t));
      }
      for (const t of selected) {
        if (stopped) return;
        say("Connecting tab "+t.id+"…");
        const text=leases.length?await post("additional",{}):await post("start",{extension_id:chrome.runtime.id});
        started=true;
        stop.hidden=false;
        const ticket=text.match(/<code>(gbc1_[A-Za-z0-9_-]{43})<\/code>/)?.[1];
        if (!ticket || stopped) throw Error();
        await send("offer",{...t,browser,ticket});
        if (stopped) return;
        await post("investigate",{autonomous:"local-32",picker_ticket:ticket});
        if (stopped) return;
        leases.push(await send("claim",{id:t.id,url:t.url,ticket,automatic:true}));
      }
      if (stopped) return;
      say("Reading approved views in parallel…");
      const result=await send("investigate",{leases,approvedViews:32,inspectMenus:true,rememberViews});
      if (result.failed) throw Error();
      if (!stopped) location.reload();
    } catch {
      if (stopped) return;
      if (started) {
        void send("halt").catch(()=>{});
        say("Investigation interrupted. Stopping all connections for this case.");
        try {await post("stop",{});say("Investigation stopped. Check tab permissions, account visibility and supported views. Refresh to retry.");stop.hidden=true;}
        catch {say("Stop unconfirmed. Stop sharing from the extension and refresh.");}
      } else {
        busy=false;
        stop.remove();
        el("fields").disabled=false;
        auto.disabled=false;
        say("Verify a unique visible account label on each selected tab, read-only URLs and case availability.");
      }
    }
  };
  source.onchange=()=>{connect.disabled=!source.value;};
  async function refresh(preferred) {
    if (busy) return;
    if (auto) auto.disabled=true;
    const seq=++generation;
    connect.disabled=true;
    source.replaceChildren(new Option("Choose an approved tab",""));
    try {
      const list=await send("sources");
      if (seq!==generation || busy) return;
      options=list;
      populate(list);
      for (const t of options) source.add(new Option(t.label,String(t.id)));
      if (preferred && options.some(t=>t.id===preferred)) {
        source.value=String(preferred);
        source.onchange();
        connect.focus();
      }
      say(options.length?"Check the site and tab before connecting.":"Click Gabriel on the HTTPS console tab once, then return here and refresh.");
      el("fields").disabled=false;
    } catch {say("Extension unavailable. Reopen Gabriel on this Workbench page.");}
  }
  el("refresh").onclick=refresh;
  document.addEventListener("visibilitychange",()=>{if (!document.hidden) refresh();});
  connect.onclick=async event=>{
    if (!event.isTrusted || busy) return;
    const selected=options.find(t=>String(t.id)===source.value);
    if (!selected || !confirm("Allow Gabriel to read this tab?\n\n"+selected.label+"\nWorkbench "+location.origin+"\n\nLocal case only · 5 minutes. No control, scheduled capture or AI. Review before saving.")) return;
    busy=true;
    el("fields").disabled=true;
    const {id,url}=selected;
    const browser=el("browser").value;
    try {
      say("Checking tab and case permissions…");
      const text=await post("start",{extension_id:chrome.runtime.id});
      const ticket=text.match(/<code>(gbc1_[A-Za-z0-9_-]{43})<\/code>/)?.[1];
      if (!ticket) throw Error();
      await send("offer",{id,url,browser,ticket});
      await post("approve",{observe:"yes",picker_ticket:ticket});
      await send("claim",{id,url,ticket});
      location.reload();
    } catch {
      say("Connection unconfirmed. Refresh and stop any pending connection before trying again.");
    }
  };
  globalThis.gabrielPickTab=refresh;
  await refresh(selectedId);
}
