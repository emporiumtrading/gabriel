import {createChannel, recoveryStatus} from "./channel.js";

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

async function startGroup(current,message,revision) {
  const leases=message.leases.split(",");
  const rows=leases.map(id=>current.find(row=>row.session?.lease_id===id));
  const first=rows[0]?.session;
  if (!message.approved || leases.length<2 || leases.length>8 || new Set(leases).size!==leases.length ||
      rows.some(row=>!row || !eligible(row) || row.session.case_id!==first.case_id ||
        row.session.organization_id!==first.organization_id || row.session.endpoint!==first.endpoint ||
        (row.session.ai_review_enabled && !message.ai_approved)) || revision!==epoch || stopAllPending)
    throw new Error("Refresh tabs and approve two or more fresh discovery pairings from the same case. Check AI consent.");
  const results=await Promise.allSettled(rows.map(async row=>{
    const engine=channel(row.id);
    await engine.handle({operation:"monitor-start",mode:"discover",approved:true,
      ai_approved:message.ai_approved,expectedLease:row.session.lease_id});
    await engine.tick();
    const state=await engine.handle({operation:"state"});
    if (!state.monitoring?.enabled || state.paused) throw new Error("Interrupted");
  }));
  const failed=rows.filter((_,i)=>results[i].status==="rejected");
  return {message:"Scheduled "+(rows.length-failed.length)+" of "+rows.length+" tabs."+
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
  if (sender.id!==chrome.runtime.id || sender.url!==trusted || sender.tab && sender.tab.url!==trusted) return false;
  // Selection changes are serialized; Stop remains able to interrupt active operations.
  const result = ready.then(()=>{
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
  if (alarm.name!=="gabriel-review") return;
  ready.then(async()=>{await Promise.allSettled((await records()).map(row=>eligible(row)
    ? channel(row.id).handle({operation:"status"}) : channel(row.id).tick()));});
});
ready.then(async()=>{
  if (!await chrome.alarms.get("gabriel-review")) await chrome.alarms.create("gabriel-review",{periodInMinutes:0.5});
});
