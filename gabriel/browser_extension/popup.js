const byId = id => document.getElementById(id);
let observedAt = null;
let previewId = null;
let paired = false;
let requestGeneration = 0;
let foregroundRequests = 0;
let heartbeat = null;
const field = (id) => byId(id).value;
function clearPreview() {
  byId("preview-text").value = "";
  byId("approved").checked = false;
  observedAt = null;
  previewId = null;
}
function showRecovery(text) {
  byId("recovery").textContent = text;
  byId("recovery").hidden = !text;
}
function invalidateView() {
  paired = false;
  clearPreview();
  for (const id of ["navigation-approved","monitor-approved","ai-approved"]) byId(id).checked = false;
  byId("ticket").value = "";
  byId("navigation-sections").textContent = "";
  byId("result").textContent = "";
}
async function run(operation, extra = {}) {
  const revision = ++requestGeneration;
  byId("message").textContent = operation === "stop" ? "Stopping locally…" : "Working…";
  foregroundRequests++;
  try {
    if (["select","stop","stop-tab","pause","pair"].includes(operation)) clearGroup();
    if (["select","stop","stop-tab"].includes(operation)) {
      byId("scope").textContent = "No paired organization, case or task.";
      byId("context").value = "";
    }
    if (["stop","stop-tab","pause","monitor-stop","select"].includes(operation)) {
      paired = false;
      byId("ai-approved").checked = false;
      byId("monitor-approved").checked = false;
    }
    if (["stop","stop-tab","pause","monitor-stop","select","navigation-plan","navigation-run","preview","pair"].includes(operation)) {
      clearPreview();
      byId("navigation-approved").checked = false;
    }
    if (!["stop","stop-tab","pause","monitor-stop"].includes(operation) && heartbeat) {
      await heartbeat;
      if (revision !== requestGeneration) return;
    }
    const value = await chrome.runtime.sendMessage({operation, ...extra});
    if (revision !== requestGeneration) return;
    if (!value?.ok) throw new Error(value?.error || "Connection lost. Nothing is confirmed.");
    const result = value.result;
    if (result.interruptions) {
      const prior = result.interruptions;
      showRecovery([result.recovery, prior.count ?
        "Earlier connection or receipt unconfirmed · "+prior.count+" in the last day. Latest pairing attempt "+new Date(prior.last).toLocaleString()+
        ". In Gabriel, check Browser health, stop any old connection and inspect saved case receipts before pairing again. This warning cannot verify server revocation." : ""].filter(Boolean).join(" "));
    }
    if (["pair","receipts","resume"].includes(operation)) showRecovery("");
    if (["state","channel-select"].includes(operation) && (!result.stored_pairing || result.paused)) {
      invalidateView();
      byId("context").value = "";
      byId("scope").textContent = "No paired organization, case or task.";
    }
    if (result.workbench_endpoint && !field("endpoint")) byId("endpoint").value = result.workbench_endpoint;
    if (operation === "state" && !result.stored_pairing) byId("scope").textContent = "No paired organization, case or task.";
    if (result.channels) {
      clearGroup();
      for (const row of result.channels.filter(row=>row.discovery_lease)) {
        const label=document.createElement("label");
        const box=document.createElement("input");
        box.type="checkbox";
        box.value=row.discovery_lease;
        label.append(box,"Tab "+row.id+" · "+new URL(row.page_url).origin+" · "+row.account_label+
          " · Case "+row.case_id+(row.ai ? " · AI enabled" : ""));
        byId("group-list").append(label);
      }
      const select = byId("channels");
      select.replaceChildren();
      for (const row of result.channels) {
        const item = document.createElement("option");
        item.value = row.id;
        item.textContent = row.account_label+" · "+new URL(row.page_url).hostname+" · "+(row.monitoring?.scheduling_gap ? "coverage gap" : row.monitoring?.state || (row.paired ? "paired" : "unpaired"));
        item.selected = row.id===result.selected_channel;
        select.append(item);
      }
      if (!result.channels.length) select.add(new Option("No selected tabs", ""));
    }
    if (operation === "state" || operation === "channel-select") {
      const state = result.monitoring;
      byId("monitor-state").textContent = state ? "Scheduled review: "+(state.scheduling_gap ? "coverage gap" : state.state)+
        (state.page_hints?.length ? " · Possible view "+state.page_hints.join(" or ").replaceAll("_"," ")+" · confirm in the console" : "")+
        "; changed captures "+(state.captures || 0)+" of "+(state.max_captures || 8)+(state.last_checked ? "; last checked "+new Date(state.last_checked).toLocaleTimeString() : "")+
        (state.interface_title ? "; interface: "+state.interface_title+" (page-reported)" : "")+(Number.isInteger(state.candidate_count) ? "; latest captured page: "+state.candidate_count+" candidate passages requiring assessment" : "")+
        (Number.isInteger(state.orientation_candidate_count) ? "; console orientation: "+state.orientation_candidate_count+" read-only page candidates awaiting analyst review" : "")+
        (state.learning ? "; learning: "+state.learning.proposal_state.replaceAll('_',' ')+"; "+state.learning.reviewed_reference_count+" reviewed references attached" : "")+(state.ai ? "; AI: "+state.ai.state.replaceAll("_"," ")+(state.ai.disposition ? " ("+state.ai.disposition+")" : "") : "")+(state.error ? "; "+state.error : "") : "Scheduled review is off.";
    }
    if (result.organization_id) byId("scope").textContent = "Organization " + result.organization_id + "; Case " + result.case_id + "; Task " + result.task_id;
    if (["pair","resume"].includes(operation)) paired = true;
    if (operation === "state" || operation === "channel-select") paired = result.stored_pairing && !result.paused;
    if (result.context) {
      byId("context").value = JSON.stringify(result.context, null, 2);
      byId("extension-origin").textContent = result.extension_origin;
      byId("browser").value = result.context.browser;
      byId("account").value = result.context.account_label;
    }
    if (result.content && !document.hidden) {
      byId("preview-text").value = result.content;
      observedAt = result.observed_at;
      previewId = result.preview_id;
      byId("approved").checked = false;
    }
    if (result.plan) byId("navigation-sections").textContent = result.plan.destinations.join(" → ") + "; expires " + result.plan.expires_at;
    if (["stop","select"].includes(operation)) byId("navigation-sections").textContent = "";
    if (operation === "share" || operation === "stop") { clearPreview(); }
    byId("message").textContent = (operation==="state" && !result.stored_pairing && !result.context && !result.channels?.length ? "Disconnected. Nothing is shared." : result.message) || (operation === "preview" ? "Partial preview ready. Review before sharing." : "Page selected. Send it to your workbench, or use the standalone operator flow.");
    byId("result").textContent = result.receipt ? "Observation " + result.receipt.observation_id + "; evidence " + result.receipt.evidence_id : result.expires_at ? "Pairing expires: " + result.expires_at + (result.organization_id ? "; Organization " + result.organization_id + "; Case " + result.case_id + "; Task " + result.task_id : "") : "";
  } catch (error) {
    if (revision === requestGeneration) {
      if (["status","resume","receipts"].includes(operation)) {
        invalidateView();
        showRecovery("Live scope or receipts could not be confirmed. Check Browser health and the saved case. Stop this tab before pairing again.");
      }
      byId("message").textContent = error.message;
    }
  }
  finally { foregroundRequests--; }
}
byId("select").onclick = () => run("select", {browser: field("browser"), account: field("account")});
byId("workbench-offer").onclick = () => { const ticket = field("ticket"); byId("ticket").value = ""; return run("offer", {endpoint: field("endpoint"), ticket}); };
byId("pair").onclick = () => { const ticket = field("ticket"); byId("ticket").value = ""; return run("pair", {endpoint: field("endpoint"), ticket}); };
byId("preview").onclick = () => run("preview");
byId("share").onclick = () => {
  if (!previewId || !observedAt) {
    clearPreview();
    byId("message").textContent = field("context") ? "Preview this page again before sharing." : "Select a page first.";
    return;
  }
  const attempt = {content: field("preview-text"), observed_at: observedAt, preview_id: previewId, approved: byId("approved").checked};
  // Consume this approval before the request; a lost response must not leave it checked.
  if (attempt.approved) { clearPreview(); }
  return run("share", attempt);
};
for (const operation of ["status", "receipts", "pause", "resume", "stop"]) byId(operation).onclick = () => run(operation);
byId("channels").onchange = () => {
  clearPreview(); byId("ticket").value = "";
  byId("navigation-approved").checked = false; byId("monitor-approved").checked = false; byId("ai-approved").checked = false;
  run("channel-select", {channel_id: field("channels")});
};
function clearGroup() {
  byId("group-list").replaceChildren();
  byId("group-consent").checked=false;
  byId("group-ai").checked=false;
}
byId("group-start").onclick=()=>{
  const leases=Array.from(document.querySelectorAll("#group-list input:checked"),box=>box.value).join(",");
  const approved=byId("group-consent").checked, ai_approved=byId("group-ai").checked;
  clearGroup();
  return run("group-start",{leases,approved,ai_approved});
};
byId("refresh-tabs").onclick = () => run("state");
byId("stop-tab").onclick = () => run("stop-tab");
byId("monitor-start").onclick = () => run("monitor-start", {mode: field("monitor-mode"), approved: byId("monitor-approved").checked, ai_approved: byId("ai-approved").checked});
byId("monitor-stop").onclick = () => run("monitor-stop");
byId("navigation-plan").onclick = () => run("navigation-plan");
byId("navigation-run").onclick = () => run("navigation-run", {approved: byId("navigation-approved").checked});
byId("permission").onclick = async () => {
  try {
    const value = new URL(field("endpoint"));
    if (value.protocol !== "https:" || value.username || value.password || value.pathname !== "/" || value.search || value.hash) throw new Error("Enter an HTTPS origin only.");
    const accepted = await chrome.permissions.request({origins: [value.origin + "/*"]});
    byId("message").textContent = accepted ? "Permission granted only for this Gabriel origin. Pairing is still required." : "Permission declined.";
  } catch { byId("message").textContent = "Endpoint permission was not granted."; }
};
document.addEventListener("visibilitychange", () => { if (document.hidden) { clearGroup(); clearPreview(); byId("ticket").value = ""; byId("navigation-approved").checked = false; } });
setInterval(() => {
  if (!paired || document.hidden || foregroundRequests || heartbeat) return;
  // A background heartbeat must not replace an analyst operation or its result.
  const revision = requestGeneration;
  heartbeat = chrome.runtime.sendMessage({operation: "status"}).catch(() => null)
    .then(reply => {
      if (reply?.ok || revision !== requestGeneration) return;
      invalidateView();
      showRecovery("Heartbeat lost. Sharing is unconfirmed. Check receipts and use Resume and recheck, or stop this tab and pair again.");
    })
    .finally(() => { heartbeat = null; });
}, 20000);
document.body.dataset.gabrielReady = "true";
run("state");

// The extension action supplies activeTab. No browser-history or tabs permission.
(async () => {
  const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
  if (!tab?.url?.startsWith("https://") || tab.incognito) return;
  const url = new URL(tab.url);
  const info = byId("quick-info");
  info.hidden = false;
  const button = byId("enable-case");
  button.hidden = false;
  if (!["localhost","127.0.0.1"].includes(url.hostname) || !/^\/cases\/[a-f0-9-]{36}\/connect-tab$/.test(url.pathname)) {
    button.textContent = "Connect this tab to Gabriel";
    info.textContent = url.host+" · Open one case connection page in this window. Gabriel will bring it forward for your approval.";
    button.onclick = async () => {
      try {
        if (!await chrome.permissions.request({origins:["https://localhost/*"]})) throw Error();
        const reply=await chrome.runtime.sendMessage({operation:"bring-case",id:tab.id,url:tab.url});
        if (!reply?.ok) throw Error();
        window.close();
      } catch {
        info.textContent="Open exactly one Connect a tab page in this window. Allow localhost when prompted, then retry on the console.";
      }
    };
    return;
  }
  info.textContent = "Enable the tab picker for this local Workbench in this browser session. "+url.origin;
  button.onclick = async () => {
    try {
      if (!await chrome.permissions.request({origins:[url.origin+"/*"]})) throw Error();
      const reply = await chrome.runtime.sendMessage({operation:"enable-picker",id:tab.id,url:tab.url});
      if (!reply?.ok) throw Error();
      window.close();
    } catch { info.textContent = "Permission or Workbench verification failed. Return to the case connection page and try again."; }
  };
})().catch(()=>{});
