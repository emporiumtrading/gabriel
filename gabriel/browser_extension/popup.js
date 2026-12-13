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
async function run(operation, extra = {}) {
  const revision = ++requestGeneration;
  byId("message").textContent = operation === "stop" ? "Stopping locally…" : "Working…";
  foregroundRequests++;
  try {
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
    if (result.workbench_endpoint && !field("endpoint")) byId("endpoint").value = result.workbench_endpoint;
    if (operation === "state" && !result.stored_pairing) byId("scope").textContent = "No paired organization, case or task.";
    if (result.channels) {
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
        "; changed captures "+(state.captures || 0)+" of "+(state.max_captures || 8)+(state.last_checked ? "; last checked "+new Date(state.last_checked).toLocaleTimeString() : "")+
        (state.interface_title ? "; interface: "+state.interface_title+" (page-reported)" : "")+(Number.isInteger(state.candidate_count) ? "; latest captured page: "+state.candidate_count+" candidate passages requiring assessment" : "")+
        (Number.isInteger(state.orientation_candidate_count) ? "; console orientation: "+state.orientation_candidate_count+" read-only page candidates awaiting analyst review" : "")+
        (state.learning ? "; learning: "+state.learning.proposal_state.replaceAll('_',' ')+"; "+state.learning.reviewed_reference_count+" reviewed references attached" : "")+(state.ai ? "; AI: "+state.ai.state.replaceAll("_"," ")+(state.ai.disposition ? " ("+state.ai.disposition+")" : "") : "")+(state.error ? "; "+state.error : "") : "Scheduled review is off.";
    }
    if (result.organization_id) byId("scope").textContent = "Organization " + result.organization_id + "; Case " + result.case_id + "; Task " + result.task_id;
    if (["pair","resume"].includes(operation)) paired = true;
    if (operation === "state") paired = result.stored_pairing && !result.paused;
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
    byId("message").textContent = result.message || (operation === "preview" ? "Partial preview ready. Review before sharing." : "Page selected. Send it to your workbench, or use the standalone operator flow.");
    byId("result").textContent = result.receipt ? "Observation " + result.receipt.observation_id + "; evidence " + result.receipt.evidence_id : result.expires_at ? "Pairing expires: " + result.expires_at + (result.organization_id ? "; Organization " + result.organization_id + "; Case " + result.case_id + "; Task " + result.task_id : "") : "";
  } catch (error) { if (revision === requestGeneration) byId("message").textContent = error.message; }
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
byId("refresh-tabs").onclick = () => run("state");
byId("stop-tab").onclick = () => run("stop-tab").then(()=>run("state"));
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
document.addEventListener("visibilitychange", () => { if (document.hidden) { clearPreview(); byId("ticket").value = ""; byId("navigation-approved").checked = false; } });
setInterval(() => {
  if (!paired || document.hidden || foregroundRequests || heartbeat) return;
  // A background heartbeat must not replace an analyst operation or its result.
  heartbeat = chrome.runtime.sendMessage({operation: "status"}).catch(() => null)
    .finally(() => { heartbeat = null; });
}, 20000);
document.body.dataset.gabrielReady = "true";
run("state");
