"""Server-rendered analyst workbench bound to one operator's live Gabriel session."""
import base64
from hashlib import sha256
from html import escape
import hmac
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import ssl
from contextvars import ContextVar
from threading import RLock
import time
from urllib.parse import parse_qsl,urlsplit
from uuid import uuid4

from gabriel.identity import guardian_ui
from gabriel.identity.browser_gateway import endpoint
from gabriel.identity.analyst_views import audit_history,last_case_capture,operations_overview,report_history,source_health
from gabriel.identity.cases import CaseService,iso
from gabriel.identity.browser_navigation import BrowserNavigationService
from gabriel.identity.workbench_browser import OFFER, WorkbenchBrowser, extension_package
from gabriel.identity.checkpoints import _invalid_number,_unique,read_document,write_document
from gabriel.identity.cli import read_secret
from gabriel.identity.evidence_store import EvidenceError,EvidenceKeys,LocalEvidenceStore,MAX_BYTES
from gabriel.identity.model_budget import ModelBudgetService
from gabriel.identity.service import AccessDenied,AuthenticationDenied,IdentityError,IdentityUnavailable,InvalidIdentityInput,_audit,_digest,connection,identifier

COOKIE='__Host-gabriel_workbench'
STYLE='''
:root{color-scheme:dark;--bg:#0a1019;--surface:#111c2a;--raised:#162333;--line:#2b3c50;--text:#f4f0e8;--muted:#a9bacd;--accent:#e7c88a;--blue:#b7d5fa;--gold:#f3ca87;--radius:16px}
*{box-sizing:border-box}html{scroll-padding-top:24px}body{margin:0;background:radial-gradient(ellipse at 95% 0,#75613d30,transparent 52%),var(--bg);color:var(--text);font:15px/1.65 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:var(--blue);text-underline-offset:4px;overflow-wrap:anywhere}a:hover{color:var(--accent)}button,input,select,textarea{font:inherit}button,a,input,select,textarea{touch-action:manipulation}button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--gold);outline-offset:4px}.skip-link{position:fixed;top:8px;left:12px;transform:translateY(-180%);z-index:100;background:var(--accent);color:#292011;padding:10px 18px;border-radius:8px}.skip-link:focus{transform:none}
.shell{min-height:100vh;display:grid;grid-template-columns:250px minmax(0,1fr)}.sidebar{position:sticky;top:0;height:100vh;overflow-y:auto;border-right:1px solid var(--line);padding:32px 20px;background:#0c1521eF;display:flex;flex-direction:column;gap:30px}.brand{display:flex;align-items:center;gap:12px;color:var(--text);text-decoration:none}.brand-mark{display:grid;place-items:center;width:54px;height:54px;flex-shrink:0;color:var(--accent)}.brand-mark svg{width:100%;height:100%;filter:drop-shadow(0 0 12px #e7c88a20)}.brand-name{display:block;font-size:21px;letter-spacing:2.5px;font-weight:650}.brand small{display:block;color:var(--muted);font-size:10px;letter-spacing:2px;text-transform:uppercase}.nav-label,.eyebrow{color:var(--accent);font-size:11px;font-weight:750;text-transform:uppercase;letter-spacing:2px}.sidebar nav{display:grid;gap:7px;margin-top:12px}.sidebar nav a{display:flex;align-items:center;gap:12px;padding:11px 13px;border:1px solid transparent;border-radius:10px;color:var(--muted);text-decoration:none;font-weight:550}.nav-icon{display:grid;place-items:center;width:24px;font-size:17px;color:var(--accent)}.sidebar nav a:hover{background:var(--raised);color:var(--text)}.sidebar nav a[aria-current=page]{background:#e7c88a12;border-color:#e7c88a45;color:var(--accent)}.team-card{margin-top:auto;background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px}.team-card p{font-size:11px;color:var(--muted);overflow-wrap:anywhere;margin:8px 0}.team-card form{padding:0;border:0;background:none;margin:14px 0 0;box-shadow:none}.team-card button{width:100%;background:transparent;color:#ffd0cf;border-color:#815356;font-size:12px;padding:9px}.team-card button:hover{background:#41252d}
.workspace{min-width:0}.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:20px 38px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)}.workspace-label{letter-spacing:1.3px;text-transform:uppercase;font-size:10px;font-weight:700}.mode-tag{border:1px solid #60765b;color:#d0e0bd;background:#b5d5930b;padding:5px 10px;border-radius:30px;font-size:11px}main{width:100%;max-width:1440px;margin:auto;padding:38px;min-width:0}.page-heading{position:relative;isolation:isolate;overflow:hidden;margin-bottom:30px;padding:30px;border:1px solid #e7c88a30;border-radius:18px;background:radial-gradient(ellipse at 100% 0,#b2935524,transparent 65%),linear-gradient(120deg,#172333,#101a28)}.page-heading:after{content:"";position:absolute;z-index:-1;right:-65px;top:-165px;width:350px;height:350px;border:1px solid #e7c88a1c;border-radius:50%;box-shadow:0 0 0 28px #e7c88a05,0 0 0 58px #e7c88a04;pointer-events:none}h1{font-family:ui-serif,Georgia,"Times New Roman",serif;font-size:clamp(27px,3vw,40px);line-height:1.2;font-weight:650;letter-spacing:-1px;margin:10px 0 12px;overflow-wrap:anywhere}.page-heading p{color:var(--muted);max-width:720px;margin:0}main h2,main small{overflow-wrap:anywhere}h2{font-size:19px;line-height:1.4;letter-spacing:-.3px;margin:34px 0 16px;display:flex;align-items:center;gap:12px}h2:before{content:"";height:18px;width:3px;flex-shrink:0;border-radius:3px;background:var(--accent)}h3{font-size:16px;margin:0 0 14px}p{overflow-wrap:anywhere}small,.muted{color:var(--muted)}.content>p:first-child{color:var(--muted)}.notice{padding:17px 20px;border:1px solid #a2814b66;border-left:3px solid var(--gold);border-radius:0 12px 12px 0;background:#f3ca8708;color:#eed7b5;margin:20px 0}.content>section{padding:24px;background:linear-gradient(145deg,#162333,#101b29);border:1px solid var(--line);border-radius:var(--radius);margin:18px 0}.content>section h2:first-child{margin-top:0}
form{padding:22px;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);margin:20px 0;box-shadow:0 8px 25px #00000015}label{display:block;color:var(--muted);font-size:13px;font-weight:550;margin:0 0 18px;overflow-wrap:anywhere}input:not([type=hidden]):not([type=checkbox]),select,textarea{display:block;width:100%;max-width:660px;margin-top:8px;padding:12px 14px;border:1px solid #42566d;border-radius:9px;background:#0a1421;color:var(--text);min-height:46px}input[type=checkbox]{accent-color:var(--accent);width:18px;height:18px;vertical-align:middle;margin-right:9px}select{white-space:normal}textarea{resize:vertical;min-height:110px}button{padding:11px 19px;border:1px solid #e7c88a;border-radius:9px;background:linear-gradient(135deg,#f5dfb1,#d2af6c);color:#292011;font-weight:700;cursor:pointer;min-height:44px;max-width:100%;white-space:normal}button:hover{background:#fff0d1;box-shadow:0 3px 18px #e7c88a20}button:disabled{opacity:.55;cursor:not-allowed}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:22px;background:#080f19;border:1px solid var(--line);border-radius:12px;font:13px/1.8 ui-monospace,SFMono-Regular,Consolas,monospace}code{overflow-wrap:anywhere;font-size:.9em}.table-scroll{overflow-x:auto;max-width:100%;border:1px solid var(--line);border-radius:var(--radius);margin:20px 0;background:var(--surface)}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{text-align:left;padding:16px 18px;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid var(--line)}th{background:#1b2a3b;color:#c1d2e5;font-size:11px;letter-spacing:1px;text-transform:uppercase;font-weight:700}td{font-size:13px}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#e7c88a05}td a{font-weight:550}caption{text-align:left;padding:16px}.empty-state{padding:48px 25px;text-align:center;border:1px dashed #496176;border-radius:var(--radius);background:linear-gradient(145deg,#132331,#101a28)}.empty-state h2{display:block;margin:10px 0}.empty-state h2:before{display:none}.empty-state p{color:var(--muted);max-width:450px;margin:12px auto}.empty-mark{display:inline-grid;place-items:center;font-size:25px;color:var(--accent);width:58px;height:58px;background:#e7c88a12;border:1px solid #e7c88a50;border-radius:16px}.case-state{padding:15px 18px;border:1px solid var(--line);border-radius:10px;background:var(--surface);color:var(--muted)}.case-links{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,230px),1fr));gap:12px;margin:20px 0 26px}.case-links a{display:flex;flex-direction:column;gap:5px;min-height:88px;padding:15px 17px;border:1px solid var(--line);border-radius:12px;background:linear-gradient(145deg,#162333,#101b29);color:var(--text);text-decoration:none}.case-links a:hover,.case-links a:focus-visible{border-color:var(--accent);outline-color:var(--accent)}.case-links strong{font-size:14px;color:var(--accent)}.case-links span{font-size:12px;color:var(--muted);line-height:1.5}.start-here{padding:24px;background:linear-gradient(145deg,#162333,#101b29);border:1px solid var(--line);border-radius:var(--radius);margin:20px 0}.start-here h2{margin:0 0 8px}.start-here ol{padding-left:22px;color:var(--muted)}.start-here li{padding:4px 0}.start-actions{display:flex;flex-wrap:wrap;gap:12px;margin-top:18px}.start-actions a{display:inline-block;padding:10px 15px;border:1px solid var(--line);border-radius:9px;text-decoration:none}.start-actions .primary{background:var(--gold);color:#241d10;border-color:var(--gold);font-weight:700}.session-help{max-width:620px;margin:24px auto;padding:25px;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(145deg,#162333,#101b29)}.session-help code{overflow-wrap:anywhere}.footer{padding:25px 0;color:var(--muted);font-size:11px;letter-spacing:.3px;border-top:1px solid var(--line);margin-top:38px}.auth-shell .sidebar{height:auto;position:relative;overflow:hidden;background:radial-gradient(ellipse at 50% 35%,#a4874520,transparent 65%),#0c1521}.guardian-art{margin:auto 0;color:var(--accent);text-align:center}.guardian-art svg{width:100%;max-width:200px;opacity:.75}.guardian-art p{font-size:10px;letter-spacing:3px;text-transform:uppercase;color:var(--muted);line-height:2.4}.auth-shell .workspace{display:flex;flex-direction:column;justify-content:center}.auth-shell main{max-width:850px}.auth-shell .topbar{display:none}
@media(min-width:1500px){main{padding:48px 58px}.topbar{padding-left:58px;padding-right:58px}}
@media(max-width:900px){.shell{grid-template-columns:210px minmax(0,1fr)}.sidebar{padding:26px 14px}.topbar{padding:18px 24px}main{padding:28px 24px}.brand-name{font-size:18px}}
@media(max-width:640px){.shell{display:block}.sidebar{position:relative;height:auto;gap:18px;padding:20px;border-right:0;border-bottom:1px solid var(--line)}.sidebar nav{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}.sidebar nav a{padding:10px;font-size:12px}.nav-label{display:none}.team-card{margin-top:0;padding:12px}.team-card p{margin:4px 0}.team-card form{margin-top:10px}.team-card button{width:auto}.topbar{padding:15px 20px;flex-wrap:wrap}main{padding:26px 20px}.page-heading{margin-bottom:22px}th,td{padding:12px 9px;font-size:12px}th{font-size:10px;letter-spacing:.3px}.table-scroll table{min-width:420px}form,.content>section{padding:18px}h1{letter-spacing:-.6px}.auth-shell .sidebar{padding:24px 20px}.guardian-art{display:none}.auth-shell main{padding-top:38px}.mode-tag{font-size:10px}}
@media(prefers-reduced-motion:no-preference){a,button{transition:background .15s,color .15s,box-shadow .15s}}
@media(forced-colors:active){.brand-mark{clip-path:none;border:2px solid ButtonText}.nav-icon,.eyebrow{color:LinkText}button{border:2px solid ButtonText}.sidebar nav a[aria-current=page]{border:2px solid Highlight}}
@media print{body{background:white;color:black}.sidebar,.topbar,.skip-link,form{display:none}.shell{display:block}main{padding:0;max-width:none}.page-heading,.table-scroll,th,td,pre,.content>section{background:white;color:black;box-shadow:none;border-color:#999}a{color:black}.footer{color:#444}}
'''
WORKBENCH_STYLE = STYLE + guardian_ui.STYLE
STYLE_HASH=base64.b64encode(sha256(WORKBENCH_STYLE.encode()).digest()).decode()
CLAIM_SCRIPT="const field=document.querySelector('input[name=ticket]'),status=document.getElementById('paste-status');async function pasteTicket(){try{const value=await navigator.clipboard.readText();if(/^gwt1_[A-Za-z0-9_-]{43}$/.test(value)){field.value=value;field.focus();status.textContent='Ticket ready. Select Connect.';return true;}status.textContent=value?'Clipboard does not contain a Gabriel ticket.':'Clipboard is empty.';}catch{return false;}}document.getElementById('paste-ticket').addEventListener('click',async()=>{if(!await pasteTicket())status.textContent='Clipboard access was blocked. Paste the ticket into the field manually.';});pasteTicket().then(ok=>{if(!ok)status.textContent='If the field stays empty, select Paste ticket.';});"
CLAIM_SCRIPT_HASH=base64.b64encode(sha256(CLAIM_SCRIPT.encode()).digest()).decode()
ALERT_SCRIPT=r"""
(() => {
  const box = document.getElementById('local-alerts');
  if (!box) return;
  const status = box.querySelector('[role=status]');
  const toggle = box.querySelector('button');
  let paused = false, current, timer;
  async function refresh() {
    clearTimeout(timer);
    if (current) current.abort();
    if (paused || document.hidden) return;
    const request = current = new AbortController();
    const timeout = setTimeout(() => request.abort(), 8000);
    try {
      const response = await fetch('/operations/notifications', {
        cache:'no-store', mode:'same-origin', redirect:'error', signal:request.signal,
        headers:{'X-Gabriel-View':box.dataset.view}
      });
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (current !== request || request.signal.aborted) return;
      const changed = box.dataset.revision && box.dataset.revision !== data.revision;
      status.textContent = data.count + ' local reminders · ' + data.escalated + ' escalated to owners and admins.' +
        (data.incomplete ? ' Partial results. Check the source records.' : '') +
        (changed ? ' The list changed. Open the current queue before deciding.' : '');
      if (!box.dataset.revision) box.dataset.revision = data.revision;
    } catch {
      if (current === request) status.textContent = 'Reminders unavailable. Check access and refresh before deciding.';
    } finally {
      clearTimeout(timeout);
      if (current === request && !paused && !document.hidden) timer = setTimeout(refresh, 30000);
    }
  }
  function update() {
    if (current) current.abort();
    current = null;
    status.textContent = paused ? 'Reminders paused. The list may be stale.' : 'Checking local reminders…';
    refresh();
  }
  toggle.addEventListener('click', () => {
    paused = !paused;
    toggle.textContent = paused ? 'Resume reminders' : 'Pause reminders';
    update();
  });
  document.addEventListener('visibilitychange', update);
  window.addEventListener('pageshow', event => { if (event.persisted) update(); });
  refresh();
})();
"""
ALERT_SCRIPT_HASH=base64.b64encode(sha256(ALERT_SCRIPT.encode()).digest()).decode()

ACTIVITY_SCRIPT=r"""
const toggle = document.getElementById('live-updates');
const status = document.getElementById('live-updates-status');
const checked = document.getElementById('live-updates-checked');
const results = document.getElementById('live-updates-results');
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const evidenceBase = location.pathname.replace(/\/gabriel\/activity(?:\/.*)?$/, '/evidence/');
let enabled = false;
let timer;
let request;
function updateText(element, value) {
    if (element && typeof value === 'string' && element.textContent !== value) element.textContent = value;
}
async function readStatus() {
    if (!enabled || document.hidden || request) return;
    const controller = new AbortController();
    request = controller;
    const timeout = setTimeout(() => controller.abort(), 4500);
    try {
        const response = await fetch(location.pathname + '/status', {
            signal: controller.signal, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            headers: {'Accept': 'application/json'}
        });
        if (!response.ok || !response.headers.get('Content-Type')?.startsWith('application/json')) throw Error();
        const snapshot = await response.json();
        if (!enabled || document.hidden || controller.signal.aborted) return;
        // Check the whole snapshot before replacing any previously verified state.
        if (!Array.isArray(snapshot.runs) || snapshot.runs.length > 32 ||
            !Number.isFinite(Date.parse(snapshot.checked_at)) ||
            new Set(snapshot.runs.map(run => run.id)).size !== snapshot.runs.length) throw Error();
        for (const run of snapshot.runs) {
            if (!uuid.test(run.id) || typeof run.state !== 'string' ||
                typeof run.updated_at !== 'string' || !run.specialists ||
                (run.report_evidence_id !== null && !uuid.test(run.report_evidence_id))) throw Error();
            const card = document.getElementById('run-' + run.id);
            if (!card) continue;
            for (const cell of card.querySelectorAll('[data-specialist]')) {
                if (typeof run.specialists[cell.dataset.specialist] !== 'string') throw Error();
            }
        }
        let changedRuns = 0;
        let changedList = snapshot.runs.length !== results.querySelectorAll('[data-run]').length;
        for (const run of snapshot.runs) {

            const card = document.getElementById('run-' + run.id);
            if (!card) { changedList = true; continue; }
            let changed = card.querySelector('[data-run-state]').textContent !== run.state;
            updateText(card.querySelector('[data-run-state]'), run.state);
            updateText(card.querySelector('[data-run-time]'), run.updated_at);
            for (const cell of card.querySelectorAll('[data-specialist]')) {
                if (cell.textContent !== run.specialists[cell.dataset.specialist]) changed = true;
                updateText(cell, run.specialists[cell.dataset.specialist]);
            }
            const link = card.querySelector('[data-saved-report]');
            if (link && uuid.test(run.report_evidence_id)) {
                const href = evidenceBase + run.report_evidence_id;
                if (link.getAttribute('href') !== href) link.setAttribute('href', href);
                if (link.closest('p').hidden) changed = true;
                link.closest('p').hidden = false;
            } else if (link && !link.closest('p').hidden) {
                link.removeAttribute('href');
                link.closest('p').hidden = true;
                changed = true;
            }
            if (changed) changedRuns++;
        }
        if (changedList) updateText(status, 'Activity list changed. Refresh activity to see the current runs.');
        else if (changedRuns) updateText(status, 'Run updates: ' + changedRuns + ' at ' +
            new Date(snapshot.checked_at).toLocaleTimeString() + '.');
        updateText(checked, 'Last checked: ' + new Date(snapshot.checked_at).toLocaleTimeString() +
            (changedList ? '. Refresh the page to load new or removed runs.' : '.'));
    } catch (error) {
        if (!enabled || document.hidden || request !== controller) return;
        setEnabled(false, 'Could not verify new status. Last saved results are still shown. Refresh or restart live updates.');
    } finally {
        clearTimeout(timeout);
        if (request === controller) request = undefined;
    }
}
function setEnabled(value, message) {
    enabled = value;
    toggle.setAttribute('aria-pressed', String(value));
    updateText(status, message);
    clearInterval(timer);
    if (enabled) {
        timer = setInterval(readStatus, 3000);
        readStatus();
    } else if (request) {
        request.abort();
        request = undefined;
    }
}
toggle.hidden = false;
toggle.addEventListener('click', () => setEnabled(!enabled, enabled ? 'Live updates paused.' : 'Live updates on for this tab.'));
document.addEventListener('visibilitychange', () => {
    if (document.hidden && request) {
        request.abort();
        request = undefined;
    } else if (!document.hidden) readStatus();
});
"""
ACTIVITY_SCRIPT_HASH=base64.b64encode(sha256(ACTIVITY_SCRIPT.encode()).digest()).decode()
ACTIVE_RUN_STATES=frozenset({'queued','planning','delegating','reporting'})

ID=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'


def ticket_hash(ticket):
    if not isinstance(ticket,str) or not re.fullmatch(r'gwt1_[A-Za-z0-9_-]{43}',ticket):
        raise AccessDenied('workbench_ticket_denied')
    return sha256(('gabriel-workbench-v1|'+ticket).encode()).hexdigest()


def prepare_workbench(service,token,target,directory):
    target=endpoint(target)
    directory=Path(directory)
    if not directory.is_absolute() or '..' in directory.parts:
        raise ValueError('absolute_private_directory_required')
    with connection(service._dsn) as conn:
        p=service._principal(conn,token,lock=True)
        _audit(conn,'workbench.prepared',p)
    directory.mkdir(mode=0o700)
    ticket='gwt1_'+secrets.token_urlsafe(32)
    write_document(directory/'human.json',{'token':token})
    write_document(directory/'claim.json',{'ticket':ticket})
    write_document(directory/'workbench.json',dict(schema_version=1,purpose='gabriel-workbench-v1',endpoint=target,ticket_digest=ticket_hash(ticket)))
    return dict(configuration_written=True,endpoint=target,claim_file=str(directory/'claim.json'))


def e(value): return escape(str(value),quote=True)


def recovery_guidance(path,*,access_denied=False,method='GET'):
    if path=='/cases' and method=='POST' and not access_denied:
        return ('<section class="session-help"><h2>Case creation result needs checking</h2>'
                '<p>Gabriel could not confirm the result of case creation. Check Investigations for a recently created case before submitting again; a missing response does not prove that no case was saved. If the result is still unclear, ask an owner before retrying to avoid creating a duplicate.</p>'
                '<p><a href="/cases">Review investigations</a> · <a href="/cases/new">Open a new case form</a></p></section>')
    if access_denied and path=='/operations':
        return ('<section class="session-help"><h2>Operations access was not confirmed</h2>'
                '<p>This does not mean the queue is empty or current. Check that you are signed in to the expected Gabriel organization and ask an owner to verify your role.</p>'
                '<p><a href="/operations">Reload the operations overview</a></p></section>')
    if access_denied and path=='/operations/entity-candidates':
        return ('<section class="session-help"><h2>Evidence candidate scan access was not confirmed</h2>'
                '<p>This is not a no-match result. The bounded scan is available to owners and administrators; ask one to confirm your organization and role, then inspect the scan and its source receipts.</p>'
                '<p><a href="/operations/entity-candidates">Reload the candidate scan</a> · <a href="/operations">Return to operations</a> · <a href="/audit">Review audit activity</a></p></section>')
    if access_denied and (path=='/environment' or re.fullmatch(r'/cases/('+ID+r')/environment(?:/.*)?',path)):
        match=re.fullmatch(r'/cases/('+ID+r')/environment(?:/.*)?',path)
        link='/cases/'+e(match.group(1))+'/environment' if match else '/environment'
        return ('<section class="session-help"><h2>Environment access was not confirmed</h2>'
                '<p>This does not mean source coverage is empty or controls are missing. Ask an owner to verify your organization role and case access; reported values remain unverified.</p>'
                '<p><a href="'+link+'">Reload the environment profile</a></p></section>')
    if access_denied and path=='/escalations/routine-batch':
        return ('<section class="session-help"><h2>Routine review batch access was not confirmed</h2>'
                '<p>Gabriel could not confirm this acknowledgment batch. Check your organization role and assigned reviews, then inspect the escalation list before trying again.</p>'
                '<p><a href="/escalations">Review finding escalations</a></p></section>')
    if access_denied and re.fullmatch(r'/escalations(?:/'+ID+r'(?:/.*)?)?',path):
        return ('<section class="session-help"><h2>Finding review access was not confirmed</h2>'
                '<p>Gabriel cannot confirm the escalation state from this response. Ask an owner to verify reviewer access, then reload the list and inspect the saved decision before retrying.</p>'
                '<p><a href="/escalations">Reload finding escalations</a></p></section>')
    if access_denied and path in {'/oidc/members','/oidc/members/link','/oidc/members/unlink'}:
        return ('<section class="session-help"><h2>Organization sign-in mapping access was not confirmed</h2>'
                '<p>Only an owner or administrator can manage provider links. Ask an owner to verify your Gabriel organization role and inspect the saved member mapping before retrying.</p>'
                '<p><a href="/oidc/members">Review organization sign-in links</a> · <a href="/audit">Review audit activity</a></p></section>')
    model_review_match=re.fullmatch(r'/cases/('+ID+r')/model-answers/('+ID+r')',path)
    if model_review_match:
        model_case,model_answer=model_review_match.groups()
        case_chat='/cases/'+e(model_case)+'/gabriel'
        answer_page='/cases/'+e(model_case)+'/model-answers/'+e(model_answer)
        if access_denied:
            return ('<section class="session-help"><h2>Model answer review access was not confirmed</h2>'
                    '<p>This does not prove that the answer or its review is missing. Check that you are signed in to the expected organization and ask an owner to verify your case access.</p>'
                    '<p><a href="'+case_chat+'">Return to case activity</a></p></section>')
        return ('<section class="session-help"><h2>Model answer review status needs checking</h2>'
                '<p>Gabriel could not confirm that the review page or submission completed. Retry with the same form to receive its saved revision. If you open a fresh form, inspect the review history first because a new request records a new append-only revision.</p>'
                '<p><a href="'+answer_page+'">Check answer and review history</a> · <a href="'+case_chat+'">Return to case activity</a></p></section>')
    if access_denied and path=='/reviews/model-evaluation-follow-ups':
        return ('<section class="session-help"><h2>Model follow-up queue access was not confirmed</h2>'
                '<p>This does not mean the queue is empty or that a follow-up is missing. Check that you are signed in to the expected organization. An owner/admin can import and reassign items; only the assigned eligible reviewer can record a decision.</p>'
                '<p><a href="/reviews/model-evaluation-follow-ups">Reload offline evaluation follow-ups</a> · <a href="/audit">Review audit activity</a></p></section>')
    if path=='/reviews/model-evaluation-follow-ups':
        return ('<section class="session-help"><h2>Model follow-up status needs checking</h2>'
                '<p>Gabriel could not confirm the queue or submission result. Reload the queue and check the saved assignment, decision and audit activity. Retrying the same import row is idempotent; the same rendered review or reassignment form uses its request key. Check the saved state before opening a fresh form or changing the mapping.</p>'
                '<p><a href="/reviews/model-evaluation-follow-ups">Reload offline evaluation follow-ups</a> · <a href="/audit">Review audit activity</a></p></section>')
    if access_denied and path in {'/sources','/console-compatibility'}:
        return ('<section class="session-help"><h2>Browser health access was not confirmed</h2>'
                '<p>This does not confirm that a browser is disconnected, healthy, or covering the expected source. Ask an owner to verify your organization access, then reload the connection status and last confirmed capture.</p>'
                '<p><a href="/sources">Reload browser health</a> · <a href="/console-compatibility">Review console compatibility</a> · <a href="/audit">Review audit activity</a></p></section>')
    if access_denied and path=='/console-compatibility/query-plan':
        return ('<section class="session-help"><h2>Query preview was not confirmed</h2>'
                '<p>No request was sent to a console. Reload the compatibility page and submit the bounded preview form again; the production adapter remains disabled.</p>'
                '<p><a href="/console-compatibility">Return to console compatibility</a> · <a href="/audit">Review audit activity</a></p></section>')
    if access_denied and path=='/hunt-playbooks':
        return ('<section class="session-help"><h2>Hunt playbook review access was not confirmed</h2>'
                '<p>This does not mean the playbook registry or review history is empty. An owner or administrator records approval for an exact playbook version; a different member must run it. Ask an owner to verify your organization role before retrying.</p>'
                '<p><a href="/hunt-playbooks">Reload playbook reviews</a> · <a href="/audit">Review audit activity</a></p></section>')
    hunt_access_match=re.fullmatch(r'/cases/('+ID+r')/attack-reviews(?:/'+ID+r')?',path)
    if access_denied and hunt_access_match:
        case_id=hunt_access_match.group(1)
        return ('<section class="session-help"><h2>Case hunt review access was not confirmed</h2>'
                '<p>This does not mean no hunt ran or its saved review is missing. Confirm access to this case, then inspect the local hunt record and audit activity. The run uses the approved exact playbook version and supplied case snapshot only.</p>'
                '<p><a href="/cases/'+e(case_id)+'/attack-reviews">Reload this case’s hunt reviews</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a> · <a href="/audit">Review audit activity</a></p></section>')
    if access_denied and re.fullmatch(r'/cases/('+ID+r')/(?:agents|hermes|gabriel)(?:/.*)?',path):
        return recovery_guidance(path,method=method,access_denied=False)
    if access_denied:
        return ('<section class="session-help"><h2>Access was not confirmed</h2>'
                '<p>Check that you are signed in to the expected Gabriel organization and ask an owner to verify the member role and current case access.</p>'
                '<p>Reload the page after access is confirmed. Do not infer that a record is absent from an access-denied response.</p></section>')
    if path=='/operations/entity-candidates':
        return ('<section class="session-help"><h2>Evidence candidate scan unavailable</h2>'
                '<p>Gabriel could not verify the bounded recent scan. This is not a no-match result. When the scan loads, repeated supplied entity keys are unverified leads only; they do not establish identity or causality.</p>'
                '<p><a href="/operations/entity-candidates">Reload the candidate scan</a> · <a href="/operations">Return to operations</a></p></section>')
    if path=='/operations':
        return ('<section class="session-help"><h2>Operations overview unavailable</h2>'
                '<p>Gabriel could not load the current operations records. This is an unavailable view, not an empty queue; saved priorities and escalation status are not current until the page loads successfully. Opening the read-only overview does not change case state.</p>'
                '<p>Check that Gabriel and its local database are running, then reload the operations overview.</p>'
                '<p><a href="/operations">Reload operations</a></p></section>')
    if path=='/environment' or re.fullmatch(r'/cases/('+ID+r')/environment(?:/.*)?',path):
        case_match=re.fullmatch(r'/cases/('+ID+r')/environment(?:/.*)?',path)
        case_link=('/cases/'+e(case_match.group(1))+'/environment') if case_match else '/environment'
        return ('<section class="session-help"><h2>Environment profile unavailable</h2>'
                '<p>Gabriel could not load the saved source and control records. This is not a finding that coverage is empty or that controls are missing; the current records could not be confirmed.</p>'
                '<p>Check the Gabriel service and database, then reload the profile. Reported values remain unverified after it loads.</p>'
                '<p><a href="'+case_link+'">Reload environment profile</a></p></section>')
    if path=='/escalations/routine-batch':
        return ('<section class="session-help"><h2>Routine review batch result needs checking</h2>'
                '<p>Gabriel could not confirm the batch response. The batch is atomic: either every selected decision was saved or none were. Review the escalation list and each selected decision before retrying; do not assume a missing response means nothing was saved.</p>'
                '<p><a href="/escalations">Review finding escalations</a></p></section>')
    if re.fullmatch(r'/escalations(?:/'+ID+r'(?:/.*)?)?',path):
        return ('<section class="session-help"><h2>Finding review state unavailable</h2>'
                '<p>Gabriel could not confirm the current escalation state. A review action may have been saved before the response failed. Reload the escalation list and inspect the request before submitting again; do not assume it is still pending or already decided.</p>'
                '<p>Check the Gabriel service and local database if the page remains unavailable.</p>'
                '<p><a href="/escalations">Reload finding escalations</a></p></section>')
    match=re.fullmatch(r'/cases/('+ID+r')/(connect-tab|agents|hermes|gabriel|tools)(?:/.*)?',path)
    if match:
        case_id,section=match.groups()
        if section=='connect-tab':
            return ('<section class="session-help"><h2>Recover this browser connection</h2>'
                    '<p>Confirm the selected tab is still open and the account, page and source scope are correct. Stop a stale connection before generating a fresh code; never reuse a code after navigation, tab closure or lost permission.</p>'
                    '<p>Inspect the last confirmed capture before sharing again. A missing receipt does not prove capture failed.</p>'
                    '<p><a href="/cases/'+e(case_id)+'/connect-tab">Review this case connection</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
        if section in {'agents','hermes','gabriel'}:
            return ('<section class="session-help"><h2>Check the saved specialist run</h2>'
                    '<p>Open Live activity and inspect the run state, linked evidence and saved answers before resubmitting; do not retry until you have checked them. AI answers are assessments for human review; a missing display does not prove the run or provider call failed.</p>'
                    '<p><a href="/cases/'+e(case_id)+'/gabriel/activity">Open this case’s Live activity</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
        if section=='tools':
            return ('<section class="session-help"><h2>Check the saved tool report</h2>'
                    '<p>Review the local report and its source evidence before running the tool again. Confirm its coverage and limits; these local assessments do not call a model or a security console.</p>'
                    '<p><a href="/cases/'+e(case_id)+'/agents">Review specialists and tools</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
        return ('<section class="session-help"><h2>Check this case before retrying</h2>'
                '<p>Open Live activity and inspect the run state and recorded receipts before resubmitting. If dispatch was claimed or the outcome is unclear, do not retry; check the provider record and ask an owner or administrator to reconcile the reservation.</p>'
                '<p><a href="/cases/'+e(case_id)+'/gabriel/activity">Open this case’s Live activity</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    hunt_match=re.fullmatch(r'/cases/('+ID+r')/attack-reviews(?:/'+ID+r')?',path)
    if hunt_match:
        case_id=hunt_match.group(1)
        return ('<section class="session-help"><h2>Check this local hunt request</h2>'
                '<p>Use a source-event snapshot with every source type required by the selected playbook. If the snapshot declares a required source missing, Gabriel stops before analysis. The local run is capped at 256 events and 32 source records and makes no provider call, so it has no paid-model budget; larger inputs are rejected.</p>'
                '<p>An owner or administrator must approve the exact playbook manifest, and a different member must run it. Open the case’s hunt review page and check the saved approval before retrying.</p>'
                '<p><a href="/cases/'+e(case_id)+'/attack-reviews">Review this case’s local hunts</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    if path=='/hunt-playbooks':
        return ('<section class="session-help"><h2>Check the hunt playbook review</h2>'
                '<p>Only owners and administrators can record a decision. Check the current playbook version and the reason in the review history; the approval is bound to that exact manifest.</p>'
                '<p><a href="/cases">Return to investigations</a></p></section>')
    detection_match=re.fullmatch(r'/cases/('+ID+r')/detection-proposals(?:/'+ID+r')?',path)
    if detection_match:
        case_id=detection_match.group(1)
        return ('<section class="session-help"><h2>Check this case’s detection proposal</h2>'
                '<p>Open the proposal list and inspect the saved state before retrying. A decision only records planning review; it does not validate or deploy the rule.</p>'
                '<p><a href="/cases/'+e(case_id)+'/detection-proposals">Review detection proposals</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    draft_match=re.fullmatch(r'/cases/('+ID+r')/search-drafts(?:/'+ID+r')?',path)
    if draft_match:
        case_id=draft_match.group(1)
        return ('<section class="session-help"><h2>Check this case’s saved drafts</h2>'
                '<p>Return to Search drafts and inspect the saved list before retrying. If the save may have completed, reuse its original request ID; Gabriel will return the same draft or report a conflict. Search drafts remain encrypted local notes and are never sent to a console or executed.</p>'
                '<p><a href="/cases/'+e(case_id)+'/search-drafts">Review saved search drafts</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    response_match=re.fullmatch(r'/cases/('+ID+r')/responses(?:/'+ID+r')?',path)
    if response_match:
        case_id=response_match.group(1)
        return ('<section class="session-help"><h2>Check this case’s response proposals</h2>'
                '<p>Review the saved proposal and its decision before submitting again. Reuse the original request ID if you need to retry a submission. Accepting a proposal records planning review only; it does not send or execute an external action.</p>'
                '<p><a href="/cases/'+e(case_id)+'/responses">Review response proposals</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    environment_match=re.fullmatch(r'/cases/('+ID+r')/environment(?:/.*)?',path)
    if environment_match:
        case_id=environment_match.group(1)
        return ('<section class="session-help"><h2>Review this case’s environment record</h2>'
                '<p>Open the Environment and control profile to check which facts are known, which sources are stale, and where coverage is missing. An unknown or stale value does not mean the control is present or effective.</p>'
                '<p><a href="/cases/'+e(case_id)+'/environment">Review the environment profile</a> · <a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    scoped=re.fullmatch(r'/cases/('+ID+r')/([a-z-]+)(?:/.*)?',path)
    if scoped:
        case_id,section=scoped.groups()
        guidance={
            'coordinator':('Check the saved investigation plan',
                'Review completed steps and receipts before resuming. If the evidence set changed, create a new plan; if a step’s outcome is unclear, inspect its record before running it again.',
                'coordinator'),
            'agents':('Check the saved specialist run',
                'Open Live activity and inspect the run state, linked evidence and saved answers before resubmitting. AI answers are assessments for human review; a missing display does not prove the run or provider call failed.',
                'gabriel/activity'),
            'specialists':('Review specialist coverage',
                'Check which role and evidence were included, and read the saved assessment limits before drawing a conclusion. A missing result is not a clean finding.',
                'specialists'),
            'attack-reviews':('Review the saved attack assessment',
                'Check its linked source evidence, coverage and unknowns before retrying. A review records local analysis and does not prove activity occurred or did not occur.',
                'attack-reviews'),
            'tools':('Check the saved tool report',
                'Review the local report and its source evidence before running the tool again. Confirm its coverage and limits; these local assessments do not call a model or a security console.',
                'agents'),
            'memory':('Review memory and its audit record',
                'Check the current memory state and review history before proposing, forgetting or resetting information again. If a change’s result is unclear, inspect the audit record first.',
                'memory'),
            'governance':('Review the case governance record',
                'Check the current retention policy, legal holds and recorded disposition before repeating a governance change. Do not infer that a deletion or hold took effect from a missing receipt.',
                'governance'),
            'triage':('Review the recorded triage',
                'Check the current judgment, evidence and escalation record before submitting another triage decision. Triage records a review; it does not execute a response.',
                'triage'),
            'evidence':('Check the evidence record and custody',
                'Review the evidence inventory and custody history before requesting content or capturing it again. Access to evidence content depends on your role; a denied request does not mean the record is absent.',
                'evidence-inventory'),
            'evidence-inventory':('Review the evidence inventory',
                'Check the saved record, status and custody details before retrying a capture or content request. Confirm browser capture receipts first so you do not create duplicate evidence.',
                'evidence-inventory'),
            'report':('Check report history before retrying',
                'Review report history and any saved report evidence before generating or exporting again. Confirm the report scope and any omitted records before sharing it.',
                'report-history'),
            'report-history':('Review report history',
                'Check whether the report was already generated and inspect its saved evidence before retrying. Confirm its scope and omitted-record details before sharing.',
                'report-history'),
            'sanitized-report':('Review the sanitized report',
                'Check report history, scope and omitted-record details before creating another export. A sanitized report is still sensitive case material and should be shared only with an authorized recipient.',
                'report-history'),
            'case-associations':('Review case association provenance',
                'Check both evidence records, their provenance and the review decision before changing an association. A stored link is a lead, not proof that the cases share a cause.',
                'case-associations'),
            'compare-evidence':('Review evidence comparison inputs',
                'Confirm the case and evidence records being compared, then inspect source and custody details. Similarity or a stored provenance link does not prove common cause.',
                'compare-evidence'),
            'compare-indicators':('Review indicator comparison inputs',
                'Confirm the cases, source records and comparison limits before drawing a conclusion. Matching reported indicators are not independently verified activity.',
                'compare-indicators'),
            'relationships':('Review the provenance graph',
                'Inspect the source records behind each link and note missing coverage. Graph links record provenance; they do not establish attack relationships or causation.',
                'graph'),
            'graph':('Review the provenance graph',
                'Inspect the source records behind each link and note missing coverage. Graph links record provenance; they do not establish attack relationships or causation.',
                'graph'),
        }
        if section in guidance:
            title,message,link=guidance[section]
            return ('<section class="session-help"><h2>'+e(title)+'</h2><p>'+e(message)+'</p>'
                    '<p><a href="/cases/'+e(case_id)+'/'+e(link)+'">Review this case record</a> · '
                    '<a href="/cases/'+e(case_id)+'">Return to the case</a></p></section>')
    if path in {'/sources','/console-compatibility'}:
        return ('<section class="session-help"><h2>Check source health and coverage</h2>'
                '<p>Review the last heartbeat, capture receipts, scheduled permission, expiry and selected case. A recent heartbeat does not prove current page visibility, complete coverage or uninterrupted monitoring. If the tab or page changed, stop the old connection and create a fresh case-scoped connection; do not broaden browser permissions to clear a warning.</p>'
                '<p><a href="/sources">Review browser health</a> · <a href="/console-compatibility">Review console compatibility</a></p></section>')
    if path in {'/oidc/members','/oidc/members/link','/oidc/members/unlink'}:
        return ('<section class="session-help"><h2>Check the organization sign-in link</h2>'
                '<p>Review the current mapping and audit record before retrying. A provider link uses the exact issuer and subject for an existing Gabriel member; email and provider display name are not identity keys. Removing a link revokes that member’s active sessions.</p>'
                '<p>If the result is unclear, verify the active member and exact subject with the identity-provider owner, then inspect the saved mapping.</p>'
                '<p><a href="/oidc/members">Review organization sign-in links</a> · <a href="/audit">Review audit activity</a></p></section>')
    if path in {'/oidc/start','/oidc/callback'}:
        return ('<section class="session-help"><h2>Check organization sign-in</h2>'
                '<p>Return to sign in and start a fresh organization login. If it still fails, ask the installation owner to check the configured callback, MFA policy and the member’s linked issuer and subject. In OIDC-only mode, local passwords do not sign in to the workbench. Gabriel does not reveal identity-provider claims in an error page; do not reuse an expired callback or paste its code into support.</p>'
                '<p><a href="/login">Return to sign in</a> · <a href="/audit">Review local audit activity</a></p></section>')
    if path=='/login':
        return ('<section class="session-help"><h2>Check your local sign-in details</h2>'
                '<p>Confirm the organization ID and username with the installation owner. If the account is disabled or the password was reset, ask an owner or administrator to check Team members. Gabriel does not reveal which sign-in detail was incorrect.</p>'
                '<p><a href="/login">Return to local sign in</a></p></section>')
    if path=='/members' or re.fullmatch(r'/members/'+ID+r'/(?:access|password)',path):
        return ('<section class="session-help"><h2>Check the team member record</h2>'
                '<p>Review the account, role and current status before repeating an access change or password reset. A completed reset revokes that member’s old sessions; the member must sign in again with the new password.</p>'
                '<p><a href="/members">Review Team members</a></p></section>')
    if path=='/disconnect':
        return ('<section class="session-help"><h2>Check this session</h2>'
                '<p>Disconnect ends only your local workbench session. Sign in again if you still need access; other team members’ sessions are independent and your saved case records remain available.</p>'
                '<p><a href="/login">Sign in to Gabriel</a></p></section>')
    if path in {'/providers','/providers/save','/personal-providers','/personal-providers/save'}:
        return ('<section class="session-help"><h2>Check provider-key status</h2>'
                '<p>Review the provider page and readiness status before saving a key again. A saved key does not mean inference is enabled, and Gabriel never displays the secret after storage. Do not paste a key into a support request.</p>'
                '<p><a href="/personal-providers">Review your provider settings</a></p></section>')
    if re.fullmatch(r'/mcp(?:/.*)?',path):
        return ('<section class="session-help"><h2>Check the MCP connection record</h2>'
                '<p>Review the connection status and audit activity before registering, refreshing or revoking it again. Use only the least access needed and treat a missing confirmation as an unknown result until the record is checked.</p>'
                '<p><a href="/mcp">Review MCP connections</a> · <a href="/audit">Review audit activity</a></p></section>')
    if path=='/operations/organization-report':
        return ('<section class="session-help"><h2>Organization report unavailable</h2>'
                '<p>Only an owner or administrator can generate this report. Check your role and reload Operations before choosing the reporting window again. A missing download does not confirm that no audit entry was saved.</p>'
                '<p><a href="/operations">Return to operations</a></p></section>')
    if path in {'/operations','/reviews','/audit','/triage'} or path.startswith('/reviews/'):
        return ('<section class="session-help"><h2>Check the saved operations record</h2>'
                '<p>Review the current assignment, decision and audit entry before repeating a review or escalation. If the status is unclear, inspect the case record and ask an owner before trying again.</p>'
                '<p><a href="/operations">Review operations</a> · <a href="/audit">Review audit activity</a></p></section>')
    return ('<section class="session-help"><h2>Check access and status before retrying</h2>'
            '<p>Return to your case list, confirm the case is assigned to your account, and inspect its saved evidence or run activity. If the outcome of a change is unclear, ask an owner or administrator before submitting it again.</p>'
            '<p><a href="/cases">Return to cases</a> · <a href="/operations">Review the operations overview</a></p></section>')


def provider_readiness(rows, choices, *, personal=False):
    from gabriel.identity import model_routes

    readings = {row['provider']: row for row in rows}
    checks = {
        'not_saved': 'Not checked',
        'revoked': 'Revoked; not usable',
        'validation_pending': 'Validation pending',
        'setup_required': 'Current key has not passed setup',
        'funding_verified': 'Key and funding checked at setup',
        'account_metadata_checked': 'Authenticated account metadata checked; no model run',
    }
    candidates = {'openrouter': len(model_routes.ROUTES),
                  'deepinfra': len(model_routes.DEEPINFRA_MODELS), 'nvidia': 0}
    cells = []
    for provider, label in choices:
        row = readings.get(provider, {})
        status = row.get('status', 'not_saved')
        key = 'Not added' if status == 'not_saved' else 'Removed' if status == 'revoked' else 'Saved'
        count = candidates[provider]
        routes = f'{count} listed; availability not checked here' if count else 'No route configured'
        admitted = ('No production configuration admitted' if not model_routes.PRODUCTION_CONFIGURATIONS
                    else 'Exact case preflight required')
        if not count:
            admitted = 'Unavailable'
        item = [label, key, checks.get(status, 'Validation not confirmed'), routes, admitted]
        item += ([row.get('revision', 'Not applicable')] if personal
                 else [row.get('checked_at') or 'Not checked'])
        cells.append(tuple(e(value) for value in item))
    return table(['Provider', 'Key', 'Key check', 'Candidate routes', 'Production model',
                  'Revision' if personal else 'Last key check'], cells)


def dollars(value):
    return str(value//1000000)+'.'+str(value%1000000).zfill(6)


def budget_amount(value):
    if not isinstance(value,str) or re.fullmatch(r'(?:0|[1-9][0-9]?)(?:\.[0-9]{1,6})?',value) is None:
        raise AccessDenied('invalid_spending_amount')
    whole,_,fraction=value.partition('.')
    return int(whole)*1000000+int(fraction.ljust(6,'0'))


def selected_hermes_leases(value):
    if value=='local':
        return []
    leases=value.split(',')
    if not 1<=len(leases)<=8 or len(set(leases))!=len(leases) or any(re.fullmatch(ID,item) is None for item in leases):
        raise AccessDenied('invalid_hermes_tab_selection')
    return leases


def hermes_tab_choices(tabs,selected,*,include_local=True):
    options='<option value="local">Local typed evidence only</option>' if include_local else ''
    options+=''.join('<option value="'+e(tab['id'])+'"'+(' selected' if str(tab['id']) in selected else '')+'>'
        +e(tab['browser'].title())+' tab '+e(tab['tab_id'])+' ('+e(str(tab['id'])[:8])+')</option>' for tab in tabs)
    size=min(9,max(2,len(tabs)+(1 if include_local else 0)))
    guidance='Select Local typed evidence only, or up to eight approved browser sessions.' if include_local else 'Select up to eight approved browser sessions.'
    return ('<label>Investigation scope<select name="selected_leases" multiple size="'+e(size)+'" required>'
        +options+'</select><small>'+guidance+'</small></label>')


def table(columns,rows):
    return '<div class="table-scroll" role="region" aria-label="'+e(' / '.join(columns))+'" tabindex="0"><table><thead><tr>'+''.join('<th scope="col">'+e(c)+'</th>' for c in columns)+'</tr></thead><tbody>'+''.join(
        '<tr>'+''.join('<td>'+value+'</td>' for value in row)+'</tr>' for row in rows)+'</tbody></table></div>'



def hermes_preflight_summary(result):
    tabs=result['selected_tabs']
    if tabs:
        scope=table(['Case','Task','Tab ID','Browser','Account label','Read-only permission','Expires'],[
            tuple(e(value) for value in (row['case_id'],row['task_id'],row['tab_id'],row['browser'],row['account_label'],
                ', '.join(row['read_only_operations']),row['expires_at'])) for row in tabs])
    else:
        scope='<p>No live browser tab is selected. Gabriel will use only the supplied case evidence.</p>'
        scope+=table(['Case','Tab ID','Read-only permission','Expires'],[
            (e(result['case_id']),'None selected','No browser access','No browser lease')])
    spending=result['spending']
    selected=result['selected_models']
    budget=table(['Budget period','Recorded use','Configured limit'],[
        ('Daily','$'+dollars(spending['daily_used_microusd']),'$'+dollars(spending['daily_limit_microusd'])),
        ('Monthly','$'+dollars(spending['monthly_used_microusd']),'$'+dollars(spending['monthly_limit_microusd'])),
        ('Per investigation','Not yet charged','$'+dollars(spending['investigation_limit_microusd']))])
    enabled='enabled' if spending['enabled'] else 'paused'
    return ('<p>Signed-in role: '+e(result['identity_role'])+' · Case '+e(result['case_id'])+' is '+e(result['case_state'])+'.</p>'
        '<p>Selected supervisor: '+e(selected['supervisor_model'])+' via '+e(selected['supervisor_provider'])+'; specialists: '+e(selected['specialist_model'])+' via '+e(selected['specialist_provider'])+'; key source: '+e(selected['key_scope'])+'.</p>'
        '<h3>Investigation scope and expiry</h3>'+scope
        +'<p>Source coverage is '+e(result['coverage'])+'; source authenticity is '+e(result['source_authenticity'])+'. '+e(result['limitation'])+'</p>'
        +'<h3>Budget and current usage</h3>'+budget
        +'<p>Spending is '+e(enabled)+'. Active or held investigations: '+e(spending['concurrent_slots_used'])+' of '+e(spending['concurrent_slots_limit'])+
        '. Estimated initial reservation: $'+e(dollars(spending['estimated_reservation_microusd']))+'; maximum paid calls: '+e(result['max_paid_calls'])+'.</p>'
        +'<p>AI sharing consent has not been granted by this preflight. Approval is required separately before dispatch. No inference was performed.</p>')

def browser_capture_preflight_summary(service,provider_vault,token,principal,case,context,ticket_seconds,
                                      *,supervisor_provider='openrouter',specialist_model=None,
                                      specialist_provider='openrouter',key_scope='personal'):
    from gabriel.identity import hermes_supervisor as hermes
    from gabriel.identity import specialist_agents as agents
    from gabriel.identity.specialist_contracts import ROLES
    specialist_model=specialist_model or agents.DEFAULT_MODEL
    if (supervisor_provider not in {'openrouter','deepinfra'} or specialist_provider not in {'openrouter','deepinfra'}
            or specialist_model not in agents.model_routes.ROUTES or key_scope not in {'personal','organization'}):
        raise AccessDenied('invalid_browser_route_preflight')
    if key_scope=='organization' and principal.role not in {'owner','admin'}:
        raise AccessDenied('organization_provider_admin_required')
    budget=ModelBudgetService(service._dsn).status(token,include_unresolved=True)
    limits,usage=budget['limits'],budget['usage']
    supervisor=hermes.readiness(model=hermes.DEFAULT_MODEL,provider=supervisor_provider)
    specialist_checks=[agents.readiness(role,specialist_model,specialist_provider) for role in ROLES]
    configured='enabled' if limits['enabled'] else 'paused'
    personal_rows=[]
    organization_rows=[]
    if provider_vault is not None:
        from gabriel.identity.personal_providers import PersonalProviders
        personal_rows=PersonalProviders(provider_vault).status(token)
        if principal.role in {'owner','admin'}:
            organization_rows=provider_vault.list_secrets(token)
    def credential_status(provider):
        if provider_vault is None:
            return 'vault not configured'
        if key_scope=='personal':
            row=next((item for item in personal_rows if item['provider']==provider),None)
            if row is None:return 'not saved'
            return row['status'].replace('_',' ')
        row=next((item for item in organization_rows if item['provider']==provider),None)
        if row is None:return 'not saved'
        return 'revoked' if row['revoked_at'] else 'stored; provider availability not checked'
    supervisor_credential=credential_status(supervisor_provider)
    specialist_credential=credential_status(specialist_provider)
    route_admitted=supervisor['model_enabled'] and all(item['model_enabled'] for item in specialist_checks)
    qualification='selected configurations admitted' if route_admitted else 'blocked: selected configurations are not production-admitted'
    budget_rows=[
        ('Daily', '$'+dollars(usage['day_used']), '$'+dollars(limits['day_microusd'])),
        ('Monthly', '$'+dollars(usage['month_used']), '$'+dollars(limits['month_microusd'])),
        ('Per investigation', 'Not charged by capture', '$'+dollars(limits['investigation_microusd']))]
    source=urlsplit(context['page_url'])
    role_rows=[(e(item['role'].replace('_',' ')),e(item['qualification'].replace('_',' ')),e(item['configuration_digest']))
        for item in specialist_checks]
    return ('<section><h2>Before you approve this capture</h2>'
        +'<p>Signed-in role: '+e(principal.role)+'; case: '+e(case['title'])+' ('+e(case['state'])+').</p>'
        +'<p>Selected source: '+e(context['browser'])+' tab '+e(context['tab_id'])+'; '+e(source.netloc)+e(source.path)+'; account label: '+e(context['account_label'])+'.</p>'
        +'<p>Scope: read-only browser.observe for this tab and case; at most eight captures over five minutes after approval. Connection code expires in about '+e(ticket_seconds)+' seconds.</p>'
        +'<h3>Selected AI route check</h3><p>Supervisor: '+e(supervisor['model'])+' via '+e(supervisor_provider)+' · '+e(supervisor['qualification'].replace('_',' '))+
        ' · plan fingerprint '+e(supervisor['configuration_digests']['plan'])+' · report fingerprint '+e(supervisor['configuration_digests']['report'])+
        '. Specialists: '+e(specialist_model)+' via '+e(specialist_provider)+' for '+e(len(specialist_checks))+' roles · '+e(qualification)+
        '. Key scope: '+e(key_scope)+'. Supervisor credential record: '+e(supervisor_credential)+
        '. Specialist credential record: '+e(specialist_credential)+'. Stored credentials do not establish live provider availability.</p>'
        +table(['Specialist role','Qualification','Configuration fingerprint'],role_rows)
        +'<p>This is a no-inference route preview. It is not bound to a later case run: case chat checks its actual model, provider, key, evidence, and budget again before dispatch.</p>'
        +'<p>Spending is '+e(configured)+'. This browser capture does not reserve or spend AI budget.</p>'
        +table(['Budget period','Recorded use','Configured limit'],[(e(a),e(b),e(d)) for a,b,d in budget_rows])
        +'<p>Capture consent is not yet granted. Separate AI-sharing consent is not granted and remains required before dispatch. Expected coverage is partial visible page text; source authenticity is unverified.</p>'
        +'<p>No model call or external action occurs when you approve this capture.</p></section>')

def activity_status(record,roles):
    activity=record.get('activity') or {}
    delegated=set(activity.get('delegated_roles',[]))
    states={item.get('role'):item.get('state') for item in activity.get('specialists',[]) if isinstance(item,dict)}
    labels={}
    for role in roles:
        state=states.get(role)
        if state in {None,'selected'} and role in delegated:
            label='Selected; no start recorded'
        elif state is None:
            label='Not assigned for this evidence scope'
        else:
            label=str(state).replace('_',' ')
        labels[role]=label
    return dict(id=record['id'],state=record['state'].replace('_',' '),updated_at=record['updated_at'],
        specialists=labels,report_evidence_id=record.get('report_answer_evidence_id'))


def saved_run_evidence(case_id,record):
    base='/cases/'+e(case_id)
    body='<p><a href="'+base+'/evidence/'+e(record['input_evidence_id'])+'">Review the evidence used for this run</a></p>'
    if record['specialist_answers']:
        rows=[]
        for answer in record['specialist_answers']:
            evidence_id=e(answer['evidence_id'])
            rows.append((e(answer['role'].replace('_',' ')),e(answer['round']),
                '<a href="'+base+'/evidence/'+evidence_id+'">Saved answer</a> · '
                '<a href="'+base+'/model-answers/'+evidence_id+'">Review claims</a>'))
        body+=table(['Specialist','Round','Evidence and review'],rows)
    return body


def model_answer_review_content(workbench,case_id,evidence_id):
    from gabriel.identity.model_answer_reviews import get as get_review_state
    review_state=get_review_state(workbench.service,workbench._token,case_id,evidence_id)
    answer=review_state['answer']
    decision=answer['result']['decision']
    claims=decision['claims']
    body='<div class="notice"><strong>Gabriel’s case-scoped response</strong> · Human review required · This is not a verified incident finding.</div>'
    body+='<p>Assessment: '+e(decision['disposition'].replace('_',' '))+' · Answer digest '+e(answer['answer_digest'])+'</p>'
    lineage=answer['manifest']['lineage']
    claim_rows=[]
    for claim in claims:
        links=[]
        for ref in claim.get('references',[]):
            source=lineage.get(ref,{}).get('evidence_id')
            if source:links.append('<a href="/cases/'+case_id+'/evidence/'+e(source)+'">Review cited evidence</a>')
        claim_rows.append((e(claim['id']),e(claim['statement']),e(', '.join(claim.get('references',[]))),
            ' · '.join(links) or 'No source link available'))
    body+='<h3>Claims and cited sources</h3>'+table(['Claim','Statement','References','Evidence'],claim_rows)
    for key,title in [('alternatives','Alternative explanations'),('contradictions','Contradictions to review'),
                      ('uncertainty','Uncertainty and limitations'),('reported_gaps','Reported visibility gaps')]:
        values=decision.get(key,[])
        body+='<h3>'+title+'</h3>'+(''.join('<p>'+e(str(item))+'</p>' for item in values) if values else '<p>None recorded.</p>')
    body+='<h3>Independent analyst review</h3><p>Review every claim against its cited evidence, then assess alternatives, contradictions, uncertainty and the overall decision. A review records a human judgment; it does not establish source truth or qualify the model.</p>'
    history=review_state['history']
    latest=history[0] if history else None
    if latest and (any(value is False for value in latest['claim_verdicts'].values())
            or any(latest[key] is False for key in
                   ('alternatives_adequate','contradictions_adequate','uncertainty_adequate','decision_justified'))):
        body+='<section class="notice"><h3>Independent review recorded a concern</h3><p>Review the cited evidence and decide whether a human case triage assessment is needed. This review does not declare an incident, assign urgency, or trigger an action.</p><p><a href="/cases/'+case_id+'/triage">Review case triage</a></p></section>'
    if history:
        def verdict_summary(row):
            verdicts=row['claim_verdicts']
            return ', '.join(e(claim['id'])+': '+('supported' if verdicts.get(claim['id']) is True else 'not supported')
                for claim in claims)
        body+=table(['Revision','Reviewer','Recorded (UTC)','Claim judgments','Alternatives','Contradictions','Uncertainty','Decision','Rationale'],[
            (e(row['revision']),e(row['username']),e(row['created_at']),verdict_summary(row),
             'Adequate' if row['alternatives_adequate'] else 'Needs work',
             'Adequate' if row['contradictions_adequate'] else 'Needs work',
             'Adequate' if row['uncertainty_adequate'] else 'Needs work',
             'Justified' if row['decision_justified'] else 'Not justified',e(row['rationale']))
            for row in history])
        if review_state['history_truncated']:body+='<p>Showing the latest 100 review revisions.</p>'
    else:
        body+='<p>No independent analyst review is recorded yet.</p>'
    if review_state['can_review']:
        fields_html='<input type="hidden" name="review_operation" value="submit">'
        fields_html+='<input type="hidden" name="review_request_id" value="'+e(uuid4())+'">'
        fields_html+='<input type="hidden" name="evidence_id" value="'+e(answer['evidence_id'])+'">'
        fields_html+='<input type="hidden" name="run_id" value="'+e(answer['run_id'])+'">'
        fields_html+='<input type="hidden" name="answer_digest" value="'+e(answer['answer_digest'])+'">'
        fields_html+='<input type="hidden" name="expected_revision" value="'+e(review_state['current_revision'])+'">'
        for claim in claims:
            current=(latest['claim_verdicts'].get(claim['id']) if latest else None)
            fields_html+='<label>Claim '+e(claim['id'])+' evidence support<select name="claim_'+e(claim['id'])+'" required>'
            fields_html+='<option value="">Choose a review</option>'
            fields_html+='<option value="supported"'+(' selected' if current is True else '')+'>Supported by cited evidence</option>'
            fields_html+='<option value="unsupported"'+(' selected' if current is False else '')+'>Not supported by cited evidence</option></select></label>'
        for key,label,current in [
            ('alternatives_adequate','Alternative explanations are adequately addressed',latest['alternatives_adequate'] if latest else None),
            ('contradictions_adequate','Contradictions are adequately addressed',latest['contradictions_adequate'] if latest else None),
            ('uncertainty_adequate','Uncertainty and limits are adequately described',latest['uncertainty_adequate'] if latest else None),
            ('decision_justified','The overall assessment is justified by its evidence',latest['decision_justified'] if latest else None)]:
            fields_html+='<label>'+label+'<select name="'+key+'" required><option value="">Choose a review</option>'
            fields_html+='<option value="yes"'+(' selected' if current is True else '')+'>Yes</option>'
            fields_html+='<option value="no"'+(' selected' if current is False else '')+'>No</option></select></label>'
        fields_html+='<label>Review rationale<textarea name="rationale" maxlength="1024" required>'+e(latest['rationale'] if latest else '')+'</textarea></label>'
        review_path='/cases/'+case_id+'/model-answers/'+e(answer['evidence_id'])
        body+=workbench._form(review_path,'Record independent review',fields_html)
        body+='<p><a href="'+review_path+'">Open the standalone review page.</a></p>'
        body+='<p>Your review is saved as a new append-only revision. It does not change the model answer.</p>'
    elif review_state['reviewer_id']==answer['author_id']:
        body+='<p>The person who started this investigation cannot review its model answer; ask another analyst, owner or admin.</p>'
    return body

class Workbench:
    _screen_path=ContextVar('gabriel_screen_path',default='')
    def __init__(self,service,token,configuration,*,provider_vault=None,oidc_flow=None,identity_mode='local'):
        if not isinstance(service,CaseService): raise ValueError('case_service_required')
        self.service=service
        self._free_e2=None
        if os.environ.get('GABRIEL_FREE_E2')=='1':
            from free_settings import Settings
            self._free_e2=Settings()
        self._bootstrap_token=token
        self._organization_id=service.whoami(token).organization_id
        self._request_token=ContextVar('gabriel_workbench_request_token',default=None)
        self._request_csrf=ContextVar('gabriel_workbench_request_csrf',default=None)
        if provider_vault is not None and provider_vault._dsn!=service._dsn:
            raise ValueError('same_backend_provider_vault_required')
        self._provider_vault=provider_vault
        if identity_mode not in {'local','oidc'} or (identity_mode=='oidc' and oidc_flow is None): raise ValueError('invalid_identity_mode')
        self._oidc_flow=oidc_flow
        self._identity_mode=identity_mode
        self.target=endpoint(configuration['endpoint'])
        self._ticket=configuration['ticket_digest']
        if not isinstance(self._ticket,str) or not re.fullmatch('[a-f0-9]{64}',self._ticket): raise ValueError('invalid_ticket_digest')
        self._started=time.monotonic()
        self._claimed=False
        self._csrf=secrets.token_urlsafe(32)
        self._lock=RLock()
        self._browser_pairings={}
        self._browser_pairings[self._session_key(token)]=WorkbenchBrowser(
            BrowserNavigationService(service._dsn,service.store),token,self.target)
        self._window=self._started
        self._calls=0

    @property
    def _token(self):
        return self._request_token.get() or self._bootstrap_token

    @property
    def _browser_pairing(self):
        token=self._token
        key=self._session_key(token)
        with self._lock:
            pairing=self._browser_pairings.get(key)
            if pairing is None:
                pairing=WorkbenchBrowser(BrowserNavigationService(self.service._dsn,self.service.store),token,self.target)
                self._browser_pairings[key]=pairing
            return pairing

    @staticmethod
    def _session_key(token):
        return sha256(token.encode('ascii')).hexdigest()

    def _csrf_for(self,token):
        if hmac.compare_digest(token,self._bootstrap_token):
            return self._csrf
        return hmac.new(self._csrf.encode('ascii'),token.encode('ascii'),sha256).hexdigest()

    def _cookie_token(self,environ):
        raw=environ.get('HTTP_COOKIE','')
        if len(raw)>2048:
            return None
        values=[]
        for part in raw.split(';'):
            name,separator,value=part.strip().partition('=')
            if name==COOKIE:
                if not separator:
                    return None
                values.append(value)
        if len(values)!=1 or not re.fullmatch(r'gb1_[A-Za-z0-9_-]{43}',values[0]):
            return None
        return values[0]

    def _oidc_binding(self,environ):
        raw=environ.get('HTTP_COOKIE','')
        if len(raw)>2048:return None
        values=[]
        for part in raw.split(';'):
            name,separator,value=part.strip().partition('=')
            if name=='__Host-gabriel-oidc':
                if not separator:return None
                values.append(value)
        if len(values)!=1 or not re.fullmatch(r'[A-Za-z0-9_-]{43}',values[0]):return None
        return values[0]

    def _set_session_cookie(self,token):
        return COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600'

    def _audit(self,event):
        with connection(self.service._dsn) as conn:
            p=self.service._principal(conn,self._token,lock=True)
            _audit(conn,event,p)
            return p

    def _form(self,path,label,fields=''):
        csrf=self._request_csrf.get() or self._csrf_for(self._token)
        return '<form method="post" action="'+path+'"><input type="hidden" name="csrf" value="'+e(csrf)+'">'+fields+'<button type="submit">'+e(label)+'</button></form>'

    def _save_model_answer_review(self,case_id,fields):
        from gabriel.identity.model_answer_reviews import get as get_review_state,submit as submit_review
        review_state=get_review_state(self.service,self._token,case_id,fields.get('evidence_id',''))
        answer=review_state['answer']
        claim_ids={claim['id'] for claim in answer['result']['decision']['claims']}
        required={'csrf','review_operation','review_request_id','evidence_id','run_id','answer_digest','expected_revision',
            'alternatives_adequate','contradictions_adequate','uncertainty_adequate','decision_justified','rationale'}
        expected=required|{'claim_'+claim_id for claim_id in claim_ids}
        if set(fields)!=expected or fields.get('review_operation')!='submit' or not review_state['can_review']:
            raise AccessDenied('invalid_model_review_form')
        if (not re.fullmatch('[0-9]{1,4}',fields['expected_revision'])
                or identifier(fields['run_id'])!=answer['run_id']):
            raise AccessDenied('invalid_model_review_form')
        def form_bool(name):
            if fields[name] not in {'yes','no'}:raise AccessDenied('invalid_model_review_form')
            return fields[name]=='yes'
        verdicts={}
        for claim_id in claim_ids:
            value=fields['claim_'+claim_id]
            if value not in {'supported','unsupported'}:raise AccessDenied('invalid_model_review_form')
            verdicts[claim_id]=value=='supported'
        submit_review(self.service,self._token,case_id,fields['evidence_id'],
            int(fields['expected_revision']),fields['answer_digest'],verdicts,
            form_bool('alternatives_adequate'),form_bool('contradictions_adequate'),
            form_bool('uncertainty_adequate'),form_bool('decision_justified'),fields['rationale'],
            fields['review_request_id'])
        return answer

    def _reminder_view(self,token):
        return hmac.new(self._csrf.encode('ascii'), b'reminders/' + token.encode('ascii'), sha256).hexdigest()

    def _page(self,title,body,principal=None,*,alert_revision=''):
        descriptions={
            'Free AI Only':'Track all 13 specialists and manage your evaluation connections.',
            'Review inbox':'Inspect closure proposals and find evidence-linked escalations.',
            'Finding escalations':'Review local finding handoffs without taking action in other systems.',
            'Operations overview':'Check saved case ownership, supervisor progress and evidence freshness.',
            'Organization case report':'See saved investigation totals and current governance counts.',
            'Investigations':'Open a case or find an investigation by title, priority or assignee.',
            'Chat with Gabriel':'Ask a question within this case. Gabriel answers from the selected evidence and records its limits.',
            'Gabriel live activity':'See the supervisor stage and the saved state of every specialist role for this case.',
            'New investigation':'Start with a clear question. Build the evidence trail as your investigation develops.',
            'Connect to your workbench':'Your private workspace for evidence-led investigation.',
            'Browser health and coverage':'Understand which sources are connected and where visibility is limited.',
            'Connect a browser tab':'Choose manual preview or approve each tab for parallel discovery.',
            'AI spending':'Review reservations, set allowances and keep costs within your control.',
            'Audit activity':'Trace recorded actions across your organization.',
            'Your AI keys':'Manage your organization’s private provider connections.',
            'MCP connections':'Connect approved read-only security context sources with explicit specialist scope.',
            'Case provenance':'Follow the recorded links between your case, evidence and observations.',
            'Specialist assessments':'Review specialist findings alongside their evidence and limitations.',
            'Review model answer':'Check an AI answer against its cited evidence and record an independent member review.',
            'Memory review':'Control what is proposed, reviewed and retained for later investigations.',
            'Local investigation plan':'Step through local checks and inspect the receipts behind each result.',
            'Environment and control profile':'Review reported assets, identities and the gaps in available evidence.',
            'Evidence and custody':'Inspect the evidence record and its chain of custody.',
            'Knowledge and qualification':'Review pinned ATT&CK, D3FEND and Sigma knowledge, then inspect offline qualification results.',
            'Situation picture':'See observations, hypotheses, contradictions and coverage gaps across approved tabs.',
            'Self-starting triggers':'Review read-only starts offered from already approved observations.',
            'Injection warnings':'See suspected instructions in untrusted page text before they can affect a review.',
        }
        navigation=''
        if principal:
            navigation=guardian_ui.navigation(self._screen_path.get(),principal.role,bool(self._free_e2))
            navigation+='<div class="team-card"><details><summary>Account · '+e(principal.role)+'</summary><p id="team-scope">Organization '+e(principal.organization_id)+' · Role '+e(principal.role)+'</p><p><a href="/login">Switch account</a></p>'+self._form('/disconnect','Disconnect this session')+'</details></div>'
        emblem='<svg viewBox="0 0 80 80" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="40" cy="12" rx="11" ry="4"/><path d="M32 30C23 31 15 22 5 20c1 17 8 28 24 31M31 37 10 28m20 15L15 36m14 13-8-5M48 30c9 1 17-8 27-10-1 17-8 28-24 31m-2-14 21-9M50 43l15-7m-14 13 8-5"/><path d="m40 25 13 7v17c0 10-7 17-13 21-6-4-13-11-13-21V32l13-7Z"/><path d="m40 35 5 9-5 13-5-13 5-9Z"/></svg>'
        brand='<a class="brand" href="/cases" aria-label="Gabriel — The Defender"><span class="brand-mark">'+emblem+'</span><span><span class="brand-name">GABRIEL</span><small>The Defender</small></span></a>'
        if not principal: navigation='<div class="guardian-art">'+emblem+'<p>Clarity in the evidence.<br>Care in every decision.</p></div>'
        if principal and principal.role!='viewer' and title in {'Review inbox','Finding escalations','Operations overview','Local reminders'}:
            body=('<section id="local-alerts" data-view="'+self._reminder_view(self._token)+'" data-revision="'+e(alert_revision)+'">'
                  '<p role="status" aria-live="polite">Open the queue for local reminders. Automatic checks need JavaScript.</p>'
                  '<p><a href="/operations/reminders">Open current reminder queue</a> · '
                  '<button type="button">Pause reminders</button></p></section>'+body+'<script>'+ALERT_SCRIPT+'</script>')
        if principal and title not in descriptions:
            descriptions.update({'My AI key':'Connect personal providers and review access for this session.',
                'Free AI Only':'Compare the approved specialist exercises by provider.',
                'Team members':'Review membership and access to this organization.'})
        screen=self._screen_path.get() if principal else ''
        description=descriptions.get(title,guardian_ui.introduction(screen))
        trail=guardian_ui.trail(screen)
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'+'<meta name="viewport" content="width=device-width,initial-scale=1"><title>'+e(title)+' · Gabriel</title><style>'+WORKBENCH_STYLE+'</style></head><body><a class="skip-link" href="#main">Skip to content</a><div class="shell'+(' auth-shell' if not principal else '')+'"><aside class="sidebar">'+brand+navigation+'</aside><div class="workspace"><header class="topbar"><span class="workspace-label">Analyst workbench</span><span class="mode-tag">Evidence-led · Human review</span></header><main id="main" tabindex="-1"><div class="page-heading">'+trail+'<h1>'+e(title)+'</h1>'+('<p>'+e(description)+'</p>' if description else '')+'</div><div class="content">'+body+'</div><footer class="footer">Gabriel — The Defender · Source evidence and coverage limits remain visible throughout your review.</footer></main></div></div>'+('<script>'+CLAIM_SCRIPT+'</script>' if title=='Connect to your workbench' else '<script>'+ACTIVITY_SCRIPT+'</script><script>'+guardian_ui.SCRIPT+'</script>' if title=='Gabriel live activity' else '')+'</body></html>').encode()

    def _fields(self,environ):
        length=environ.get('CONTENT_LENGTH','')
        path_info=environ.get('PATH_INFO','')
        acquisition_form=re.fullmatch('/cases/'+ID+'/(?:acquire|hunt-reviews)',path_info) is not None
        form_limit=400000 if acquisition_form else 16384
        if (environ.get('CONTENT_TYPE')!='application/x-www-form-urlencoded' or not re.fullmatch('[0-9]{1,6}',length)
                or not 1<=int(length)<=form_limit or environ.get('HTTP_CONTENT_ENCODING') or environ.get('HTTP_TRANSFER_ENCODING')):
            raise AccessDenied('invalid_workbench_form')
        raw=environ['wsgi.input'].read(int(length))
        if len(raw)!=int(length): raise AccessDenied('invalid_workbench_form')
        hermes_form=re.fullmatch('/cases/'+ID+'/(?:hermes|gabriel)',path_info) is not None
        pairs=parse_qsl(raw.decode('utf-8'),keep_blank_values=True,strict_parsing=True,encoding='utf-8',errors='strict',
            max_num_fields=24 if hermes_form else 16)
        fields={};selected_tabs=[]
        for key,value in pairs:
            if hermes_form and key=='selected_leases':
                selected_tabs.append(value)
            elif key in fields:
                raise AccessDenied('duplicate_form_field')
            else:
                fields[key]=value
        if selected_tabs:
            if 'local' in selected_tabs:
                if selected_tabs!=['local']: raise AccessDenied('invalid_hermes_tab_selection')
                fields['selected_leases']='local'
            else:
                if not 1<=len(selected_tabs)<=8 or len(set(selected_tabs))!=len(selected_tabs) or any(re.fullmatch(ID,item) is None for item in selected_tabs):
                    raise AccessDenied('invalid_hermes_tab_selection')
                fields['selected_leases']=','.join(selected_tabs)
        if environ.get('PATH_INFO') in {'/claim','/login'}:
            expected=self._csrf
        else:
            token=self._cookie_token(environ)
            expected=self._csrf_for(token) if token else ''
        if not hmac.compare_digest(fields.get('csrf',''),expected): raise AccessDenied('csrf_required')
        return fields

    def _authenticate(self,environ):
        token=self._cookie_token(environ)
        if not token:
            raise AccessDenied('workbench_session_required')
        principal=self.service.whoami(token)
        self._request_token.set(token)
        self._request_csrf.set(self._csrf_for(token))
        return principal

    def _pair_tab(self,method,case_id,operation,fields,principal):
        if principal.role not in {'owner','admin','analyst'} or not self._browser_pairing.enabled:
            raise AccessDenied('workbench_browser_pairing_unavailable')
        snapshot=self.service.get_case(self._token,case_id)
        if snapshot['case']['state']!='open' and operation not in {None,'stop'}:
            raise AccessDenied('open_case_required')
        pairing=self._browser_pairing
        path='/cases/'+case_id+'/connect-tab'
        if operation=='feed' and method=='GET':
            if pairing.case_id!=case_id or not pairing.room:raise AccessDenied('investigation_required')
            active={str(r['id']) for r in snapshot['evidence'] if r['state']=='ready' and r['storage_state']=='active'}
            report=pairing.room.read(case_id,active)
            tabs=[]
            for item in [*pairing.previous,pairing]:
                if not item.gateway:continue
                lease=item.service.get_browser_lease(self._token,item.gateway.lease_id)
                tabs.append(dict(id=str(item.gateway.lease_id),captures=lease['captured_observations'],
                    current=bool(lease['authorization_current'] and lease['heartbeat_fresh']),
                    expires=str(lease['expires_at'])))
            return '200 OK',json.dumps(dict(report=report,tabs=tabs)).encode(),[('Content-Type','application/json')]
        body='<p><a href="/cases/'+case_id+'">Return to case</a> · <a href="/cases/'+case_id+'/browser-reviews">Browser investigation history</a></p><p class="notice">Manual preview is the default. Automatic investigation requires separate consent. AI sharing stays off.</p>'
        from gabriel.identity import specialist_agents as agents
        route_selection=dict(supervisor_provider='openrouter',specialist_model=agents.DEFAULT_MODEL,
            specialist_provider='openrouter',key_scope='personal')
        if method=='POST':
            if operation=='extension' and set(fields)=={'csrf'}:
                package=extension_package()
                if not package:
                    return '503 Service Unavailable',self._page('Extension unavailable',
                        '<p>Gabriel could not verify the extension in this installation. Ask your operator to rebuild the local image.</p>'
                        '<p><a href="'+path+'">Return to this case connection</a></p>',principal),[]
                version,_,data=package
                self._audit('browser.extension_download_requested')
                return '200 OK',data,[('Content-Type','application/zip'),
                    ('Content-Disposition','attachment; filename="gabriel-browser-'+version+'.zip"')]
            if operation=='start' and set(fields)=={'csrf','extension_id'}:
                if pairing.case_id is not None:
                    raise AccessDenied('stop_current_browser_pairing_first')
                ticket=pairing.start(case_id,'chrome-extension://'+fields['extension_id'].strip())
                body+='<h2>Connection code</h2><p>Keep this code private. It expires in three minutes. Copy it now: you will use it twice, and Gabriel will not display it again.</p><p><code>'+e(ticket)+'</code></p>'
            elif operation=='additional' and set(fields)=={'csrf'}:
                pairing,ticket=pairing.additional(case_id)
                self._browser_pairings[self._session_key(self._token)]=pairing
                body+='<h2>Next connection code</h2><p>Use this code twice on the next tab in the same extension. It expires in three minutes.</p><code>'+e(ticket)+'</code>'
            elif operation=='investigate' and set(fields)=={'csrf','picker_ticket','autonomous'}:
                if fields['autonomous'] not in {'yes','local-32'} or not pairing.matches_offer(fields['picker_ticket'],pairing.origin):
                    raise AccessDenied('fresh_browser_offer_required')
                pairing.confirm(case_id,discovery=True,autonomous=True,extended=fields['autonomous']=='local-32',view_memory=snapshot['case']['purpose']=='investigation')
                return '303 See Other',b'',[('Location',path)]
            elif (operation=='discover' and set(fields)=={'csrf','discovery','offer_id'}
                  and fields['discovery']=='yes' and pairing.pending() and fields['offer_id']==pairing.offer_id):
                pairing.confirm(case_id,discovery=True)
                return '303 See Other',b'',[('Location',path)]
            elif operation=='route-check':
                required={'csrf','supervisor_provider','specialist_model','specialist_provider','key_scope'}
                if set(fields)!=required:
                    raise AccessDenied('invalid_browser_route_preflight')
                route_selection=dict(supervisor_provider=fields['supervisor_provider'],specialist_model=fields['specialist_model'],
                    specialist_provider=fields['specialist_provider'],key_scope=fields['key_scope'])
                if pairing.case_id!=case_id or not pairing.pending() or pairing.context is None:
                    raise AccessDenied('workbench_browser_pairing_unavailable')
            elif operation=='approve' and set(fields) in ({'csrf','observe'},{'csrf','observe','picker_ticket'}) and fields['observe']=='yes':
                if 'picker_ticket' in fields and not pairing.matches_offer(fields['picker_ticket'],pairing.origin):
                    raise AccessDenied('fresh_browser_offer_required')
                pairing.confirm(case_id)
                return '303 See Other',b'',[('Location',path)]
            elif operation=='stop' and set(fields)=={'csrf'} and pairing.case_id==case_id:
                try:
                    pairing.stop()
                except IdentityError:
                    return '503 Service Unavailable',self._page('Disconnect not confirmed',
                        '<p>Stop sharing in the Gabriel extension now. The workbench could not confirm server revocation. Return to the connection page to retry or check expiry.</p><p><a href="'+path+'">Check connection</a></p>',principal),[]
                return '303 See Other',b'',[('Location',path)]
            else:
                raise AccessDenied('invalid_workbench_browser_form')
        elif operation:
            raise AccessDenied('workbench_route_denied')
        if pairing.case_id==case_id:
            body+=self._form(path+'/stop','Stop all case connections' if pairing.previous else 'Stop or cancel this connection')
            if pairing.room:
                body+='<section id="local-room"><h2>Local investigation · 13 specialists</h2><p id="room-status" role="status">Waiting for the connected profile. Refresh if the extension is unavailable.</p><div id="room-results"></div></section>'
            for saved in pairing.previous:
                body+='<p>Earlier pairing · '+e(saved.context['account_label'])+' · '+e(saved.gateway.lease_id)+'</p>'
            if pairing.gateway:
                lease=pairing.service.get_browser_lease(self._token,pairing.gateway.lease_id)
                reason=lease.get('authorization_reason')
                state=('Waiting for extension' if lease['state']=='pending' and lease['authorization_current']
                    else 'Disconnected' if reason=='disconnected'
                    else 'Connection expired' if reason=='lease_expired'
                    else 'Creator session unavailable' if reason=='member_session_revoked'
                    else 'Creator access changed' if reason=='creator_membership_revoked'
                    else 'Case is closed' if reason=='case_closed'
                    else 'Connection task expired' if reason=='task_expired'
                    else 'Connection task limit reached' if reason=='task_step_limit'
                    else 'Connection task stopped' if reason=='task_stopped'
                    else 'Connection scope changed' if reason=='task_scope_changed'
                    else 'Paired; visibility unconfirmed' if lease['authorization_current'] and lease['heartbeat_fresh']
                    else 'No recent heartbeat' if lease['authorization_current']
                    else 'Connection authority unavailable')
                body+='<h2>Connection status: '+e(state)+'</h2><p>Expires: '+e(lease['expires_at'])+'</p>'
                if pairing.room:
                    body+='<p>This live summary uses up to three recent changed views per tab and four typed signals per view. Saved captures remain in case evidence after Stop. No model is called.</p>'
                elif pairing.discovery and state=='Paired; visibility unconfirmed':
                    body+='<p>Pair another tab or refresh tab status in the extension and start Parallel discovery. Review saved observations for actual coverage.</p>'
                    if len(pairing.previous)<7:
                        body+=self._form(path+'/additional','Add another tab to this case')
                elif state=='Waiting for extension':
                    body+='<p>Return to the selected tab, paste the same code in the Gabriel extension, and choose <strong>Pair</strong> within one minute of approval. If the code was lost, stop this connection and generate a fresh code.</p>'
                elif state=='Paired; visibility unconfirmed':
                    body+='''<section id="gabriel-review"><h3>Review visible text</h3>
                        <p role="status" id="picker-status">Use the connected profile to preview. Check for sensitive details before saving. Embedded frames and offscreen rows may be missing.</p>
                        <button type="button" id="picker-preview" disabled>Preview tab</button>
                        <div id="picker-review" hidden><label>Redact before saving<textarea id="picker-text" rows="10" autocomplete="off"></textarea></label>
                        <button type="button" id="picker-save">Approve and save to this case</button></div></section>'''
                    body+='<p>A recent heartbeat does not mean Gabriel can see the page. Keep the selected tab open, preview the visible text in the extension, and approve each share separately. Pause or resume in the extension; Stop here revokes server access.</p>'
                elif state=='No recent heartbeat':
                    body+='<p>The server has not received a recent extension heartbeat. The browser may be suspended, the selected tab may have closed or navigated, or extension permission/connectivity may have changed. Reopen the same page and check the extension. If it does not resume, stop this connection and pair a fresh tab.</p>'
                elif state=='Case is closed':
                    body+='<p>This case cannot accept a browser connection. Open an investigation case before pairing a tab.</p>'
                elif state in {'Creator session unavailable','Creator access changed'}:
                    body+='<p>The account that created this connection no longer has current access. Ask an owner to restore the correct membership, then stop this connection and create a fresh case-scoped pairing.</p>'
                elif state=='Connection task limit reached':
                    body+='<p>This connection used all of its approved observation steps. Stop it, then ask an authorized case member to create a new bounded task if more page observations are needed.</p>'
                elif state=='Connection scope changed':
                    body+='<p>The saved task no longer matches the approved read-only browser scope. Ask an owner to review the task; do not broaden browser permissions as a workaround. Stop this connection before pairing again.</p>'
                else:
                    body+='<p>This connection can no longer be used. Stop or cancel it, select the current page and approve a fresh pairing. Do not reuse the old code after expiry, disconnection, task stop or permission changes.</p>'
            elif pairing.pending() and pairing.context is not None:
                context=pairing.context
                body+=browser_capture_preflight_summary(self.service,self._provider_vault,self._token,principal,snapshot['case'],context,max(0,int(pairing._deadline-time.monotonic())),**route_selection)
                body+='<p>Extension: '+e(context['extension_version'])+'. No page text has been captured yet.</p>'
                from gabriel.identity.browser_sessions import VERSION
                if context['extension_version']!=VERSION:
                    body+='<p role="alert">This tab reports an earlier extension. Stop the pairing and install the matching download for interruption warnings and layout checks.</p>'
                from gabriel.identity import hermes_supervisor as hermes
                from gabriel.identity import specialist_agents as agents
                from gabriel.identity.specialist_contracts import ROLES
                route_fields='<label>Supervisor provider<select name="supervisor_provider">'+''.join('<option value="'+name+'"'+(' selected' if name==route_selection['supervisor_provider'] else '')+'>'+name.title()+'</option>' for name in ('openrouter','deepinfra'))+'</select></label>'
                route_fields+='<label>Specialist model<select name="specialist_model">'+''.join('<option value="'+e(model)+'"'+(' selected' if model==route_selection['specialist_model'] else '')+'>'+e(model)+'</option>' for model in agents.model_routes.ROUTES)+'</select></label>'
                route_fields+='<label>Specialist provider<select name="specialist_provider">'+''.join('<option value="'+name+'"'+(' selected' if name==route_selection['specialist_provider'] else '')+'>'+name.title()+'</option>' for name in ('openrouter','deepinfra'))+'</select></label>'
                route_fields+='<label>Key scope<select name="key_scope"><option value="personal"'+(' selected' if route_selection['key_scope']=='personal' else '')+'>Personal key</option>'+('<option value="organization"'+(' selected' if route_selection['key_scope']=='organization' else '')+'>Organization key</option>' if principal.role in {'owner','admin'} else '')+'</select></label>'
                body+=self._form(path+'/route-check','Check selected AI route',route_fields)
                body+='<p>The route check is optional and does not grant capture or AI-sharing consent. Capture remains read-only even when the selected AI route is blocked.</p>'
                body+='<h2>Automatic discovery</h2>'
                body+=self._form(path+'/discover','Approve automatic discovery','<input type="hidden" name="offer_id" value="'+e(pairing.offer_id)+'"><label><input name="discovery" value="yes" type="checkbox" required> I authorize read-only navigation on this site and automatic local collection of minimized visible text after extension confirmation. Up to 20 pages and 32 changed captures for 15 minutes. Links may have side effects. Use only authorized consoles.</label>')
                if not pairing.previous:body+='<h2>Manual preview</h2>'+self._form(path+'/approve','Approve read-only preview and sharing','<label><input type="checkbox" name="observe" value="yes" required> I approve this selected tab for read-only capture in this case, only after I preview and approve each share.</label>')
            elif pairing.pending():
                body+='<h2>Waiting for the selected tab</h2><ol><li>Open the Gabriel extension on the console tab and use <strong>Select current page</strong>.</li><li>Enter this workbench address: <code>'+e(self.target)+'</code>. Allow access to this endpoint.</li><li>Paste the connection code and choose <strong>Send selected tab to workbench</strong>. No page text is sent in this step.</li><li>Return here to check the proposed source before approving it.</li></ol><p><a href="'+path+'">Check for the selected tab</a></p>'
            else:
                body+='<p class="notice">The request expired. Cancel it and create a new connection code.</p>'
        elif pairing.case_id:
            body+='<p>Another case has a connection or pending request. <a href="/cases/'+e(pairing.case_id)+'/connect-tab">Review or stop the other connection</a> before starting a new one.</p>'
        elif snapshot['case']['state']!='open':
            body+='<p>This case is closed. Start a new investigation to connect a browser tab.</p>'
        else:
            package=extension_package()
            body+='''<section id="gabriel-picker" aria-labelledby="tab-heading">
                <h2 id="tab-heading">Connect a tab to this case</h2>
                <p id="picker-status" role="status">Keep this page open. On the console tab in this window, open Gabriel and choose Connect this tab to Gabriel. Allow localhost if prompted.</p>
                <fieldset id="picker-fields" disabled><label>Browser<select id="picker-browser"><option value="brave">Brave</option><option value="chrome">Chrome</option></select></label>
                <label>Available tabs<select id="picker-source"><option value="">Waiting for Gabriel</option></select></label>
                <button type="button" id="picker-refresh">Refresh tabs</button>
                <button type="button" id="picker-connect" disabled>Connect</button></fieldset>
                <p>Only tabs available to Gabriel in this profile appear. Manual Connect shares the selected URL with this local case for five minutes. No automated navigation, background collection or external AI.</p>
                <details id="auto-section" data-view-memory="'''+('allowed' if snapshot['case']['purpose']=='investigation' else 'off')+'''"><summary>Investigate automatically · up to eight tabs</summary>
                <p>Open Gabriel on each console in this window, then select the tabs here. Leave the non-secret account label blank to detect it, or enter the exact account name shown on the page. Each tab can visit up to 32 same-site views with the updated extension (20 with earlier versions) and save up to 32 changed visible observations locally in 15 minutes. No individual preview. Use authorized read-only accounts only. Page loads can have side effects.</p>
                <div id="auto-tabs"></div><button type="button" id="auto-start" disabled>Start local investigation</button></details>
                </section><details><summary>Manual pairing and installation</summary>'''
            body+='<details class="setup"><summary>First connection? Set up Chrome or Brave</summary>'
            if package:
                version,checksum,_=package
                body+=self._form(path+'/extension','Download Gabriel extension '+e(version))
                body+='<details><summary>Package checksum (SHA-256)</summary><code>'+e(checksum)+'</code></details>'
                body+='<ol><li>Unzip the package into a folder you can keep. Use a dedicated browser profile.</li><li>Open <code>chrome://extensions</code> or <code>brave://extensions</code>. If your organization permits local extensions, enable Developer mode and choose <strong>Load unpacked</strong>. Select the folder containing <code>manifest.json</code>.</li><li>Copy the 32-letter ID from the Gabriel extension card. Only allow access to this workbench address when prompted.</li></ol>'
            else:
                body+='<p class="notice">The matching download is unavailable. Ask your operator for the reviewed Gabriel extension. Copy its 32-letter ID from the browser’s Extensions page.</p>'
            body+='</details><p>Sign in to the console yourself. Keep your password and verification codes out of Gabriel.</p>'
            body+=self._form(path+'/start','Generate a connection code','<label>Gabriel extension ID<input name="extension_id" minlength="32" maxlength="32" pattern="[a-p]{32}" required autocomplete="off"></label>')
            body+='</details>'
        receipt=last_case_capture(self.service,self._token,case_id)
        body+='<section aria-labelledby="capture-recovery"><h2 id="capture-recovery">Last confirmed capture in this case</h2>'
        if receipt:
            mode='Reconciled by an authorized engineer' if receipt['mode']=='engineer_reconciled' else 'Confirmed at capture'
            body+='<p>'+e(mode)+' at <time datetime="'+e(receipt['created_at'])+'">'+e(receipt['created_at'])+'</time>. <a href="/cases/'+case_id+'/evidence/'+e(receipt['evidence_id'])+'">Inspect saved capture evidence and custody</a>.</p>'
        else:
            body+='<p>No confirmed capture is saved for this case.</p>'
        body+='<p>If the extension did not show a receipt, refresh this page and inspect any saved record before sharing again. A missing receipt does not prove a capture failed. If you cannot confirm the result, stop sharing and ask your local Gabriel administrator to review it. A saved receipt does not confirm live or full-console visibility.</p></section>'
        return '200 OK',self._page('Connect a browser tab',body,principal),[]

    def _route(self,environ):
        method,path=environ['REQUEST_METHOD'],environ['PATH_INFO']
        self._screen_path.set(path)
        oidc_callback=path=='/oidc/callback'
        query=environ.get('QUERY_STRING','')
        if (environ.get('wsgi.url_scheme')!='https' or environ.get('HTTP_HOST')!=urlsplit(self.target).netloc
                or (query and (not oidc_callback or len(query)>8192)) or environ.get('HTTP_FORWARDED') or any(k.startswith('HTTP_X_FORWARDED_') for k in environ)
                or environ.get('HTTP_CONTENT_ENCODING') or environ.get('HTTP_TRANSFER_ENCODING')
                or (method=='GET' and environ.get('CONTENT_LENGTH','') not in {'','0'})
                or (environ.get('HTTP_SEC_FETCH_SITE') in {'cross-site','same-site'} and not oidc_callback
                    and not (path.startswith('/v1/browser/') and environ.get('HTTP_SEC_FETCH_SITE')=='cross-site'))
                or method not in {'GET','POST'}):
            raise AccessDenied('workbench_boundary_denied')
        fields={}
        if method=='POST':
            if environ.get('HTTP_ORIGIN')!=self.target: raise AccessDenied('workbench_origin_required')
            fields=self._fields(environ)
        if path=='/claim':
            if self._claimed: raise AccessDenied('workbench_claim_unavailable')
            if time.monotonic()-self._started>60:
                return '403 Forbidden',self._page('Access ticket expired','<p>This ticket expired before it was claimed. Run the Gabriel <code>open</code> command to issue a fresh ticket, then connect promptly.</p>'),[]
            if method=='GET':
                body='<p>Enter the short-lived access ticket from your authenticated Gabriel operator. Gabriel copies it to your clipboard when available; use the paste button to fill this field without placing the ticket in a URL.</p>'
                body+=self._form('/claim','Connect','<label>Access ticket<input name="ticket" type="password" autocomplete="off" required></label><button type="button" id="paste-ticket">Paste ticket</button><p id="paste-status" aria-live="polite"></p>')
                return '200 OK',self._page('Connect to your workbench',body),[]
            if set(fields)!={'csrf','ticket'} or not hmac.compare_digest(ticket_hash(fields['ticket']),self._ticket):
                return '403 Forbidden',self._page('Ticket not accepted','<p>The ticket may be mistyped or expired. Run the Gabriel <code>open</code> command for a fresh ticket and connect promptly.</p>'),[]
            self._audit('workbench.claimed')
            self._claimed=True
            if self._identity_mode=='oidc':return '303 See Other',b'',[('Location','/login')]
            return '303 See Other',b'',[('Location','/cases'),('Set-Cookie',self._set_session_cookie(self._bootstrap_token))]
        if path=='/login':
            if not self._claimed:raise AccessDenied('workbench_claim_required')
            if method=='GET':
                body='<p>Each sign-in has its own session. Disconnecting ends that session and leaves other team members signed in.</p>'
                if self._oidc_flow is not None:
                    body+='<p><a href="/oidc/start">Continue to organization sign-in</a></p>'
                if self._identity_mode=='local':
                    fields_html=('<label>Organization ID<input name="organization_id" value="'+e(self._organization_id)+'" required autocomplete="off"></label>'
                        '<label>Username<input name="username" maxlength="80" required autocomplete="username"></label>'
                        '<label>Password<input name="password" type="password" maxlength="1024" required autocomplete="current-password"></label>')
                    body+='<details><summary>Local pilot sign-in</summary>'+self._form('/login','Sign in locally',fields_html)+'</details>'
                return '200 OK',self._page('Sign in to Gabriel',body),[]
            if self._identity_mode=='oidc' or method!='POST' or set(fields)!={'csrf','organization_id','username','password'}:
                raise AccessDenied('workbench_login_form_invalid')
            grant=self.service.login(fields['organization_id'],fields['username'],fields['password'])
            return '303 See Other',b'',[('Location','/cases'),('Set-Cookie',self._set_session_cookie(grant.token))]
        if path=='/oidc/start':
            if method!='GET' or not self._claimed or self._oidc_flow is None:
                raise AccessDenied('federated_sign_in_unavailable')
            destination,binding=self._oidc_flow.start()
            cookie='__Host-gabriel-oidc='+binding+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600'
            return '303 See Other',b'',[('Location',destination),('Set-Cookie',cookie),('Cache-Control','no-store')]
        if path=='/oidc/callback':
            if method!='GET' or not self._claimed or self._oidc_flow is None:
                raise AccessDenied('federated_sign_in_unavailable')
            clear='__Host-gabriel-oidc=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0'
            try:
                pairs=parse_qsl(query,keep_blank_values=True,strict_parsing=True,
                    encoding='utf-8',errors='strict',max_num_fields=4)
                params=dict(pairs)
                if len(params)!=len(pairs):raise ValueError('duplicate_oidc_callback_parameter')
                state=params.get('state','');binding=self._oidc_binding(environ)
                if set(params)=={'state','error'}:
                    self._oidc_flow.discard(state,binding)
                    return '403 Forbidden',self._page('Organization sign-in unavailable','<p>Gabriel could not confirm this organization sign-in. Start again or ask an administrator to check the identity-provider setup.</p>'),[('Set-Cookie',clear),('Cache-Control','no-store')]
                if set(params)!={'state','code'} or binding is None:
                    raise ValueError('invalid_oidc_callback')
                claims=self._oidc_flow.finish(state,params['code'],binding)
                grant=self.service.login_oidc(claims)
            except Exception:
                return '403 Forbidden',self._page('Organization sign-in unavailable','<p>Gabriel could not confirm this organization sign-in. Start again or ask an administrator to check the identity-provider setup.</p>'),[('Set-Cookie',clear),('Cache-Control','no-store')]
            return '303 See Other',b'',[('Location','/cases'),('Set-Cookie',self._set_session_cookie(grant.token)),('Set-Cookie',clear),('Cache-Control','no-store')]
        if path=='/operations/notifications':
            from gabriel.identity.operations import alert_summary, attention_queue
            token=self._cookie_token(environ)
            view=environ.get('HTTP_X_GABRIEL_VIEW','')
            if method!='GET' or not token or not view.isascii() or not hmac.compare_digest(view,self._reminder_view(token)):
                raise AccessDenied('stale_reminder_view')
            summary=alert_summary(attention_queue(self.service,token))
            return '200 OK',json.dumps(summary).encode(),[('Content-Type','application/json')]
        principal=self._authenticate(environ)
        if path=='/personal-providers/free':
            if not self._free_e2 or principal.role!='owner':
                raise AccessDenied('operation_not_permitted')
            return self._free_e2.route(self,principal,method,fields)
        if path=='/operations/reminders':
            if method!='GET' or principal.role=='viewer':
                raise AccessDenied('operation_not_permitted')
            from gabriel.identity.operations import alert_summary, attention_queue
            result=attention_queue(self.service,self._token)
            body=('<p>While Operations or Reviews is open, Gabriel checks for changes every 30 seconds. '
                  'At the deadline or on loss of reviewer access, the item enters the owner and administrator queue. '
                  'The assigned reviewer keeps decision authority. Nothing leaves Gabriel.</p>'
                  '<p>Saved hunt matches and urgent triage start a 15-minute clock. Elevated triage has one hour. '
                  'A handoff starts its own clock using the selected target, or the same priority defaults and 24 hours for other priorities. '
                  'A reminder never confirms an incident. Verify the source before deciding.</p>')
            body+='<p>Checked '+e(result['checked_at'])+' · <a href="/operations">Operations overview</a></p>'
            rows=[]
            for item in result['rows']:
                base='/cases/'+item['case_id']
                destination={'triage':base+'/triage/'+item['item'],'hunt':base+'/attack-reviews/'+item['item'],
                             'handoff':'/escalations/'+item['item']}[item['kind']]
                rows.append(('<a href="'+e(destination)+'">'+e(item['title'])+'</a>',e(item['kind']),
                             e(item['priority']),e(item['due']),e(item['stage'])+(' · Escalated' if item['escalated'] else '')))
            if rows:
                body+=table(['Open record','Source','Review priority','Reminder (UTC)','State'],rows)
            if result['truncated'] or result['unverifiable']:
                body+='<p role="alert">Partial results. Additional or unverifiable records may be missing. Inspect each case and its receipts.</p>'
            elif not rows:
                body+='<p>No current reminders for this account.</p>'
            return '200 OK',self._page('Local reminders',body,principal,alert_revision=alert_summary(result)['revision']),[]
        hunt=re.fullmatch('/cases/('+ID+')/hunt-reviews(?:/('+ID+'))?',path)
        if hunt:
            if principal.role not in {'owner','admin','analyst'} or not self._browser_pairing.enabled:
                raise AccessDenied('workbench_browser_pairing_unavailable')
            from gabriel.identity import hunt_review
            if method=='POST' and not hunt[2] and set(fields)=={'csrf','content','confirm'} and fields['confirm']=='yes':
                artifact=hunt_review.save(self.service,self._token,hunt[1],fields['content'])
                return '303 See Other',b'',[('Location',path+'/'+artifact)]
            if method!='GET':raise AccessDenied('explicit_evidence_acquisition_required')
            body=hunt_review.history(self.service,self._token,*hunt.groups(),self._form)
            return '200 OK',self._page('Saved hunt reviews',body,principal),[]
        review=re.fullmatch('/cases/('+ID+')/browser-reviews(?:/('+ID+')(?:/(report))?)?',path)
        if review:
            if method!='GET' or principal.role not in {'owner','admin','analyst'} or not self._browser_pairing.enabled:
                raise AccessDenied('workbench_browser_pairing_unavailable')
            from gabriel.identity.browser_review import history
            case_id, run_id, download = review.groups()
            body = history(self._browser_pairing.service, self._token, case_id, run_id, download=bool(download))
            if download:
                return '200 OK', body.encode(), [
                    ('Content-Type', 'text/plain; charset=utf-8'),
                    ('Content-Disposition', f'attachment; filename="gabriel-investigation-{run_id}.txt"'),
                ]
            return '200 OK',self._page('Browser investigation history',body,principal),[]
        tab_connection=re.fullmatch('/cases/('+ID+')/connect-tab(?:/(extension|start|route-check|approve|discover|investigate|feed|additional|stop))?',path)
        if tab_connection:
            return self._pair_tab(method,*tab_connection.groups(),fields,principal)
        if path=='/members/sessions':
            if method!='GET':raise AccessDenied('workbench_route_denied')
            counts={row['role']:row for row in self.service.pilot_session_overview(self._token)}
            body='<p><a href="/members">Back to team members</a></p>'
            body+='<p class="notice">Local Gabriel sign-in only. Counts exclude expired and revoked sessions and do not show who is online, how many workbenches are open, or what browser tabs are connected. Shared sign-in (SSO) and multifactor authentication (MFA) are not available here.</p>'
            body+=table(['Role','Enabled accounts','Accounts with valid sessions','Valid sessions'],[
                (label,e(row.get('enabled_accounts',0)),e(row.get('accounts_with_sessions',0)),e(row.get('valid_sessions',0)))
                for role,label in (('owner','Owner'),('admin','Administrator'),('analyst','Analyst'),('viewer','Viewer'))
                for row in (counts.get(role,{}),)])
            return '200 OK',self._page('Local sign-in overview',body,principal),[]
        member_oidc=re.fullmatch('/members/('+ID+')/oidc',path)
        if member_oidc:
            if principal.role not in {'owner','admin'}:raise AccessDenied('operation_not_permitted')
            target_id=member_oidc[1]
            if self._oidc_flow is None:
                if method!='GET':raise AccessDenied('federated_identity_unavailable')
                body='<p><a href="/members">Back to Team members</a></p><p>Configure the private OIDC settings file and restart Gabriel before linking provider identities.</p>'
                return '200 OK',self._page('Federated sign-in mapping',body,principal),[]
            if method=='POST':
                if fields.get('action')=='link' and set(fields)=={'csrf','action','issuer','subject'}:
                    if fields['issuer']!=self._oidc_flow.issuer:raise AccessDenied('federated_issuer_mismatch')
                    self.service.link_oidc_identity(self._token,target_id,fields['issuer'],fields['subject'])
                elif fields.get('action')=='unlink' and set(fields)=={'csrf','action'}:
                    self.service.unlink_oidc_identity(self._token,target_id)
                else:raise AccessDenied('invalid_federated_mapping_form')
                return '303 See Other',b'',[('Location','/members/'+target_id+'/oidc')]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            members=self.service.list_members(self._token)
            member=next((row for row in members if str(row['id'])==target_id),None)
            if member is None:raise AccessDenied('operation_not_permitted')
            mappings=[row for row in self.service.list_oidc_identities(self._token) if str(row['user_id'])==target_id]
            body='<p><a href="/members">Back to Team members</a></p><p class="notice">Link only the stable subject issued by the configured identity provider. Gabriel ignores email and group claims for account and role selection.</p>'
            body+='<h2>'+e(member['username'])+'</h2>'
            if mappings:
                row=mappings[0]
                body+='<p>Issuer: '+e(row['issuer'])+' · Subject: '+e(row['subject'])+'</p>'
                body+=self._form('/members/'+target_id+'/oidc','Unlink identity','<input type="hidden" name="action" value="unlink"><label><input type="checkbox" name="confirm" value="yes" required> Confirm unlink and revoke this member’s current sessions</label>')
            else:
                body+='<p>No identity is linked.</p>'
                body+=self._form('/members/'+target_id+'/oidc','Link organization identity','<input type="hidden" name="action" value="link"><label>Configured issuer<input name="issuer" value="'+e(self._oidc_flow.issuer)+'" readonly></label><label>Stable subject<input name="subject" maxlength="512" required autocomplete="off"></label>')
            return '200 OK',self._page('Federated sign-in mapping',body,principal),[]
        member_access=re.fullmatch('/members/('+ID+')/access',path)
        member_password=re.fullmatch('/members/('+ID+')/password',path)
        if path in {'/members','/members/create'} or member_access or member_password:
            if principal.role not in {'owner','admin'}:raise AccessDenied('operation_not_permitted')
            if method=='POST':
                if member_access:
                    if set(fields)!={'csrf','access','confirm'} or fields['access'] not in {'enable','disable'} or fields['confirm']!='yes':
                        raise AccessDenied('invalid_member_form')
                    self.service.set_pilot_member_access(self._token,member_access[1],fields['access']=='enable')
                elif member_password:
                    if (set(fields)!={'csrf','password','confirm_password','confirm'} or fields['confirm']!='yes'
                            or fields['password']!=fields['confirm_password']):
                        raise AccessDenied('invalid_member_password_form')
                    self.service.reset_password(self._token,member_password[1],fields['password'])
                elif path=='/members/create' and set(fields)=={'csrf','username','password','role'} and fields['role'] in {'analyst','viewer'}:
                    self.service.create_member(self._token,fields['username'],fields['password'],fields['role'])
                else:
                    raise AccessDenied('invalid_member_form')
                return '303 See Other',b'',[('Location','/members')]
            if path!='/members' or method!='GET':raise AccessDenied('workbench_route_denied')
            rows=self.service.list_members(self._token)
            body='<p>Analysts investigate cases they are allowed to access and manage their own AI keys. Viewers can only review permitted case metadata. Organization keys and team access are restricted to owners and administrators.</p>'
            body+='<p class="notice">Team members can sign in to this local workbench independently. Choose Switch account or use the sign-in page. Disconnect ends only the current session. Other sessions remain active.</p>'
            body+='<p>Disabling an account ends its current Gabriel sessions and blocks sign-in; case records are kept. Enabling access again requires a fresh sign-in and does not restore old sessions.</p>'
            body+='<p><a href="/members/sessions">View local sign-in totals</a></p>'
            member_rows=[]
            for row in rows:
                control='Not managed here'
                password_control='Not managed here'
                if row['role'] in {'analyst','viewer'}:
                    change='disable' if row['active'] else 'enable'
                    control=self._form('/members/'+e(row['id'])+'/access',change.capitalize()+' '+row['username'],
                        '<input type="hidden" name="access" value="'+change+'"><label><input type="checkbox" name="confirm" value="yes" required> Confirm '+change+' access for '+e(row['username'])+'</label>')
                    password_control=self._form('/members/'+e(row['id'])+'/password','Reset '+row['username']+' password',
                        '<label>New password (at least 16 characters)<input name="password" type="password" autocomplete="new-password" required minlength="16" maxlength="1024"></label>'
                        '<label>Confirm new password<input name="confirm_password" type="password" autocomplete="new-password" required minlength="16" maxlength="1024"></label>'
                        '<label><input type="checkbox" name="confirm" value="yes" required> Revoke this member’s existing sessions</label>')
                federated='<a href="/members/'+e(row['id'])+'/oidc">Configure sign-in mapping</a>'
                actions=''
                if row['role'] in {'analyst','viewer'}:
                    actions=('<details><summary>Access</summary>'+control+'</details>'
                             '<details><summary>Password recovery</summary>'+password_control+'</details>')
                member_rows.append('<li><div><b>'+e(row['username'])+'</b><small>'+e(row['role'])+
                    (' · Active' if row['active'] else ' · Disabled')+'</small></div>'+actions+federated+'</li>')
            body+='<ul class="member-list">'+''.join(member_rows)+'</ul>'
            body+=self._form('/members/create','Add team member','<label>Username<input name="username" required maxlength="64"></label><label>Initial password (at least 16 characters)<input name="password" type="password" autocomplete="new-password" required minlength="16" maxlength="1024"></label><label>Role<select name="role"><option value="analyst">Analyst</option><option value="viewer">Viewer</option></select></label>')
            return '200 OK',self._page('Team members',body,principal),[]
        mcp_path=re.fullmatch('/mcp(?:/(register|refresh|revoke))?(?:/('+ID+'))?',path)
        template_revoke=re.fullmatch('/mcp/template/('+ID+')/revoke',path)
        if mcp_path or path=='/mcp/template/create' or template_revoke:
            from gabriel.identity.mcp_gateway import McpGateway,parse_arguments_json
            if self._provider_vault is None: raise AccessDenied('provider_vault_not_configured')
            operation,connection_id=mcp_path.groups() if mcp_path else (None,None)
            template_id=template_revoke[1] if template_revoke else None
            if path=='/mcp/template/create':operation='create_template'
            if template_revoke:operation='revoke_template'
            if operation in {'register','refresh','revoke','create_template','revoke_template'} and principal.role not in {'owner','admin'}:
                raise AccessDenied('operation_not_permitted')
            gateway=McpGateway(self._provider_vault)
            if method=='POST':
                if operation=='register':
                    expected={'csrf','name','endpoint','roles','bearer_token'}
                    if set(fields)!=expected: raise AccessDenied('invalid_mcp_form')
                    gateway.register(self._token,fields['name'],fields['endpoint'],fields['roles'],bearer_token=fields['bearer_token'] or None)
                elif operation=='refresh' and connection_id:
                    if set(fields)!={'csrf'}: raise AccessDenied('invalid_mcp_form')
                    gateway.refresh(self._token,connection_id)
                elif operation=='revoke' and connection_id:
                    if set(fields)!={'csrf'}: raise AccessDenied('invalid_mcp_form')
                    gateway.revoke(self._token,connection_id)
                elif operation=='create_template':
                    expected={'csrf','connection_id','name','tool','arguments','confirm'}
                    if set(fields)!=expected or fields['confirm']!='yes': raise AccessDenied('explicit_mcp_template_required')
                    gateway.create_template(self._token,fields['connection_id'],fields['name'],fields['tool'],
                        parse_arguments_json(fields['arguments']),approved=True)
                elif operation=='revoke_template' and template_id:
                    if (set(fields)!={'csrf','digest','confirm'} or fields['confirm']!='yes'
                            or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                        raise AccessDenied('explicit_mcp_template_revocation_required')
                    gateway.revoke_template(self._token,template_id,fields['digest'])
                else: raise AccessDenied('invalid_mcp_route')
                return '303 See Other',b'',[('Location','/mcp')]
            if method!='GET' or operation or connection_id or template_id or path!='/mcp': raise AccessDenied('workbench_route_denied')
            rows=gateway.list(self._token)
            templates=gateway.list_templates(self._token)
            body='<p>Only HTTPS MCP endpoints with explicitly read-only tool annotations are admitted. Gabriel stores bearer credentials encrypted, keeps tool manifests bounded, strips sensitive fields from results, and never forwards browser cookies, auth headers or raw page contents through this gateway.</p>'
            body+='<div class="notice">MCP tools are untrusted input. A connection is not usable until its manifest is refreshed and its tool is explicitly marked read-only. Write, destructive and action-oriented tools are rejected. Specialists can use only the fixed read templates approved here; they cannot choose a server, tool or argument value.</div>'
            body+=table(['Connection','Status','Roles','Tools','Manifest','Last checked'],[(e(row['name'])+'<br><small>'+e(row['endpoint'])+'</small>',e(row['status']),e(', '.join(row['roles'])),e(str(row['tool_count'])+': '+', '.join(row['tools']) if row['tools'] else '0'),e(row['tool_manifest_digest'] or '—'),e(row['checked_at'] or '—')) for row in rows]) if rows else '<div class="empty-state"><span class="empty-mark">⇄</span><h2>No MCP connections yet</h2><p>Start with a read-only, vendor-neutral source such as a SIEM, identity, cloud or ticketing context server.</p></div>'
            if templates:
                def template_state(row):
                    if row['revoked']:return 'Revoked'
                    if row['connection_revoked'] or row['connection_status']!='ready':return 'Unavailable: connection '+e(row['connection_status'])
                    return 'Active'
                body+='<h2>Approved fixed reads</h2><p>These immutable name/tool/argument bindings are the only MCP reads specialists can request. Arguments must not contain credentials or case-specific values; create a new template instead of editing one.</p>'
                body+=table(['Template','Connection','Tool','Fixed arguments','Digest','State'],[(
                    e(row['name']),e(row['connection_name']),e(row['tool']),
                    '<code>'+e(json.dumps(row['arguments'],sort_keys=True,separators=(',',':'),ensure_ascii=False))+'</code>' if row['arguments'] is not None else 'Restricted to owner/admin review',
                    '<code>'+e(row['argument_digest'])+'</code>',template_state(row)) for row in templates])
            if principal.role in {'owner','admin'}:
                body+=self._form('/mcp/register','Register read-only MCP connection','<label>Name<input name="name" maxlength="64" pattern="[a-z][a-z0-9_.-]{2,63}" required></label><label>HTTPS endpoint<input name="endpoint" type="url" placeholder="https://host.example/mcp" maxlength="512" required></label><label>Specialist roles (comma-separated)<input name="roles" placeholder="alert_triage,threat_hunting" maxlength="512" required></label><label>Bearer token (optional; encrypted at rest)<input name="bearer_token" type="password" autocomplete="new-password" maxlength="8192"></label>')
                for row in rows:
                    if not row['revoked']:
                        body+=self._form('/mcp/refresh/'+e(row['id']),'Refresh '+e(row['name'])+' manifest')
                        body+=self._form('/mcp/revoke/'+e(row['id']),'Revoke '+e(row['name']))
                    if row['status']=='ready' and row['tools'] and not row['revoked']:
                        options=''.join('<option value="'+e(tool)+'">'+e(tool)+'</option>' for tool in row['tools'])
                        schema_items=''.join('<li><strong>'+e(tool['name'])+'</strong>: '+e(tool.get('description',''))
                            +' <code>'+e(json.dumps(tool.get('inputSchema'),sort_keys=True,separators=(',',':'),ensure_ascii=False))+'</code>'
                            +(' <span class="badge">output schema declared</span>' if 'outputSchema' in tool else ' <span class="badge">output schema absent</span>')+'</li>'
                            for tool in row['tool_manifest'])
                        schema_review=('<details><summary>Review admitted input/output schema bounds before approval</summary><ul>'+schema_items+'</ul></details>')
                        template_fields=('<input type="hidden" name="connection_id" value="'+e(row['id'])+'">'
                            '<label>Template name<input name="name" maxlength="64" pattern="[a-z][a-z0-9_.-]{2,63}" required></label>'
                            '<label>Read-only tool<select name="tool" required>'+options+'</select></label>'
                            '<label>Fixed arguments JSON<textarea name="arguments" maxlength="4096" required>{}</textarea></label>'
                            '<label><input type="checkbox" name="confirm" value="yes" required> I approve this exact fixed read for the scoped specialists. It contains no credentials or model-controlled values.</label>')
                        body+=schema_review
                        body+=self._form('/mcp/template/create','Approve fixed read for '+e(row['name']),template_fields)
                for row in templates:
                    if not row['revoked']:
                        body+=self._form('/mcp/template/'+e(row['id'])+'/revoke','Revoke fixed read '+e(row['name']),
                            '<input type="hidden" name="digest" value="'+e(row['argument_digest'])+'"><label><input type="checkbox" name="confirm" value="yes" required> Stop future specialist use of this exact fixed read. In-flight external results cannot be recalled.</label>')
            return '200 OK',self._page('MCP connections',body,principal),[]
        if path in {'/personal-providers','/personal-providers/save','/personal-providers/revoke'}:
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('personal_provider_writer_required')
            if self._provider_vault is None:raise AccessDenied('provider_vault_not_configured')
            from gabriel.identity.personal_providers import PersonalProviders
            providers=PersonalProviders(self._provider_vault)
            if method=='POST':
                expected={'csrf','provider','api_key'} if path.endswith('/save') else ({'csrf','provider'} if 'provider' in fields else {'csrf'})
                if path=='/personal-providers' or set(fields)!=expected:raise AccessDenied('invalid_personal_provider_form')
                if path.endswith('/save'):
                    if fields['provider'] not in {'openrouter','deepinfra'}:raise AccessDenied('invalid_personal_provider_form')
                    providers.configure(self._token,fields['provider'],fields['api_key'])
                else:providers.revoke(self._token,fields.get('provider','openrouter'))
                return '303 See Other',b'',[('Location','/personal-providers')]
            if method!='GET' or path!='/personal-providers':raise AccessDenied('workbench_route_denied')
            rows=providers.status(self._token)
            body='<p>Your personal provider keys are encrypted in the database and can only be used by your own signed-in agent runs. Organization keys remain separate. No automatic fallback or shared development key is used.</p>'
            body+='<p>OpenRouter requires its dedicated $18/month funding check. DeepInfra keys must permit the read-only account rate-limit endpoint; validation checks only authenticated metadata shape. Inference, external balance, retention terms and model quality are not verified. Organization spending limits still apply. Adding a key does not admit an unqualified model.</p>'
            if self._free_e2 and principal.role=='owner':
                body=('<section><h2>Free AI Only</h2><p>Groq and Cloudflare Workers AI · 13 specialists · E2 evaluation</p>'
                      '<a href="/personal-providers/free">Manage free providers and usage →</a></section><h2>Case providers</h2>'+body)
            choices=(('openrouter','OpenRouter'),('deepinfra','DeepInfra'))
            body+=provider_readiness(rows,choices,personal=True)
            body+='<p>A saved key and a listed route do not make a case ready. Run preflight from case chat to check the exact route, model, permissions and spending limits.</p>'
            for provider,label in choices:
                body+=self._form('/personal-providers/save','Save and check my '+label+' key','<input type="hidden" name="provider" value="'+provider+'"><label>Personal '+label+' API key<input type="password" name="api_key" autocomplete="off" maxlength="512" required></label>')
                body+=self._form('/personal-providers/revoke','Revoke my '+label+' key','<input type="hidden" name="provider" value="'+provider+'"><p>Future dispatches using this key will be denied.</p>')
            return '200 OK',self._page('My AI key',body,principal),[]
        tool_path=re.fullmatch('/cases/('+ID+')/tools',path)
        if tool_path:
            if method!='POST' or principal.role not in {'owner','admin','analyst'}:raise AccessDenied('operation_not_permitted')
            if set(fields)!={'csrf','request_id','input_evidence_id','role_tool','approved'} or fields['approved']!='yes':raise AccessDenied('tool_analysis_consent_required')
            from gabriel.identity.investigation_tools import inspect
            parts=fields['role_tool'].split('/')
            if len(parts)!=2:raise AccessDenied('invalid_tool_selection')
            case_id=tool_path.group(1)
            result=inspect(self.service,self._token,case_id,fields['input_evidence_id'],parts[0],parts[1],fields['request_id'],vault=self._provider_vault)
            body='<p>Local tool report saved. No model call was made. Review tool status, coverage and limits before drawing conclusions.</p><p><a href="/cases/'+case_id+'/evidence/'+e(result['report_evidence_id'])+'">Review encrypted tool report</a> · <a href="/cases/'+case_id+'/agents">Back to specialists and tools</a></p>'
            return '200 OK',self._page('Investigation tool report',body,principal),[]
        activity_path=re.fullmatch('/cases/('+ID+')/gabriel/activity(?:/run/('+ID+')|(?:/search/([A-Za-z0-9_-]{1,108}))?(?:/after/('+ID+'))?)(?:/(status))?',path)
        if activity_path:
            from gabriel.identity import hermes_supervisor as hermes
            from gabriel.identity.specialist_contracts import ROLES
            case_id,focus,search_token,after,operation=activity_path.groups()
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('operation_not_permitted')
            if method=='POST':
                if focus or search_token or after or set(fields)!={'csrf','search'}:raise AccessDenied('invalid_hermes_history_search_form')
                search=fields['search'].strip()
                hermes.history_page(self.service,self._token,case_id,search=search)
                token=base64.urlsafe_b64encode(search.encode('utf-8')).decode('ascii').rstrip('=')
                return '303 See Other',b'',[('Location','/cases/'+case_id+'/gabriel/activity'+('/search/'+token if token else ''))]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            search=''
            if search_token:
                try:
                    search=base64.urlsafe_b64decode(search_token+'='*((-len(search_token))%4)).decode('utf-8')
                except (ValueError,UnicodeError):raise AccessDenied('invalid_hermes_history_search') from None
            page=hermes.history_page(self.service,self._token,case_id,after=after,search=search,
                run_id=focus,include_evidence=operation!='status')
            records=page['runs']
            states=[activity_status(record,ROLES) for record in records]
            if operation=='status':
                from datetime import datetime,timezone
                data=json.dumps(dict(checked_at=datetime.now(timezone.utc).isoformat(),runs=states,
                    next_after=page['next_after'],truncated=page['truncated'])).encode()
                return '200 OK',data,[('Content-Type','application/json')]
            base='/cases/'+case_id+'/gabriel'
            activity_url=path
            body='<nav class="case-links" aria-label="Gabriel case tabs"><a href="'+base+'"><strong>Chat with Gabriel</strong><span>Ask about this case and review Gabriel’s evidence-linked answer.</span></a><a href="'+base+'/activity" aria-current="page"><strong>Live activity</strong><span>Watch the supervisor and delegated specialists update.</span></a></nav>'
            snapshot=self.service.get_case(self._token,case_id)
            sources=source_health(self.service,self._token,case_id)
            body+='<div class="run-controls"><button type="button" id="live-updates" aria-pressed="false" hidden>Live updates</button><p id="live-updates-status" role="status">Live updates paused.</p><p id="live-updates-checked">This is the snapshot from when you opened the page.</p><p><a href="'+activity_url+'">Refresh activity</a></p></div>'
            if records and records[0]['requested_by']==str(principal.user_id) and records[0]['state'] in ACTIVE_RUN_STATES:
                body+=self._form(base+'/'+e(records[0]['id'])+'/stop','Stop this investigation')
            body+=guardian_ui.room('/cases/'+case_id,records,states,sources,self._form,
                snapshot['case']['state']=='open',self._browser_pairing.enabled)
            body+='<h2 id="run-history">Run history</h2><p>The room shows the first run on this page. Choose another run to focus it. Live updates check saved run states every three seconds while visible. Refresh for new runs, evidence and browser sessions.</p>'
            body+=self._form(base+'/activity','Search run history','<label>Username, model, or run state contains<input name="search" maxlength="80" value="'+e(search)+'" autocomplete="off"></label>')
            body+='<div id="live-updates-results">'
            if not states and not search and not after:body+='<div class="empty-state"><h2>No Gabriel activity yet</h2><p>Start a question in Chat with Gabriel to see the saved run state here.</p><p><a href="'+base+'">Open Chat with Gabriel</a></p></div>'
            for record,state in zip(records,states):
                run=e(state['id'])
                body+='<section data-run id="run-'+run+'"><h2>'+e(record.get('question') or 'Gabriel investigation')+'</h2><p>Started by '+e(record['username'])+' · State: <span data-run-state>'+e(state['state'])+'</span> · Run '+run+' · Updated <time data-run-time>'+e(state['updated_at'])+'</time></p>'
                body+='<p><a href="'+base+'/activity/run/'+run+'">Focus this run in the activity room</a></p>'
                body+=table(['Specialist','Run state'],[(e(role.replace('_',' ')),'<span data-specialist="'+e(role)+'">'+e(label)+'</span>') for role,label in state['specialists'].items()])
                report=state['report_evidence_id']
                body+='<p'+('' if report else ' hidden')+'><a data-saved-report'+(' href="/cases/'+case_id+'/evidence/'+e(report)+'"' if report else '')+'>Review Gabriel’s saved report</a></p>'
                body+=saved_run_evidence(case_id,record)
                body+='<p><a href="'+base+'/'+run+'/turn">Open this run in Chat with Gabriel</a></p>'
                if record is not records[0] and record['requested_by']==str(principal.user_id) and record['state'] in ACTIVE_RUN_STATES:body+=self._form(base+'/'+run+'/stop','Stop this investigation')
                body+='</section>'
            if not records and (search or after):body+='<p>No investigation runs match this search on this page.</p>'
            if after:body+='<p><a href="'+base+'/activity'+('/search/'+search_token if search_token else '')+'">Back to first page</a></p>'
            if page['next_after']:body+='<p><a href="'+base+'/activity'+('/search/'+search_token if search_token else '')+'/after/'+e(page['next_after'])+'">Next run history page</a></p>'
            return '200 OK',self._page('Gabriel live activity',body+'</div>',principal),[]
        search_drafts_path=re.fullmatch('/cases/('+ID+')/search-drafts(?:/('+ID+'))?',path)
        if search_drafts_path:
            from gabriel.identity.search_drafts import SearchDraftService
            case_id,draft_id=search_drafts_path.groups()
            drafts=SearchDraftService(self.service._dsn,self.service.store)
            base='/cases/'+case_id+'/search-drafts'
            if principal.role not in {'owner','admin','analyst'}:
                raise AccessDenied('search_draft_role_denied')
            if method=='POST':
                required={'csrf','request_id','source_label','purpose','query_text'}
                if draft_id or set(fields)!=required:
                    raise AccessDenied('search_draft_submission_invalid')
                item=drafts.save(self._token,case_id,fields['request_id'],source_label=fields['source_label'],
                    purpose=fields['purpose'],query_text=fields['query_text'])
                return '303 See Other',b'',[('Location',base+'/'+item['id'])]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            case=self.service.get_case(self._token,case_id)['case']
            body='<p><a href="/cases/'+e(case_id)+'">Return to case</a></p><p class="notice">Search drafts are saved only inside Gabriel. They are encrypted at rest and never sent to a console, executed, or treated as evidence. Revise by saving a new draft.</p>'
            if draft_id:
                item=drafts.read(self._token,draft_id)
                if item['case_id']!=case_id:raise AccessDenied('search_draft_not_accessible')
                body+='<h2>'+e(item['source_label'])+'</h2><p>Saved '+e(item['created_at'])+' by '+e(item['created_by'])+'</p><p><strong>Purpose:</strong> '+e(item['purpose'])+'</p>'
                body+='<p>State: saved local draft · Execution: unavailable · Sent externally: no</p>'
                syntax=item['syntax_review']
                syntax_copy={'syntax_valid_subset':'Matches Gabriel’s narrow canonical-event syntax subset; no vendor engine was tested.',
                    'invalid_syntax':'Does not match the supported syntax subset; kept as inert draft text.',
                    'not_supported':'No local syntax check is available for this format; kept as inert draft text.'}
                body+='<p><strong>Local syntax review:</strong> '+e(syntax_copy.get(syntax['status'],'Not checked'))+'</p>'
                body+='<pre>'+e(item['query_text'])+'</pre>'
                body+='<p>Digest: '+e(item['digest'])+'</p><p><a href="'+base+'">Back to search drafts</a></p>'
                return '200 OK',self._page('Saved search draft',body,principal),[]
            records=drafts.list_for_case(self._token,case_id)
            syntax_labels={'syntax_valid_subset':'subset match; engine untested',
                'invalid_syntax':'not in subset','not_supported':'not checked'}
            body+=table(['Source label','Purpose','Saved','Local syntax','State'],[(e(row['source_label']),e(row['purpose']),
                '<a href="'+base+'/'+e(row['id'])+'">'+e(row['created_at'])+'</a>',
                e(syntax_labels.get(row['syntax_review']['status'],'not checked')),
                'draft only · not sent') for row in records]) if records else '<p>No search drafts have been saved for this case.</p>'
            if case['state']=='open':
                form='<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Source label<input name="source_label" maxlength="80" pattern="[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}" required></label><label>Purpose<textarea name="purpose" maxlength="300" required></textarea></label><label>Proposed query text<textarea name="query_text" maxlength="4096" required></textarea></label><p>This creates a private draft only. Do not include credentials, tokens, or one-time codes.</p>'
                body+=self._form(base,'Save local draft',form)
            return '200 OK',self._page('Search drafts',body,principal),[]
        detection_path=re.fullmatch('/cases/('+ID+')/detection-proposals(?:/('+ID+'))?',path)
        if detection_path:
            from gabriel.identity.detection_proposals import DetectionProposalService
            case_id,proposal_id=detection_path.groups()
            proposals=DetectionProposalService(self.service._dsn,self.service.store)
            base='/cases/'+case_id+'/detection-proposals'
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('detection_proposal_role_denied')
            if method=='POST':
                if proposal_id:
                    if (principal.role not in {'owner','admin'} or set(fields)!={'csrf','digest','decision','rationale'}
                            or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                        raise AccessDenied('detection_proposal_review_required')
                    proposals.decide(self._token,proposal_id,fields['digest'],fields['decision'],fields['rationale'])
                    return '303 See Other',b'',[('Location',base+'/'+proposal_id)]
                required={'csrf','request_id','rule_name','rule_format','rule_text','hypothesis','expected_behavior',
                    'benign_alternative','test_plan','evidence_id'}
                if set(fields)!=required:raise AccessDenied('detection_proposal_submission_required')
                inventory=self.service.evidence_inventory(self._token,case_id,state='ready')
                known={row['id'] for row in inventory['entries']}
                selected=[value.strip() for value in fields['evidence_id'].split(',') if value.strip()]
                if not 1<=len(selected)<=8 or any(value not in known for value in selected):
                    raise AccessDenied('detection_proposal_evidence_selection_invalid')
                item=proposals.propose(self._token,case_id,fields['request_id'],rule_name=fields['rule_name'],
                    rule_format=fields['rule_format'],rule_text=fields['rule_text'],hypothesis=fields['hypothesis'],
                    expected_behavior=fields['expected_behavior'],benign_alternative=fields['benign_alternative'],
                    test_plan=fields['test_plan'],evidence_ids=selected)
                return '303 See Other',b'',[('Location',base+'/'+item['id'])]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            case=self.service.get_case(self._token,case_id)['case']
            body='<p><a href="/cases/'+e(case_id)+'">Return to case</a></p><p class="notice">Detection changes are local proposals for distinct human review. Gabriel checks only a narrow canonical-event syntax subset for Sigma, KQL, SPL and EQL; free-form query text is not checked. No rule is tested in a detection engine, sent to a console or deployed. Accepting a proposal records planning review only.</p>'
            if proposal_id:
                item=proposals.read(self._token,proposal_id)
                if item['case_id']!=case_id:raise AccessDenied('detection_proposal_not_accessible')
                payload=item['payload']
                body+='<h2>'+e(payload['rule_name'])+'</h2><p>Format: '+e(payload['format'])+' · State: '+e(item['state'])+'</p>'
                body+='<p><strong>Hypothesis:</strong> '+e(payload['hypothesis'])+'</p><p><strong>Expected behavior:</strong> '+e(payload['expected_behavior'])+'</p>'
                body+='<p><strong>Benign alternative:</strong> '+e(payload['benign_alternative'])+'</p><p><strong>Test plan:</strong> '+e(payload['test_plan'])+'</p>'
                body+='<h3>Proposed rule text · not validated</h3><pre>'+e(payload['rule_text'])+'</pre>'
                body+=table(['Bound evidence','Digest','Custody'],[(e(row['id']),e(row['digest']),e(row['custody_head'])) for row in payload['evidence']])
                body+='<p>Source evidence current: '+('yes' if item['evidence_current'] else 'no; review is blocked')+' · Local syntax subset: '+e(item['syntax_review']['status'])+' · Detection engine validation: not executed · Deployment: unavailable.</p>'
                if item['decision']:
                    body+='<p>Reviewed by '+e(item['decision']['reviewer_id'])+': '+e(item['decision']['decision'])+' · '+e(item['decision']['rationale'])+'</p>'
                elif item['state']=='draft_submitted' and principal.role in {'owner','admin'} and item['requested_by']!=str(principal.user_id) and item['evidence_current']:
                    body+=self._form(base+'/'+proposal_id,'Review for planning only','<input type="hidden" name="digest" value="'+e(item['digest'])+'"><label>Decision<select name="decision"><option value="accept_for_planning">Accept for planning</option><option value="decline">Decline</option></select></label><label>Review rationale<textarea name="rationale" maxlength="400" required></textarea></label><p>This decision does not validate, send or deploy the rule.</p>')
                body+='<p><a href="'+base+'">Return to detection proposals</a></p>'
                return '200 OK',self._page('Detection change proposal',body,principal),[]
            records=proposals.list_for_case(self._token,case_id)
            body+=table(['Rule name','Format','State','Created','Expires','Source records'],[(e(row['payload']['rule_name']),e(row['payload']['format']),
                '<a href="'+base+'/'+e(row['id'])+'">'+e(row['state'])+'</a>',e(row['created_at']),e(row['expires_at']),str(len(row['payload']['evidence'])))
                for row in records]) if records else '<p>No detection change proposals for this case.</p>'
            inventory=self.service.evidence_inventory(self._token,case_id,state='ready')
            if case['state']=='open' and inventory['entries']:
                options=''.join('<option value="'+e(row['id'])+'">'+e(row['recorded_at'])+' · '+e(row['source_kind'])+' · '+e(row['id'])+'</option>' for row in inventory['entries'])
                form='<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Rule name<input name="rule_name" maxlength="80" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,79}" required></label><label>Format<select name="rule_format"><option value="sigma_yaml">Sigma YAML</option><option value="kql">KQL subset</option><option value="spl">SPL subset</option><option value="eql">EQL subset</option><option value="query_text">Free-form query text</option></select></label><label>Hypothesis<textarea name="hypothesis" maxlength="600" required></textarea></label><label>Expected behavior<textarea name="expected_behavior" maxlength="600" required></textarea></label><label>Benign alternative<textarea name="benign_alternative" maxlength="600" required></textarea></label><label>Test plan<textarea name="test_plan" maxlength="600" required></textarea></label><label>Proposed rule text<textarea name="rule_text" maxlength="16384" required></textarea></label><label>Case evidence<select name="evidence_id" required>'+options+'</select></label><p>The proposal expires after 30 minutes. Syntax checks recognize only a narrow local canonical-event subset; they do not prove console or engine compatibility. Do not include credentials or copied production identifiers.</p>'
                body+=self._form(base,'Submit detection change for review',form)
            return '200 OK',self._page('Detection change proposals',body,principal),[]
        response_path=re.fullmatch('/cases/('+ID+')/responses(?:/('+ID+'))?',path)
        if response_path:
            from gabriel.identity.response_proposals import ResponseProposalService
            case_id,proposal_id=response_path.groups()
            responses=ResponseProposalService(self.service._dsn,self.service.store)
            base='/cases/'+case_id+'/responses'
            if method=='POST':
                if proposal_id:
                    if (principal.role not in {'owner','admin'} or set(fields)!={'csrf','digest','decision','rationale'}
                            or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                        raise AccessDenied('response_proposal_review_required')
                    decision=responses.decide(self._token,proposal_id,fields['digest'],fields['decision'],fields['rationale'])
                    return '303 See Other',b'',[('Location',base+'/'+proposal_id)]
                required={'csrf','request_id','operation','target_reference','rationale','expected_effect',
                          'preconditions','dependencies','rollback','verification','evidence_id'}
                if principal.role not in {'owner','admin','analyst'} or set(fields)!=required:
                    raise AccessDenied('response_proposal_submission_required')
                inventory=self.service.evidence_inventory(self._token,case_id,state='ready')
                known={row['id'] for row in inventory['entries']}
                selected=[value.strip() for value in fields['evidence_id'].split(',') if value.strip()]
                if len(selected)!=1 or selected[0] not in known:
                    raise AccessDenied('response_proposal_evidence_selection_invalid')
                result=responses.propose(self._token,case_id,fields['request_id'],operation=fields['operation'],
                    target_reference=fields['target_reference'],rationale=fields['rationale'],
                    expected_effect=fields['expected_effect'],preconditions=[v for v in fields['preconditions'].splitlines() if v.strip()],
                    dependencies=[v for v in fields['dependencies'].splitlines() if v.strip()],rollback=fields['rollback'],
                    verification=fields['verification'],evidence_ids=selected)
                return '303 See Other',b'',[('Location',base+'/'+result['id'])]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            case=self.service.get_case(self._token,case_id)['case']
            if principal.role=='viewer':raise AccessDenied('response_proposal_role_denied')
            body='<p><a href="/cases/'+e(case_id)+'">Return to case</a></p><p class="notice">Response proposals are planning records only. Accepting a proposal records review of the plan inside Gabriel; this workbench has no external execution path.</p>'
            if proposal_id:
                item=responses.read(self._token,proposal_id)
                if item['case_id']!=case_id:raise AccessDenied('response_proposal_not_accessible')
                payload=item['payload']
                body+='<h2>'+e(payload['operation'].replace('_',' ').title())+'</h2><p>State: '+e(item['state'])+' · Target type: '+e(payload['target_type'])+' · Target reference: '+e(payload['target_reference'])+'</p>'
                body+='<p><strong>Rationale:</strong> '+e(payload['rationale'])+'</p><p><strong>Expected effect:</strong> '+e(payload['expected_effect'])+'</p>'
                body+='<p><strong>Preconditions:</strong> '+e('; '.join(payload['preconditions']))+'</p><p><strong>Dependencies:</strong> '+e('; '.join(payload['dependencies']))+'</p>'
                body+='<p><strong>Rollback:</strong> '+e(payload['rollback'])+'</p><p><strong>Verification:</strong> '+e(payload['verification'])+'</p>'
                body+=table(['Bound evidence','Digest','Custody'],[(e(v['id']),e(v['digest']),e(v['custody_head'])) for v in payload['evidence']])
                body+='<p>Evidence current: '+('yes' if item['evidence_current'] else 'no; proposal cannot be accepted for planning')+' · External action authorized: no · Execution: unavailable.</p>'
                if item['decision']:
                    body+='<p>Reviewed by '+e(item['decision']['reviewer_id'])+': '+e(item['decision']['decision'])+' · '+e(item['decision']['rationale'])+'</p>'
                elif item['state']=='draft_submitted' and principal.role in {'owner','admin'} and item['requested_by']!=str(principal.user_id) and item['evidence_current']:
                    body+=self._form(base+'/'+proposal_id,'Review for planning only','<input type="hidden" name="digest" value="'+e(item['digest'])+'"><label>Decision<select name="decision"><option value="accept_for_planning">Accept for planning</option><option value="decline">Decline</option></select></label><label>Review rationale<textarea name="rationale" maxlength="400" required></textarea></label><p>Acceptance does not authorize or perform any action.</p>')
                body+='<p><a href="'+base+'">Return to response proposals</a></p>'
                return '200 OK',self._page('Response proposal',body,principal),[]
            records=responses.list_for_case(self._token,case_id)
            body+=table(['Operation','Target','State','Created','Expires','Source evidence'],[(e(row['payload']['operation']),e(row['payload']['target_reference']),'<a href="'+base+'/'+e(row['id'])+'">'+e(row['state'])+'</a>',e(row['created_at']),e(row['expires_at']),str(len(row['payload']['evidence']))) for row in records]) if records else '<p>No response proposals for this case.</p>'
            inventory=self.service.evidence_inventory(self._token,case_id,state='ready')
            if case['state']=='open' and inventory['entries']:
                options=''.join('<option value="'+e(row['id'])+'">'+e(row['recorded_at'])+' · '+e(row['source_kind'])+' · '+e(row['id'])+'</option>' for row in inventory['entries'])
                form='<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Proposed operation<select name="operation"><option value="contain_endpoint">Contain endpoint</option><option value="suspend_account">Suspend account</option><option value="block_indicator">Block indicator</option><option value="isolate_cloud_resource">Isolate cloud resource</option><option value="restore_service">Restore service</option></select></label><label>Exact target reference<input name="target_reference" maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}" required></label><label>Rationale<textarea name="rationale" maxlength="400" required></textarea></label><label>Expected effect<textarea name="expected_effect" maxlength="400" required></textarea></label><label>Preconditions (one per line)<textarea name="preconditions" maxlength="2048" required></textarea></label><label>Dependencies (one per line)<textarea name="dependencies" maxlength="2048" required></textarea></label><label>Rollback plan<textarea name="rollback" maxlength="400" required></textarea></label><label>Verification plan<textarea name="verification" maxlength="400" required></textarea></label><label>Case evidence<select name="evidence_id" required>'+options+'</select></label><p>The record expires after 30 minutes. It is not sent to a console or provider.</p>'
                body+=self._form(base,'Submit response plan for review',form)
            body+='<p>Planning review preserves exact target, evidence and recovery details. A separate future product phase would be required for any execution.</p>'
            return '200 OK',self._page('Response proposals',body,principal),[]
        model_answer_route=re.fullmatch('/cases/('+ID+')/model-answers/('+ID+')',path)
        if model_answer_route:
            case_id,evidence_id=model_answer_route.groups()
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('operation_not_permitted')
            if method=='POST':
                answer=self._save_model_answer_review(case_id,fields)
                return '303 See Other',b'',[('Location','/cases/'+case_id+'/model-answers/'+str(answer['evidence_id']))]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            body='<p><a href="/cases/'+case_id+'/gabriel">Return to the case chat</a> · <a href="/cases/'+case_id+'/agents">Return to specialist results</a></p>'
            body+=model_answer_review_content(self,case_id,evidence_id)
            return '200 OK',self._page('Review model answer',body,principal),[]
        hermes_path=re.fullmatch('/cases/('+ID+')/(?:hermes|gabriel)(?:/('+ID+')/(resume|stop|turn))?',path)
        if hermes_path:
            from gabriel.identity import browser_hermes,hermes_supervisor as hermes
            case_id,run_id,operation=hermes_path.groups()
            if run_id and (method=='GET')!=(operation=='turn'):raise AccessDenied('workbench_route_denied')
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('operation_not_permitted')
            snapshot=self.service.get_case(self._token,case_id)
            base='/cases/'+case_id+'/gabriel'
            body='<p>Gabriel’s investigation supervisor checks readiness, assigns relevant specialists and reports their progress. Each specialist has its own context and tools. Response actions require a separate analyst decision.</p>'
            if self._browser_pairing.enabled and principal.role!='viewer':
                body+='<p><a href="/cases/'+case_id+'/connect-tab">Connect a browser tab</a></p>'
            body+='<nav class="case-links" aria-label="Gabriel case tabs"><a href="'+base+'" aria-current="page"><strong>Chat with Gabriel</strong><span>Ask a question about this case and receive an evidence-linked response.</span></a><a href="'+base+'/activity"><strong>Live activity</strong><span>Watch the supervisor and delegated specialists update.</span></a></nav>'
            state=hermes.readiness()
            body+='<p>Supervisor model: '+e(state['model'])+' · '+e(state['qualification'].replace('_',' '))+'</p>'
            selected_input=None
            draft_question=''
            selected_tabs=set()
            if method=='POST':
                if fields.get('review_operation')=='submit':
                    if run_id or operation:raise AccessDenied('invalid_model_review_form')
                    answer=self._save_model_answer_review(case_id,fields)
                    return '303 See Other',b'',[('Location','/cases/'+case_id+'/model-answers/'+str(answer['evidence_id']))]
                if not run_id and fields.get('operation')=='draft':
                    if (set(fields)!={'csrf','operation','question','focus_role'} or
                            fields['focus_role'] not in ('',*guardian_ui.TEAM) or
                            not 1<=len(fields['question'].strip())<=900 or snapshot['case']['state']!='open'):
                        raise AccessDenied('invalid_hermes_form')
                    role=fields['focus_role']
                    prefix=('Please consider the '+guardian_ui.label(role)+' perspective. ') if role else ''
                    draft_question=prefix+fields['question'].strip()
                    body+='<p class="notice">Draft only · No model request sent. Select eligible evidence and review the provider and scope below.</p><blockquote>'+e(draft_question)+'</blockquote>'
                    if not any(r['state']=='ready' and r['storage_state']=='active' for r in snapshot['evidence']):
                        body+='<p>No eligible evidence yet. <a href="/cases/'+case_id+'">Open the case to add evidence</a></p>'
                    result=dict(state='Draft ready for review')
                elif not run_id and fields.get('operation')=='prepare_tabs':
                    if set(fields)!={'csrf','operation','selected_leases'}:raise AccessDenied('invalid_hermes_form')
                    leases=selected_hermes_leases(fields['selected_leases'])
                    if not leases:raise AccessDenied('invalid_hermes_tab_selection')
                    prepared=browser_hermes.prepare(self.service,self._token,case_id,leases)
                    selected_input=prepared['facts_evidence_id']
                    selected_tabs=set(prepared['selected_leases'])
                    result=dict(state='Selected tab receipts prepared. No model call was made.')
                    body+='<p><a href="/cases/'+case_id+'/evidence/'+e(prepared['facts_evidence_id'])+'">Review the frozen capture integrity and visibility evidence</a></p>'
                    snapshot=self.service.get_case(self._token,case_id)
                else:
                    if self._provider_vault is None:raise AccessDenied('provider_vault_not_configured')
                    if run_id:
                        if set(fields)!={'csrf'}:raise AccessDenied('invalid_hermes_form')
                        result=hermes.stop(self.service,self._token,run_id) if operation=='stop' else hermes.resume(self.service,self._provider_vault,self._token,run_id)
                    else:
                        required={'csrf','request_id','input_evidence_id','model','specialist_model','key_scope','selected_leases','operation','question'}
                        provider_fields={'provider','specialist_provider'}
                        submitted=set(fields)-{'approved'}
                        if submitted!=required and submitted!=required|provider_fields:raise AccessDenied('invalid_hermes_form')
                        leases=selected_hermes_leases(fields['selected_leases'])
                        options=dict(model=fields['model'],provider=fields.get('provider','openrouter'),specialist_model=fields['specialist_model'],specialist_provider=fields.get('specialist_provider','openrouter'),key_scope=fields['key_scope'],lease_ids=leases)
                        if fields['operation']=='preflight':
                            result=hermes.preflight(self.service,self._provider_vault,self._token,case_id,fields['input_evidence_id'],**options)
                            body+='<h2>Investigation readiness</h2>'+table(['Check','Status'],[(e(c['check'].replace('_',' ')),e(c['status'].replace('_',' '))) for c in result['checks']])
                            body+=hermes_preflight_summary(result)
                            body+='<p>'+('Technical checks pass; separately approve AI sharing before dispatch.' if result['ready'] else 'Investigation is blocked until every required check passes.')+' No inference was performed by this preflight.</p>'
                        elif fields['operation']=='start' and fields.get('approved')=='yes':
                            try:
                                result=hermes.start(self.service,self._provider_vault,self._token,case_id,fields['request_id'],fields['input_evidence_id'],approved=True,analyst_question=fields['question'],background=True,**options)
                            except AccessDenied as error:
                                if str(error)!='hermes_preflight_blocked':raise
                                result=hermes.preflight(self.service,self._provider_vault,self._token,case_id,fields['input_evidence_id'],**options)
                                body+='<h2>Gabriel is not ready to answer yet</h2>'+table(['Readiness check','Status'],[(e(c['check'].replace('_',' ')),e(c['status'].replace('_',' '))) for c in result['checks']])+hermes_preflight_summary(result)+'<p>Your question was not sent to a model. Resolve the blocked checks, then submit again.</p>'
                        else:raise AccessDenied('hermes_ai_export_consent_required')
                body+='<p id="hermes-result">'+e(result.get('state','Stopped.' if result.get('stopped') else 'Preflight complete.'))+'</p>'
                if result.get('run_id') and result.get('state')=='hermes_investigation_queued':body+='<p class="notice">Gabriel is working on this case in the background. <a href="'+base+'/activity">Open live activity</a> to follow the supervisor and specialist statuses; this case session remains active while the container runs.</p>'
                elif result.get('state')=='hermes_worker_capacity_reached':body+='<p class="notice">Gabriel could not start another background run because the local workspace is at its safe two-run limit. This request is saved for review; return to the case activity page after an active run finishes.</p>'
                for label,key in [('Gabriel assignment plan','plan_answer_evidence_id'),('Gabriel analyst report','report_answer_evidence_id')]:
                    if result.get(key):body+='<p><a href="/cases/'+case_id+'/evidence/'+e(result[key])+'">'+label+' — requires review</a></p>'
                for row in result.get('agents',[]):
                    body+='<h2>'+e(row['role'].replace('_',' '))+'</h2><p>'+e(row['result']['state'].replace('_',' '))+'</p>'
                    for step in row['result'].get('steps',[]):
                        body+='<p><a href="/cases/'+case_id+'/evidence/'+e(step['answer_evidence_id'])+'">Review specialist answer, round '+e(step['round'])+'</a> · <a href="/cases/'+case_id+'/model-answers/'+e(step['answer_evidence_id'])+'">Record claim review</a></p>'
            elif method!='GET':raise AccessDenied('workbench_route_denied')
            body+='<p>Preflight verifies signed-in case access, stored source bytes, current selected-tab reads, the required Gabriel supervisor runtime, tool versions, key availability, spending limits and exact model qualification. Fresh text does not prove complete dashboard visibility. Unsupported or inaccessible dashboards remain blocked.</p>'
            body+='<p>The whole investigation shares a six-call limit and one spending allowance. Unfinished work remains visible when a limit is reached. Stop prevents further work; an already sent request may still incur a charge.</p>'
            sources=source_health(self.service,self._token,case_id)['sources']
            owned=[]
            with connection(self.service._dsn) as conn:
                p=self.service._human(conn,self._token)
                owned=conn.execute("""SELECT id,browser,tab_id FROM gabriel_identity.browser_leases
                    WHERE organization_id=%s AND case_id=%s AND issued_by=%s AND human_session_digest=%s
                    AND state='active' AND intake_enabled ORDER BY created_at DESC,id LIMIT 8""",
                    (p.organization_id,identifier(case_id),p.user_id,_digest(self._token))).fetchall()
            if sources:body+=table(['Selected browser session','Connection','Visibility'],[(e(x['id']),e(x['health'].replace('_',' ')),e(x['page_visibility'])) for x in sources])
            if snapshot['case']['state']=='open' and operation!='turn':
                if owned:
                    body+='<h2>Prepare browser evidence</h2><p>Freeze selected tab receipts into case evidence before asking Gabriel. The frozen record asserts capture integrity and missing visibility only; it does not export visible text or prove the console contents.</p>'
                    body+=self._form(base,'Prepare selected tab evidence',hermes_tab_choices(owned,set(),include_local=False)+'<input type="hidden" name="operation" value="prepare_tabs">')
                inputs=''.join('<option value="'+e(r['id'])+'"'+(' selected' if str(r['id'])==selected_input else '')+'>'+e(r['id'])+'</option>' for r in snapshot['evidence'] if r['state']=='ready' and r['storage_state']=='active')
                if inputs:
                    common='<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Typed evidence with source links<select name="input_evidence_id">'+inputs+'</select></label>'+hermes_tab_choices(owned,selected_tabs)+'<label>Gabriel model<select name="model"><option>'+e(hermes.DEFAULT_MODEL)+'</option></select></label><label>Gabriel provider<select name="provider"><option value="openrouter">OpenRouter</option><option value="deepinfra">DeepInfra</option></select></label><label>Specialist model<select name="specialist_model">'+''.join('<option'+(' selected' if m==hermes.DEFAULT_MODEL else '')+'>'+e(m)+'</option>' for m in hermes.model_routes.ROUTES)+'</select></label><label>Specialist provider<select name="specialist_provider"><option value="openrouter">OpenRouter</option><option value="deepinfra">DeepInfra</option></select></label><label>Key source<select name="key_scope"><option value="personal">My personal key</option>'+('<option value="organization">Organization key</option>' if principal.role in {'owner','admin'} else '')+'</select></label>'
                    chat_fields=common+'<label>Your question for Gabriel<textarea name="question" maxlength="1024" required placeholder="What does the selected evidence show? What should I review next?">'+e(draft_question or fields.get('question',''))+'</textarea></label>'
                    body+=self._form(base,'Check chat readiness',chat_fields+'<input type="hidden" name="operation" value="preflight">')
                    body+='<details class="setup"><summary>Review sharing and start investigation</summary>'+self._form(base,'Ask Gabriel and investigate',chat_fields+'<input type="hidden" name="operation" value="start"><label><input type="checkbox" name="approved" value="yes" required>I approve sending my question, the displayed minimized case scope and eligible reviewed references to Gabriel and the selected specialists through my chosen provider and spending limits. Their response remains an unreviewed assessment.</label>')+'</details>'
                else:
                    body+='<div class="next-step"><h2>Choose evidence before asking Gabriel</h2><p>No active, ready evidence is available. <a href="/cases/'+case_id+'#records">Review or add evidence</a> or <a href="/cases/'+case_id+'/environment">check browser sessions</a>.</p></div>'
            turns=hermes.history_page(self.service,self._token,case_id,
                run_id=run_id if operation=='turn' else None,include_evidence=True)
            for record in reversed(turns['runs']):
                body+='<section id="run-'+e(record['id'])+'"><h2>'+e(record.get('question') or 'Earlier Gabriel investigation')+'</h2><p>'+e(record['username'])+' · '+e(record['created_at'])+' · '+e(record['state'].replace('_',' '))+'</p>'
                body+='<p><a href="'+base+'/activity/run/'+e(record['id'])+'">Open this run in Live activity</a></p>'
                body+=saved_run_evidence(case_id,record)
                if record.get('report_answer_evidence_id'):
                    body+=model_answer_review_content(self,case_id,record['report_answer_evidence_id'])
                    body+='<p><a href="/cases/'+case_id+'/evidence/'+e(record['report_answer_evidence_id'])+'">Review full report and provenance</a></p>'
                else:body+='<p>Gabriel has not saved a final report for this turn. Follow its state in <a href="'+base+'/activity">Live activity</a>.</p>'
                body+='</section>'
            return '200 OK',self._page('Chat with Gabriel',body,principal),[]
        agent_path=re.fullmatch('/cases/('+ID+')/agents(?:/('+ID+')/(resume|stop))?',path)
        if agent_path:
            from gabriel.identity import specialist_agents as agents
            from gabriel.identity.specialist_contracts import ROLES
            case_id,job_id,operation=agent_path.groups()
            if principal.role not in {'owner','admin','analyst'}:raise AccessDenied('operation_not_permitted')
            base='/cases/'+case_id+'/agents'
            body='<p>Each specialist is a designated AI agent with a role-specific prompt, source-linked results and an allowlist of local read tools. Agents may investigate within three reasoning rounds; response actions remain separate.</p>'
            if method=='POST':
                if self._provider_vault is None:raise AccessDenied('provider_vault_not_configured')
                if job_id:
                    if set(fields)!={'csrf'}:raise AccessDenied('invalid_agent_form')
                    result=agents.stop(self.service,self._token,job_id) if operation=='stop' else agents.resume(self.service,self._provider_vault,self._token,job_id)
                else:
                    base_fields={'csrf','request_id','role','input_evidence_id','model','key_scope','approved'}
                    if set(fields) not in (base_fields,base_fields|{'provider'}) or fields['approved']!='yes':raise AccessDenied('specialist_ai_export_consent_required')
                    provider=fields.get('provider','openrouter')
                    result=agents.orchestrate(self.service,self._provider_vault,self._token,case_id,fields['request_id'],fields['input_evidence_id'],model=fields['model'],provider=provider,key_scope=fields['key_scope'],approved=True) if fields['role']=='all' else agents.start(self.service,self._provider_vault,self._token,case_id,fields['request_id'],fields['role'],fields['input_evidence_id'],model=fields['model'],provider=provider,key_scope=fields['key_scope'],approved=True)
                body+='<p id="agent-result">'+e(result.get('state','stopped'))+'</p>'
                for step in result.get('steps',[]):
                    body+='<p>Round '+e(step['round'])+' · '+e(step['disposition'])+' · <a href="/cases/'+case_id+'/evidence/'+e(step['answer_evidence_id'])+'">Review unreviewed AI answer</a></p>'
            elif method!='GET':raise AccessDenied('workbench_route_denied')
            # Do not lock/read the case before dispatching a slow specialist
            # request.  The specialist operation performs its own case/job
            # authorization; taking the case snapshot first could delay the
            # provider boundary and make Stop compete with startup I/O.
            snapshot=self.service.get_case(self._token,case_id)
            statuses=[agents.readiness(role) for role in ROLES]
            body+=guardian_ui.ART
            body+=table(['Agent','AI configuration','Local read tools'],[(guardian_ui.team_label(x['role']),e(x['qualification'].replace('_',' ')),guardian_ui.tool_list(x['tools'])) for x in statuses])
            body+='<p>Packaged open-source tools and their skills are available for local evidence analysis without an AI key. Parser availability is checked on use. Tool failures and unsupported formats remain explicit; missing tools are never silently installed.</p>'
            if snapshot['case']['state']=='open':
                options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in snapshot['evidence'] if row['state']=='ready' and row['storage_state']=='active')
                if options:
                    catalog={row['name']:row for status in statuses for row in status['tool_manifest']}
                    body+=table(['Tool','Open-source license','Usage skill'],[(e(n.replace('_',' ')),e(row['license']),e(row['description'])) for n,row in catalog.items()])
                    choices=''.join('<option value="'+role+'/'+name+'">'+e(role.replace('_',' ')+' / '+name.replace('_',' '))+'</option>' for role in ROLES for name in agents.TOOLS[role])
                    body+=self._form('/cases/'+case_id+'/tools','Run local investigation tool','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Specialist and tool<select name="role_tool">'+choices+'</select></label><label>Typed evidence<select name="input_evidence_id">'+options+'</select></label><label><input type="checkbox" name="approved" value="yes" required>Analyze the linked source artifacts and, for memory review, eligible reviewed case or organization references. No model call is made by this local tool.</label>')
                    body+=self._form(base,'Start specialist agent','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Specialist<select name="role"><option value="all">Gabriel: relevant specialists</option>'+''.join('<option value="'+role+'">'+e(role.replace('_',' '))+'</option>' for role in ROLES)+'</select></label><label>Typed evidence<select name="input_evidence_id">'+options+'</select></label><label>Model<select name="model">'+''.join('<option value="'+e(m)+'"'+(' selected' if m==agents.DEFAULT_MODEL else '')+'>'+e(m)+'</option>' for m in agents.model_routes.ROUTES)+'</select></label><label>Provider<select name="provider"><option value="openrouter">OpenRouter</option><option value="deepinfra">DeepInfra</option></select></label><label>Key source<select name="key_scope"><option value="personal">My personal key</option>'+('<option value="organization">Organization key</option>' if principal.role in {'owner','admin'} else '')+'</select></label><label><input type="checkbox" name="approved" value="yes" required>I approve sending minimized current typed facts, local tool summaries and eligible reviewed typed historical references to this model for this investigation. Free-text and performance-test memory are excluded.</label>')
            for record in agents.history(self.service,self._token,case_id):
                body+='<section><h2>'+e(record['role'].replace('_',' '))+'</h2><p>'+e(record['created_at'])+'</p>'+self._form(base+'/'+record['id']+'/resume','Inspect or resume agent','')+self._form(base+'/'+record['id']+'/stop','Stop agent','')+'</section>'
            return '200 OK',self._page('Specialist AI agents',body,principal),[]
        if path in {'/providers','/providers/save','/providers/revoke'}:
            if principal.role not in {'owner','admin'}: raise AccessDenied('provider_admin_required')
            if self._provider_vault is None:
                if method!='GET' or path!='/providers': raise AccessDenied('provider_vault_not_configured')
                return '200 OK',self._page('Your AI keys','<p class="notice">Private key storage must be configured on this Gabriel host before adding your own provider keys. No shared development key is available.</p>',principal),[]
            from gabriel.identity.provider_onboarding import CustomerProviders
            providers=CustomerProviders(self._provider_vault)
            if method=='POST':
                expected={'csrf','provider','api_key'} if path=='/providers/save' else {'csrf','provider'}
                if path=='/providers' or set(fields)!=expected or fields['provider'] not in {'openrouter','deepinfra','nvidia'}:
                    raise AccessDenied('invalid_provider_form')
                if path=='/providers/save': providers.configure(self._token,fields['provider'],fields['api_key'])
                else: self._provider_vault.revoke(self._token,fields['provider'])
                return '303 See Other',b'',[('Location','/providers')]
            if method!='GET' or path!='/providers': raise AccessDenied('workbench_route_denied')
            rows=providers.status(self._token)
            body='<p>Use your organization’s own provider accounts. Gabriel has no shared API key and does not top up accounts automatically.</p>'
            body+='<p>OpenRouter setup requires at least $18 account credit and $18 remaining on a dedicated inference key capped at $18 per month. After setup, normal usage may reduce the balance; daily and investigation limits still apply.</p>'
            body+='<p class="notice">Adding a key does not enable an unqualified model. NVIDIA validation and production routing remain pending. DeepInfra account metadata validation requires read-only account access but is not inference or an independent balance attestation; Gabriel still enforces its own spending ceilings.</p>'
            choices=(('openrouter','OpenRouter'),('deepinfra','DeepInfra'),('nvidia','NVIDIA'))
            body+=provider_readiness(rows,choices)
            body+='<p>Key checks describe the saved revision, not current availability or credit. Use <a href="/spending">AI spending</a> for local allowances and case-chat preflight to see what blocks a specific investigation.</p>'
            for provider,label in choices:
                body+='<h2>'+label+'</h2>'+self._form('/providers/save','Save your '+label+' key',
                    '<input type="hidden" name="provider" value="'+provider+'"><label>Your '+label+' API key<input type="password" name="api_key" autocomplete="off" spellcheck="false" maxlength="512" required></label>')
                body+=self._form('/providers/revoke','Remove '+label+' key','<input type="hidden" name="provider" value="'+provider+'">')
            return '200 OK',self._page('Your AI keys',body,principal),[]
        if path in {'/spending','/spending/limits'}:
            budget=ModelBudgetService(self.service._dsn)
            if method=='POST' and path=='/spending/limits':
                if set(fields)!={'csrf','month','day','investigation','enabled'} or fields['enabled'] not in {'yes','no'}:
                    raise AccessDenied('invalid_spending_form')
                budget.configure(self._token,enabled=fields['enabled']=='yes',
                    month_microusd=budget_amount(fields['month']),day_microusd=budget_amount(fields['day']),
                    investigation_microusd=budget_amount(fields['investigation']))
                return '303 See Other',b'',[('Location','/spending')]
            if method!='GET' or path!='/spending': raise AccessDenied('workbench_route_denied')
            result=budget.status(self._token,include_unresolved=True)
            policy,used=result['limits'],result['usage']
            from gabriel.identity.model_routes import PRODUCTION_CONFIGURATIONS
            admission='Models are not active: no production configuration is admitted.' if not PRODUCTION_CONFIGURATIONS else 'Use the exact case preflight to confirm whether your selected configuration is admitted.'
            body='<p class="notice">'+e(admission)+' This is Gabriel’s local ledger, not a verified provider bill.</p>'
            body+='<h2>Check readiness before running AI</h2><p>A saved key, a passed key check and a listed candidate route are separate from model admission. Passing those checks does not confirm current provider balance or access to a particular model. Check exact model and budget eligibility using <strong>Check chat readiness</strong> in the case. That check does not run inference.</p>'
            links=['<a href="/cases">Open a case</a>']
            if principal.role!='viewer':links.append('<a href="/personal-providers">Check my AI key</a>')
            if principal.role in {'owner','admin'}:links.append('<a href="/providers">Check organization AI keys</a>')
            body+='<p>'+' · '.join(links)+'</p><h2>Local spending limits</h2>'
            body+='<p id="spending-state">New reservations '+('allowed' if policy['enabled'] else 'paused')+'</p>'
            body+=table(['Budget','Used or reserved','Limit'],[(e('Month (UTC)'),e('$'+dollars(used['month_used'])),e('$'+dollars(policy['month_microusd']))),
                (e('Day (UTC)'),e('$'+dollars(used['day_used'])),e('$'+dollars(policy['day_microusd']))),
                (e('Per investigation'),e('Varies by investigation'),e('$'+dollars(policy['investigation_microusd'])))])
            body+='<h2>Why costs may stay reserved</h2><p>A reservation sets aside the maximum estimated cost before dispatch. It is not a charge. Stopping an investigation releases only reservations that were never claimed for dispatch. A dispatch claim does not prove a provider received the request or billed it.</p>'
            body+='<p id="spending-held">Unresolved reservations: '+e(used['held_slots'])+' of 2. Unknown costs stay reserved across day and month boundaries until reconciled. Pausing or raising a limit does not clear them.</p>'
            if result.get('unresolved'):
                body+=table(['Reservation','Case / investigation','Reserved amount','Recorded','Local state'],[
                    (e(row['id']),'<a href="/cases/'+e(row['case_id'])+'">Open linked case</a><br><code>'+e(row['investigation_id'])+'</code>','$'+e(dollars(row['reserved_microusd'])),
                     e(row['created_at']),'Dispatch claimed; charge unconfirmed' if row['dispatch_claimed'] else 'Reserved; dispatch not claimed')
                    for row in result['unresolved']])
                body+='<p>For an unclaimed reservation, review the linked case and stop the matching investigation if it is no longer needed. If it was started from the budget CLI, use that investigation ID there. For a claimed reservation, do not retry simply to clear it. Compare with provider records first; an authorized owner or administrator can then record the supported outcome with the budget CLI. This page cannot settle a charge.</p>'
            elif used['held_slots']:
                body+='<p>Ask your owner or administrator to inspect the unresolved reservations. Do not retry just to clear a hold.</p>'
            body+='<p>The monthly dispatch allowance is at most $18 within your $20 envelope. Other applications using the same provider account are outside this ledger. Automatic top-up is disabled.</p>'
            if principal.role in {'owner','admin'}:
                form=''
                for name,label,key,maximum in [('month','Monthly allowance (USD)','month_microusd','18'),('day','Daily allowance (USD)','day_microusd','0.50'),('investigation','Per-investigation allowance (USD)','investigation_microusd','0.05')]:
                    form+='<label>'+label+'<input type="number" name="'+name+'" min="0.000001" max="'+maximum+'" step="0.000001" value="'+dollars(policy[key])+'" required></label>'
                form+='<label>New reservations<select name="enabled"><option value="yes"'+(' selected' if policy['enabled'] else '')+'>Allow within limits</option><option value="no"'+(' selected' if not policy['enabled'] else '')+'>Pause</option></select></label>'
                body+=self._form('/spending/limits','Save spending controls',form)
            else:
                body+='<p>Ask your owner or administrator to change spending controls.</p>'
            return '200 OK',self._page('AI spending',body,principal),[]
        if path=='/console-compatibility/query-plan':
            if method!='POST' or set(fields)!={'csrf','search','from','to','limit'}:
                raise AccessDenied('invalid_console_query_plan_form')
            from gabriel.identity.console_compatibility import (
                InvalidCompatibilityPacket,compile_wazuh_alert_search,plan_read_only_query)
            filters={}
            if fields['search'].strip():filters['search']=fields['search']
            if fields['from'].strip():filters['from']=fields['from'].strip()
            if fields['to'].strip():filters['to']=fields['to'].strip()
            if fields['limit'] not in {'25','50','100'}:
                raise AccessDenied('invalid_console_query_plan_form')
            if bool(filters.get('from')) != bool(filters.get('to')):
                body='<p class="notice">A time range needs both a start and end value. No request was created or sent.</p><p><a href="/console-compatibility">Return to the query preview form</a></p>'
                return '400 Bad Request',self._page('Query plan not created',body,principal),[]
            filters['limit']=int(fields['limit'])
            try:
                plan=plan_read_only_query('wazuh-indexer','4.14.9','alert_list',filters)
                request_plan=compile_wazuh_alert_search(plan)
            except InvalidCompatibilityPacket:
                body='<p class="notice">The time range or search text is invalid or too broad. Use UTC ISO timestamps for both bounds and keep the range within seven days. No request was created or sent.</p><p><a href="/console-compatibility">Return to the query preview form</a></p>'
                return '400 Bad Request',self._page('Query plan not created',body,principal),[]
            body='<p><a href="/console-compatibility">Return to console compatibility</a></p><p class="notice">Preview only. Gabriel did not contact Wazuh and did not use credentials. This request template is limited to a single Wazuh Indexer alert-list page; it does not validate your account, console version, permissions, data coverage or results. The production adapter remains disabled.</p>'
            body+='<h2>Prepared read-only request</h2><pre>'+e(json.dumps(request_plan,sort_keys=True,indent=2))+'</pre>'
            return '200 OK',self._page('Wazuh query plan preview',body,principal),[]
        if path=='/console-compatibility':
            if method!='GET':raise AccessDenied('workbench_route_denied')
            from gabriel.identity.console_compatibility import LAB_SOURCE,LAB_RUN,LAB_CANDIDATES,REGISTRY_VERSION,REVIEW_REQUIREMENTS
            body='<p><a href="/sources">Return to Browser health</a></p><p class="notice">No production console adapter is admitted. A selected tab or a browser heartbeat does not establish vendor support, monitoring or permissions.</p>'
            body+='<h2>Historical lab checks</h2><p>Registry version '+e(REGISTRY_VERSION)+' · Read-only generated fixtures on a hosted Linux runner. This evidence does not qualify any live console, customer data, production adapter or native Mac build.</p>'
            body+=table(['Console example','Lab version','What the lab checked','Current status'],[
                (e(name),e(version),e(notes),'Lab example only; not admitted') for name,version,notes in LAB_CANDIDATES])
            body+='<p>Tested Gabriel source: <code>'+e(LAB_SOURCE)+'</code> · Hosted run '+e(LAB_RUN)+'.</p>'
            body+='<h2>Before accepting another console</h2><ol>'+''.join('<li>'+e(item)+'</li>' for item in REVIEW_REQUIREMENTS)+'</ol>'
            body+='<p>Unlisted consoles and pages are unverified. If a console changes or fails a check, stop any pairing and report the changed version, page and scope to the local administrator. Do not grant broader permissions as a workaround.</p>'
            body+='<h2>Preview a Wazuh alert-list request</h2><p>This builds a bounded request template for the generated Wazuh Indexer 4.14.9 lab. It does not send it, read console data, or grant adapter authority. Keep searches free of secrets and identifying production values. Time filters need both UTC ISO bounds and are limited to seven days.</p>'
            query_form='<label>Search alert text (optional)<input name="search" maxlength="160"></label>'
            query_form+='<label>From (UTC, optional)<input name="from" placeholder="2026-12-01T00:00:00Z"></label>'
            query_form+='<label>To (UTC, optional)<input name="to" placeholder="2026-12-02T00:00:00Z"></label>'
            query_form+='<label>Maximum alerts<select name="limit"><option>25</option><option selected>50</option><option>100</option></select></label>'
            body+=self._form('/console-compatibility/query-plan','Build request preview',query_form)
            return '200 OK',self._page('Console compatibility',body,principal),[]
        if method=='GET' and path=='/knowledge':
            from gabriel.identity.upgrade_views import knowledge_page, qualification_page
            body=knowledge_page()+'<h2>Model qualification</h2>'+qualification_page()
            return '200 OK',self._page('Knowledge and qualification',body,principal),[]
        upgrade=re.fullmatch('/cases/('+ID+')/(situation|triggers|injection)',path)
        if upgrade and method=='GET':
            from gabriel.identity.upgrade_views import (
                injection_page, load_injection_findings, load_situation_records, load_trigger_state,
                situation_page, triggers_page)
            case_id,view=upgrade.groups()
            self.service.get_case(self._token,case_id)
            if view=='situation':
                loaded=load_situation_records(self.service,self._token,case_id)
                body=situation_page(case_id,loaded['records'],partial=loaded['partial'])
            elif view=='triggers':
                control,starts=load_trigger_state(self.service,self._token,case_id)
                body=triggers_page(case_id,control,starts)
            else:
                loaded=load_injection_findings(self.service,self._token,case_id)
                body=injection_page(loaded['findings'],partial=loaded['partial'])
            pages={view:( {'situation':'Situation picture','triggers':'Self-starting triggers',
                           'injection':'Injection warnings'}[view], body)}
            title,body=pages[view]
            return '200 OK',self._page(title,body,principal),[]
        if method=='GET' and path=='/sources':
            result=source_health(self.service,self._token)
            body='<p><a href="/console-compatibility">Check console compatibility</a></p><p class="notice">Partial coverage. A recent heartbeat does not establish current page visibility or uninterrupted monitoring. Sources are sampled individually.</p>'
            body+=('<details><summary>Resume an interrupted investigation</summary>'
                   '<ol><li>Open the case below and compare its last confirmed capture with the evidence timeline. '
                   'When a reply was lost, check capture receipts before sending anything again.</li>'
                   '<li>For a paused tab, confirm the account and page, then use Resume and recheck in the extension. '
                   'Request a fresh preview and review the text before sharing.</li>'
                   '<li>After sleep, a closed browser or a changed layout, stop any old connection from the case. '
                   'Verify the page and permissions, pair the selected tab with a new code and review consent again. '
                   'Record the gap. Later captures cannot reconstruct it.</li></ol>'
                   '<p><a href="/cases">Find the investigation</a></p></details>')
            titles={str(r['id']):r['title'] for r in self.service.list_cases(self._token)} if result['sources'] else {}
            body+=table(['Case','Browser','Health','Heartbeat','Capture history','Scheduled permission'],[
                ('<a href="/cases/'+e(r['case_id'])+'">'+e(titles.get(str(r['case_id']),r['case_id']))+'</a>',
                 e(r['browser']),e(r['health'].replace('_',' ')),guardian_ui.desk.stamp(r['last_seen']),
                 e(r['captured_observations'])+' saved<small>'+guardian_ui.desk.stamp(r['last_capture'])+'</small>',
                 ('Approved; activity unverified' if r['scheduled_permission'] else 'Not approved')+
                 '<small>Expires '+guardian_ui.desk.stamp(r['expires_at'])+'</small>') for r in result['sources']
            ]) if result['sources'] else '<p>No browser sessions recorded. <a href="/cases">Choose a case to connect a tab</a>.</p>'
            body+='<p>Showing up to 32 most recent sessions.'+(' Older sessions are omitted.' if result['truncated'] else '')+'</p>'
            return '200 OK',self._page('Browser health and coverage',body,principal),[]
        audit=re.fullmatch('/audit(?:/search/([A-Za-z0-9_-]{1,108}))?(?:/after/('+ID+'))?',path)
        if audit:
            search_token,after=audit.groups()
            if method=='POST':
                if search_token or after or set(fields)!={'csrf','search'}:raise AccessDenied('invalid_audit_search_form')
                search=fields['search'].strip()
                audit_history(self.service,self._token,search=search)
                token=base64.urlsafe_b64encode(search.encode('utf-8')).decode('ascii').rstrip('=')
                return '303 See Other',b'',[('Location','/audit'+('/search/'+token if token else ''))]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            search=''
            if search_token:
                try:
                    search=base64.urlsafe_b64decode(search_token+'='*((-len(search_token))%4)).decode('utf-8')
                except (ValueError,UnicodeError):raise AccessDenied('invalid_audit_search') from None
            result=audit_history(self.service,self._token,after=after,search=search)
            query=('/search/'+search_token) if search_token else ''
            body='<p class="notice">Tenant audit metadata only. Search matches event names, actor IDs, and target IDs. Each page contains at most fifty events.</p>'
            body+=self._form('/audit','Search audit activity','<label>Event, actor ID, or target ID contains<input name="search" maxlength="80" value="'+e(search)+'" autocomplete="off"></label>')
            body+=table(['Server time','Event','Actor','Target'],[(e(row['created_at']),e(row['event']),e(row['actor_id'] or ''),e(row['target_id'] or '')) for row in result['events']])
            if not result['events']:body+='<p>No audit events match this search.</p>'
            if after:body+='<p><a href="/audit'+query+'">Back to first page</a></p>'
            if result['next_after']:body+='<p><a href="/audit'+query+'/after/'+e(result['next_after'])+'">Next audit page</a></p>'
            return '200 OK',self._page('Audit activity',body,principal),[]
        if method=='POST' and path=='/disconnect' and set(fields)=={'csrf'}:
            token=self._token
            key=self._session_key(token)
            pairing=self._browser_pairings.get(key)
            if pairing:
                pairing.stop()
                self._browser_pairings.pop(key,None)
            self._audit('workbench.disconnected')
            self.service.logout(token)
            if self._free_e2:self._free_e2.forget(token)
            body='<p>This Gabriel session has ended. Other team members’ sessions remain available.</p><p><a href="/login">Sign in to Gabriel</a></p>'
            return '200 OK',self._page('Disconnected',body),[('Set-Cookie',COOKIE+'=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0')]
        if path=='/reviews/model-evaluation-follow-ups':
            from gabriel.identity.model_evaluation_followups import decide as decide_follow_up,import_follow_up,queue as follow_up_queue,reassign as reassign_follow_up
            if method=='POST':
                operation=fields.get('operation')
                if operation=='import':
                    required={'csrf','operation','case_id','follow_up_json','reviewer_id','mapping_rationale'}
                    if (principal.role not in {'owner','admin'} or set(fields)!=required
                            or len(fields['follow_up_json'])>4096):
                        raise AccessDenied('explicit_model_follow_up_import_required')
                    try:
                        follow_up_item=json.loads(fields['follow_up_json'])
                    except (ValueError,TypeError,RecursionError):
                        raise InvalidIdentityInput('invalid_evaluation_follow_up_json') from None
                    imported=import_follow_up(self.service,self._token,fields['case_id'],
                        follow_up_item,fields['reviewer_id'],fields['mapping_rationale'])
                    body=('<p class="notice">Offline evaluation follow-up '+('was already imported' if imported['duplicate'] else 'was added')+
                        ' to Gabriel’s local human review queue. Its source and reviewer/provider identity remain operator-supplied and unverified.</p>')
                    body+='<p><a href="/reviews/model-evaluation-follow-ups">Return to model-evaluation follow-ups</a></p>'
                    return '200 OK',self._page('Review inbox',body,principal),[]
                if operation=='decision':
                    required={'csrf','operation','item_id','revision','decision','rationale','request_id','confirm'}
                    if (set(fields)!=required or fields['confirm']!='yes'
                            or not re.fullmatch('[1-2]',fields['revision'])):
                        raise AccessDenied('explicit_model_follow_up_decision_required')
                    result=decide_follow_up(self.service,self._token,fields['item_id'],
                        int(fields['revision']),fields['decision'],fields['rationale'],fields['request_id'])
                    body=('<p class="notice">Local review status recorded: '+e(result['status'])+
                        '. No incident was declared and no external action or notification was sent.</p>')
                    body+='<p><a href="/reviews/model-evaluation-follow-ups">Return to model-evaluation follow-ups</a></p>'
                    return '200 OK',self._page('Review inbox',body,principal),[]
                if operation=='reassign':
                    required={'csrf','operation','item_id','assignment_revision','reviewer_id','rationale','request_id','confirm'}
                    if (principal.role not in {'owner','admin'} or set(fields)!=required
                            or fields['confirm']!='yes' or not re.fullmatch('[1-9][0-9]{0,2}',fields['assignment_revision'])):
                        raise AccessDenied('explicit_model_follow_up_reassignment_required')
                    result=reassign_follow_up(self.service,self._token,fields['item_id'],
                        int(fields['assignment_revision']),fields['reviewer_id'],fields['rationale'],fields['request_id'])
                    body='<p class="notice">The pending local handoff was reassigned. No external notification was sent.</p>'
                    body+='<p><a href="/reviews/model-evaluation-follow-ups">Return to model-evaluation follow-ups</a></p>'
                    return '200 OK',self._page('Review inbox',body,principal),[]
                raise AccessDenied('invalid_model_follow_up_operation')
            if method!='GET':raise AccessDenied('workbench_route_denied')
            inbox=follow_up_queue(self.service,self._token,limit=50)
            body='<p class="notice">These are operator-imported flags from an offline evaluation report. They are not verified model findings, incidents, model admission, notifications, or external action authority. Importing requires an explicit mapping from the evaluator case reference to an open Gabriel investigation and assignment to a different owner/admin reviewer.</p>'
            reviewer_rows=[]
            if principal.role in {'owner','admin'}:
                reviewer_rows=[row for row in self.service.list_members(self._token)
                    if row['active'] and row['role'] in {'owner','admin'}]
                import_reviewer_rows=[row for row in reviewer_rows if str(row['id'])!=str(principal.user_id)]
                case_rows=[row for row in self.service.list_cases(self._token)
                    if row['state']=='open' and row.get('purpose','investigation')=='investigation']
                if case_rows and import_reviewer_rows:
                    import_fields='<label>Map to open Gabriel investigation<select name="case_id" required><option value="">Choose investigation</option>'+''.join(
                        '<option value="'+e(row['id'])+'">'+e(row['title'])+' · '+e(row['id'])+'</option>' for row in case_rows)+'</select></label>'
                    import_fields+='<label>Different owner/admin reviewer<select name="reviewer_id" required><option value="">Choose reviewer</option>'+''.join(
                        '<option value="'+e(row['id'])+'">'+e(row['username'])+'</option>' for row in import_reviewer_rows)+'</select></label>'
                    import_fields+='<label>Offline follow-up row JSON<textarea name="follow_up_json" rows="7" maxlength="4096" required></textarea></label>'
                    import_fields+='<label>Why this evaluator case maps to the Gabriel investigation<textarea name="mapping_rationale" rows="3" maxlength="1024" required></textarea></label>'
                    body+=self._form(path,'Import for independent review',import_fields)
                    body+='<p>Paste one complete row from <code>human_follow_up</code> in the evaluator report. The row’s digest is checked before it is saved. The mapping is a human assertion and is retained with the audit record.</p>'
                else:
                    body+='<p>To import a follow-up, create or keep open an investigation and have a different active owner/admin account available as reviewer.</p>'
            body+='<h2>Offline evaluation review queue</h2>'
            if not inbox['rows']:
                body+='<p>No imported model-evaluation follow-ups are visible to this account.</p>'
            else:
                for item in inbox['rows']:
                    case_url='/cases/'+e(item['case_id'])
                    body+='<section><h3><a href="'+case_url+'">'+e(item['title'])+'</a> · '+e(item['priority'].replace('_',' '))+'</h3>'
                    body+=('<p>Evaluator case '+e(item['evaluator_case_id'])+' · Reviewer '+e(item['reviewer_name'])+
                        (' (you)' if item['assigned_to_me'] else '')+' · Status '+e(item['status'])+'</p>')
                    body+='<p>Reasons: '+e(', '.join(item['reasons']))+'</p>'
                    body+='<p>Follow-up ID <code>'+e(item['follow_up_id'])+'</code></p>'
                    body+='<p>Assignment revision '+e(item['assignment_revision'])+' · '+('reviewer active' if item['reviewer_available'] else 'assigned reviewer unavailable')+'</p>'
                    body+='<p>Mapped by '+e(item['mapped_by_name'])+': '+e(item['mapping_rationale'])+'</p>'
                    if item['status']!='pending' and item['decision_rationale']:
                        body+=('<p>Recorded review: '+e(item['status'])+' by '+e(item['decided_by_name'])+
                            ' — '+e(item['decision_rationale'])+'</p>')
                    if item['status']=='pending' and principal.role in {'owner','admin'}:
                        candidates=[row for row in reviewer_rows
                            if str(row['id']) not in {str(item['mapped_by']),str(item['reviewer_id'])}]
                        if candidates:
                            assignment_fields='<input type="hidden" name="operation" value="reassign"><input type="hidden" name="item_id" value="'+e(item['id'])+'"><input type="hidden" name="assignment_revision" value="'+e(item['assignment_revision'])+'"><input type="hidden" name="request_id" value="'+str(uuid4())+'">'
                            assignment_fields+='<label>New different reviewer<select name="reviewer_id" required><option value="">Choose reviewer</option>'+''.join(
                                '<option value="'+e(row['id'])+'">'+e(row['username'])+'</option>' for row in candidates)+'</select></label>'
                            assignment_fields+='<label>Why is this reassignment needed?<textarea name="rationale" rows="2" maxlength="1024" required></textarea></label><label><input type="checkbox" name="confirm" value="yes" required> Reassign this local review only.</label>'
                            body+=self._form(path,'Reassign reviewer',assignment_fields)
                    if item['status']=='pending' and item['assigned_to_me']:
                        for choice,label in (('reviewed','Mark reviewed'),('dismissed','Dismiss as not applicable')):
                            fields_html='<input type="hidden" name="operation" value="decision"><input type="hidden" name="item_id" value="'+e(item['id'])+'"><input type="hidden" name="revision" value="'+e(item['revision'])+'"><input type="hidden" name="request_id" value="'+str(uuid4())+'"><input type="hidden" name="decision" value="'+choice+'">'
                            fields_html+='<label>Review rationale<textarea name="rationale" rows="2" maxlength="1024" required></textarea></label><label><input type="checkbox" name="confirm" value="yes" required> I reviewed this local handoff; this decision does not assess model qualification or declare an incident.</label>'
                            body+=self._form(path,label,fields_html)
                    body+='</section>'
                if inbox['truncated']:body+='<p>Showing 50 queue items. Older items are omitted from this view.</p>'
            body+='<p><a href="/reviews">Return to the main review inbox</a></p>'
            return '200 OK',self._page('Review inbox',body,principal),[]
        review=re.fullmatch('/reviews(?:/('+ID+')(?:/(assign))?)?',path)
        if review:
            from gabriel.identity.actions import ActionService
            actions=ActionService(self.service._dsn,self.service.store)
            request_id,routing=review.groups()
            if routing:
                if (method!='POST' or principal.role not in {'owner','admin'}
                        or set(fields)!={'csrf','digest','revision','reviewer_id'}
                        or not re.fullmatch('[a-f0-9]{64}',fields['digest']) or not re.fullmatch('[0-9]{1,3}',fields['revision'])):
                    raise AccessDenied('explicit_reviewer_assignment_required')
                actions.assign_local_reviewer(self._token,request_id,fields['digest'],int(fields['revision']),fields['reviewer_id'])
                return '303 See Other',b'',[('Location','/reviews/'+request_id)]
            if method=='POST':
                if (not request_id or principal.role not in {'owner','admin'} or set(fields)!={'csrf','digest','decision','confirm'}
                        or fields['confirm']!='yes' or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                    raise AccessDenied('explicit_local_review_required')
                result=actions.record_local_review(self._token,request_id,fields['digest'],fields['decision'])
                body='<h2>Decision recorded: '+e(result['state'])+'</h2><p>This recorded a local decision only. No case closure or external action was performed.</p>'
                if result['expires_at']:
                    body+='<p>Approval expires at '+e(result['expires_at'])+' (UTC). Any later closure is a separate action that must pass its own checks.</p>'
                body+='<p>Request '+e(result['request_id'])+' · <a href="/cases/'+e(result['case_id'])+'">Open case</a> · <a href="/reviews">Return to review inbox</a></p>'
                return '200 OK',self._page('Review inbox',body,principal),[]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            body='<p><a href="/escalations">Review finding escalations</a> · <a href="/reviews/model-evaluation-follow-ups">Review offline model-evaluation follow-ups</a></p><p class="notice">These proposals can close a case only inside Gabriel. Viewing a proposal does not record a decision, and recording a decision does not execute closure; execution is a separate controlled action. This workbench does not contact external systems.</p>'
            if request_id:
                item=actions.read_pending_local_review(self._token,request_id)
                base='/cases/'+item['case_id']
                body+='<p><a href="/reviews">Back to review inbox</a></p><h2>'+e(item['title'])+'</h2>'
                body+='<p><strong>Proposed next step:</strong> close this Gabriel case.</p>'
                body+='<p><strong>Scope:</strong> Gabriel local case only. <a href="'+base+'">Open case</a>.</p>'
                reviewer=('A different owner or administrator' if item['distinct_approver'] is True else
                          'Owner or administrator' if item['distinct_approver'] is False else 'Recheck policy')
                body+='<p><strong>Reviewer:</strong> '+e(item['reviewer_name'] or reviewer)+('. Named for this local review.' if item['reviewer_name'] else '. No individual assigned.')+'</p>'
                body+='<p><strong>Status:</strong> '+e(item['status'])+' · Expires '+e(item['expires_at'])+' (UTC).</p>'
                body+='<h3>Requester’s rationale</h3><p>'+e(item['rationale'])+'</p><h3>Evidence at submission</h3><ul>'
                body+=''.join('<li><a href="'+base+'/evidence/'+e(ref)+'">'+e(ref)+'</a></li>' for ref in item['evidence_ids'])+'</ul>'
                body+='<p>Links identify evidence in the submitted proposal. Viewing this page does not verify evidence bytes or authorize a decision.</p>'
                if item['assignment_digest'] and item['review_revision']<128:
                    eligible=[row for row in self.service.list_members(self._token) if row['active'] and row['role'] in {'owner','admin'}
                        and (not item['distinct_approver'] or str(row['id'])!=item['requester_id'])]
                    if eligible:
                        fields_html='<input type="hidden" name="digest" value="'+e(item['assignment_digest'])+'"><input type="hidden" name="revision" value="'+e(item['review_revision'])+'">'
                        fields_html+='<label>Named reviewer<select name="reviewer_id" required><option value="">Select a reviewer</option>'+''.join(
                            '<option value="'+e(row['id'])+'">'+e(row['username'])+'</option>' for row in eligible)+'</select></label>'
                        body+=self._form(path+'/assign','Assign local reviewer',fields_html)
                        body+='<p>Assignment only routes this review within Gabriel. It does not approve the proposal or send a notification.</p>'
                if item['decision_digest']:
                    hidden='<input type="hidden" name="digest" value="'+e(item['decision_digest'])+'">'
                    choices=[]
                    if item['may_approve']:choices.append(('approve','Approve this proposal'))
                    choices.append(('reject','Reject this proposal'))
                    for code,label in choices:
                        body+=self._form(path,label,hidden+'<input type="hidden" name="decision" value="'+code+'"><label><input type="checkbox" name="confirm" value="yes" required> Record this decision on the displayed proposal only.</label>')
            else:
                inbox=actions.pending_local_reviews(self._token)
                body+='<p>'+('Showing organization requests' if inbox['review_all'] else 'Showing requests you submitted')+'. Reviews that need attention appear first; expired entries appear last.</p>'
                body+='<p>Requests expiring within five minutes or assigned to an unavailable reviewer are flagged here. The flags update when you refresh and do not alert anyone, change routing, or record a decision.</p>'
                if not inbox['rows']: body+='<p>No pending local case-closure requests.</p>'
                else:
                    def attention(item):
                        flags=[]
                        if item['reviewer_unavailable']:flags.append('Assigned reviewer unavailable')
                        if item['expiring_soon']:flags.append('Expires within five minutes')
                        return '; '.join(flags) or 'None flagged'
                    body+=table(['Case','Proposed next step','Recorded status','Review attention','Expires (UTC)'],[
                        ('<a href="/reviews/'+e(item['id'])+'">'+e(item['title'])+'</a>',
                         'Close local case','Expired' if item['expired'] else 'Pending; recheck in detail',
                         e(attention(item)),e(item['expires_at'])) for item in inbox['rows']])
                if inbox['truncated']: body+='<p>Showing 50 entries. Additional requests are omitted.</p>'
            return '200 OK',self._page('Review inbox',body,principal),[]
        if path=='/escalations/routine-batch':
            from gabriel.identity.case_workflow import decide_routine_escalations
            item_keys=[key for key in fields if re.fullmatch(r'item_[0-9]',key)]
            if (method!='POST' or principal.role not in {'owner','admin'}
                    or set(fields)!={'csrf','rationale','decision','confirm',*item_keys}
                    or fields.get('confirm')!='yes' or not 1<=len(item_keys)<=10):
                raise AccessDenied('explicit_routine_escalation_batch_required')
            items=[]
            for key in sorted(item_keys,key=lambda value:int(value.split('_')[1])):
                parts=fields[key].split('|')
                if len(parts)!=2 or not re.fullmatch('[1-9][0-9]?',parts[1]):
                    raise InvalidIdentityInput('invalid_routine_escalation_batch')
                items.append(dict(id=parts[0],assignment_revision=int(parts[1])))
            decide_routine_escalations(self.service,self._token,items,fields['decision'],fields['rationale'])
            return '303 See Other',b'',[('Location','/escalations')]
        escalation=re.fullmatch('/escalations(?:/('+ID+'))?',path)
        if escalation:
            from gabriel.identity.case_workflow import decide_finding_escalation,finding_escalations,read_finding_escalation,reassign_finding_reviewer
            item_id=escalation[1]
            if method=='POST':
                if not item_id or fields.get('confirm')!='yes':
                    raise AccessDenied('explicit_escalation_decision_required')
                revision=fields.get('assignment_revision','1')
                if not re.fullmatch('[1-9][0-9]?',revision):
                    raise InvalidIdentityInput('invalid_escalation_assignment_revision')
                keys=set(fields)-{'assignment_revision'}
                if keys=={'csrf','decision','rationale','confirm'}:
                    decide_finding_escalation(self.service,self._token,item_id,fields['decision'],fields['rationale'],expected_revision=int(revision))
                elif keys=={'csrf','replacement','rationale','confirm'} and 'assignment_revision' in fields:
                    reassign_finding_reviewer(self.service,self._token,item_id,int(revision),fields['replacement'],fields['rationale'])
                else:
                    raise AccessDenied('explicit_escalation_decision_required')
                return '303 See Other',b'',[('Location',path)]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            body='<p><a href="/reviews">Back to review inbox</a></p><p class="notice">Escalations are local requests for human review. Acknowledgment is not confirmation of an incident or authority to act. Gabriel does not notify anyone, close cases, or execute proposed steps here.</p>'
            if item_id:
                item=read_finding_escalation(self.service,self._token,item_id)
                base='/cases/'+e(item['case_id'])
                body+='<h2>'+e(item['title'])+'</h2><p><strong>Scope:</strong> one Gabriel case · <a href="'+base+'">Open case</a> · '+e(item['case_state'].title())+'</p>'
                body+='<p><strong>Accountable reviewer:</strong> '+e(item['reviewer_name'])+(' (currently unavailable)' if not item['reviewer_eligible'] else '')+'</p>'
                body+='<p><strong>Proposed next step:</strong> '+e(item['next_step'])+'</p><p><strong>Escalation rationale:</strong> '+e(item['rationale'])+'</p>'
                body+='<h3>Human assessment at submission</h3><p>Revision '+e(item['triage_revision'])+' · Priority '+e(item['priority'])+' · Exposure '+e(item['exposure'])+' · Confidence '+e(item['confidence'])+'</p>'
                body+='<p>'+e(item['triage_rationale'])+' · <a href="'+base+'/evidence/'+e(item['evidence_id'])+'">Review cited evidence and custody</a></p>'
                body+='<p><strong>Review state:</strong> '+e(item['decision'].title() if item['decision'] else 'Pending')+'</p>'
                due=iso(item['review_due_at'])
                body+='<p><strong>Review target (UTC):</strong> '+e(due or 'None selected')+(' · Overdue' if item['overdue'] else '')+'</p>'
                if not item['decision']:
                    body+='<p>Local reminder (UTC) · '+e(iso(item['reminder_at']))+(' · Escalated' if item['reminder_due'] or not item['reviewer_eligible'] else '')+'</p>'
                if item['decision']:
                    body+='<p>'+e(item['decision_rationale'])+' · Recorded '+e(iso(item['decided_at']))+' (UTC)</p>'
                if item['reassignments']:
                    body+='<h3>Reviewer changes</h3><p>Original reviewer: '+e(item['original_reviewer_name'])+'</p>'+table(['Replacement','Recorded by','Reason','Recorded (UTC)'],
                        [(e(r['reviewer_name']),e(r['recorded_by']),e(r['rationale']),e(iso(r['created_at']))) for r in item['reassignments']])
                revision_field='<input type="hidden" name="assignment_revision" value="'+e(item['assignment_revision'])+'">'
                if item['may_reassign']:
                    if item['replacement_reviewers']:
                        options=''.join('<option value="'+e(r['id'])+'">'+e(r['username'])+'</option>' for r in item['replacement_reviewers'])
                        body+=self._form(path,'Record reviewer replacement',revision_field+
                            '<label>Replacement reviewer<select name="replacement">'+options+'</select></label>'
                            '<label>Rationale<textarea name="rationale" required maxlength="400"></textarea></label>'
                            '<label><input type="checkbox" name="confirm" value="yes" required> Replace the unavailable reviewer without changing the review target.</label>')
                    else:body+='<p>No eligible replacement is available. The reviewer cannot be you or the original requester.</p>'
                if item['may_decide']:
                    body+=self._form(path,'Record local review',revision_field+
                        '<label>Decision<select name="decision"><option value="acknowledged">Acknowledge receipt</option><option value="declined">Decline review</option></select></label>'
                        '<label>Rationale<textarea name="rationale" required maxlength="400"></textarea></label>'
                        '<label><input type="checkbox" name="confirm" value="yes" required> Record this review only; do not execute the suggested step.</label>')
            else:
                rows,truncated=finding_escalations(self.service,self._token)
                body+='<p>Local reminders update while this view is open. They do not notify anyone outside Gabriel, reassign a reviewer, or change who can decide.</p>'
                def attention(row):
                    flags=[]
                    if row['overdue']:flags.append('Overdue')
                    if row['reviewer_unavailable']:flags.append('Reviewer unavailable')
                    return '; '.join(flags) or 'None flagged'
                body+=table(['Case','Priority','Accountable reviewer','Review state','Attention','Target (UTC)','Submitted (UTC)'],[
                    ('<a href="/escalations/'+e(row['id'])+'">'+e(row['title'])+'</a>',e(row['priority']).title(),e(row['reviewer_name']),
                     e(row['decision'].title() if row['decision'] else 'Pending'),e(attention(row)),
                     e(iso(row['review_due_at']) or 'None selected'),e(iso(row['created_at']))) for row in rows]) if rows else '<p>No finding escalations are visible to this account.</p>'
                if truncated:body+='<p>Showing 50 escalations, with pending urgent/elevated items first, then overdue and unavailable-reviewer items.</p>'
                if principal.role in {'owner','admin'}:
                    routine_batch=[row for row in rows if row['decision'] is None and row['priority']=='routine'
                        and row['reviewer_eligible'] and row['reviewer_id']==principal.user_id and not row['reminder_due']]
                    routine_batch=routine_batch[:10]
                    if routine_batch:
                        batch_fields='<p>Select up to ten pending routine reviews assigned to you. One shared decision and rationale are recorded separately on each selected item.</p><label>Decision<select name="decision"><option value="acknowledged">Acknowledge receipt</option><option value="declined">Decline review</option></select></label>'
                        for index,row in enumerate(routine_batch):
                            value=e(str(row['id']))+'|'+e(str(row['assignment_revision']))
                            batch_fields+='<label><input type="checkbox" name="item_'+str(index)+'" value="'+value+'"> Record decision for: '+e(row['title'])+'</label>'
                        batch_fields+='<label>Shared rationale<textarea name="rationale" required maxlength="400"></textarea></label>'
                        batch_fields+='<label><input type="checkbox" name="confirm" value="yes" required> I reviewed every selected item and authorize the selected decision for each one.</label>'
                        body+=self._form('/escalations/routine-batch','Record selected routine decisions',batch_fields)
                    else:
                        body+='<p>No pending routine reviews assigned to you are eligible for a batch decision.</p>'
            return '200 OK',self._page('Finding escalations',body,principal),[]
        escalation_submit=re.fullmatch('/cases/('+ID+')/triage/escalate',path)
        if escalation_submit:
            from gabriel.identity.case_workflow import ESCALATION_WINDOWS,submit_finding_escalation
            required={'csrf','revision','reviewer_id','rationale','next_step','confirm'}
            window=fields.get('review_minutes','')
            if (method!='POST' or (set(fields)-{'review_minutes'})!=required or fields['confirm']!='yes'
                    or window not in {'',*(str(value) for value,_ in ESCALATION_WINDOWS)}
                    or not re.fullmatch('[0-9]{1,3}',fields['revision'])):
                raise AccessDenied('explicit_finding_escalation_required')
            try:
                item_id=submit_finding_escalation(self.service,self._token,escalation_submit[1],int(fields['revision']),
                    fields['reviewer_id'],fields['rationale'],fields['next_step'],review_minutes=int(window) if window else None)
            except EvidenceError:
                return '409 Conflict',self._page('Escalation not recorded',
                    '<p>The cited evidence could not be verified in the current primary store. Return to the case and review the source and its custody.</p>',principal),[]
            return '303 See Other',b'',[('Location','/escalations/'+item_id)]
        triage=re.fullmatch('/cases/('+ID+')/triage(?:/('+ID+'))?',path)
        if triage:
            from gabriel.identity.case_workflow import ESCALATION_WINDOWS,TRIAGE_CHOICES,escalation_reviewers,record_triage,triage_state
            case_id,source_evidence_id=triage.groups()
            if method=='POST':
                if (set(fields)!={'csrf','revision','evidence_id','priority','exposure','confidence','rationale'}
                        or not re.fullmatch('[0-9]{1,3}',fields['revision'])):
                    raise AccessDenied('invalid_triage_form')
                record_triage(self.service,self._token,case_id,int(fields['revision']),fields['evidence_id'],
                    fields['priority'],fields['exposure'],fields['confidence'],fields['rationale'])
                return '303 See Other',b'',[('Location',path)]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            latest,allowed=triage_state(self.service,self._token,case_id)
            base='/cases/'+case_id
            body='<p><a href="'+base+'">Return to case</a> · <a href="/operations">Operations overview</a></p>'
            body+='<p class="notice">These are human judgments, not detected incidents or verified source facts. Priority is how soon to review; exposure is the estimated scope; confidence is how strong the current evidence is. Any field can remain unknown.</p>'
            if latest:
                body+='<h2>Latest recorded assessment</h2><p>Revision '+e(latest['revision'])+' · Recorded '+e(latest['created_at'])+'</p>'
                body+=table(['Priority','Exposure','Confidence'],[tuple(e(latest[k].title()) for k in TRIAGE_CHOICES)])
                body+='<p>'+e(latest['rationale'])+' · <a href="'+base+'/evidence/'+e(latest['evidence_id'])+'">Review cited evidence and custody</a></p>'
            else:body+='<p>No triage assessment recorded.</p>'
            if allowed:
                form='<input type="hidden" name="revision" value="'+e(latest['revision'] if latest else 0)+'">'
                for field,opts in TRIAGE_CHOICES.items():
                    form+='<label>'+field.title()+'<select name="'+field+'">'+''.join(
                        '<option value="'+v+'"'+(' selected' if latest and latest[field]==v else '')+'>'+v.title()+'</option>' for v in opts)+'</select></label>'
                prefill=source_evidence_id or (latest['evidence_id'] if latest else '')
                form+='<label>Evidence ID from this case<input name="evidence_id" maxlength="36" value="'+e(prefill)+'" required></label><label>Rationale<textarea name="rationale" maxlength="400" required></textarea></label>'
                body+='<p><a href="'+base+'/evidence-inventory">Find an evidence ID</a></p>'+self._form(path,'Record triage assessment',form)
            else:body+='<p>Only an owner, administrator or the assigned analyst can record triage on an open case.</p>'
            if latest and allowed:
                reviewers=escalation_reviewers(self.service,self._token,case_id)
                if reviewers:
                    form='<input type="hidden" name="revision" value="'+e(latest['revision'])+'">'
                    form+='<label>Accountable reviewer<select name="reviewer_id" required><option value="">Select another reviewer</option>'+''.join(
                        '<option value="'+e(row['id'])+'">'+e(row['username'])+'</option>' for row in reviewers)+'</select></label>'
                    form+='<label>Escalation rationale<textarea name="rationale" maxlength="400" required></textarea></label><label>Proposed next step<textarea name="next_step" maxlength="300" required></textarea></label>'
                    form+='<label>Optional review target<select name="review_minutes"><option value="">No target</option>'+''.join(
                        '<option value="'+str(value)+'">'+e(label)+'</option>' for value,label in ESCALATION_WINDOWS)+'</select></label>'
                    form+='<label><input type="checkbox" name="confirm" value="yes" required> Record this local handoff; do not execute the proposed step.</label>'
                    body+='<h2>Escalate the latest assessment</h2>'+self._form(path+'/escalate','Record local escalation',form)
                else:body+='<p>A different active owner or administrator is required to review an escalation.</p>'
            return '200 OK',self._page('Case triage',body,principal),[]
        if path in {'/operations/report/7','/operations/report/30'}:
            if method!='GET':raise AccessDenied('workbench_route_denied')
            from gabriel.identity.retention import RetentionService
            result=RetentionService(self.service._dsn,self.service.store).workbench_organization_report(self._token,int(path.rsplit('/',1)[1]))
            def report_link(days):
                current=' aria-current="page"' if result['days']==days else ''
                return '<a href="/operations/report/'+str(days)+'"'+current+'>'+str(days)+' days</a>'
            body='<p><a href="/operations">Back to operations</a> · <a href="/data-governance">Review organization data governance</a></p>'
            body+='<nav aria-label="Reporting period">'+report_link(7)+' · '+report_link(30)+'</nav>'
            body+='<p class="notice">Read-only counts from your organization’s saved investigation cases. Performance-test cases are excluded. These counts do not measure verified incidents, analyst performance, service levels, or the status of backups.</p>'
            body+='<h2>Case activity</h2><p>Rolling '+e(result['days'])+' days: <time datetime="'+e(iso(result['start_at']))+'">'+e(iso(result['start_at']))+'</time> through <time datetime="'+e(iso(result['end_at']))+'">'+e(iso(result['end_at']))+'</time> (UTC; end excluded).</p>'
            body+=table(['Measure','Cases'],[('Opened in period',e(result['opened_in_window'])),('Closed in period',e(result['closed_in_window']))])
            body+='<h2>Current snapshot</h2><p>Independent of the selected period. A case can appear in more than one row. A prepared disposition is not removal.</p>'
            body+=table(['Measure','Cases'],[('Open now',e(result['open_now'])),('Closed now',e(result['closed_now'])),
                  ('With active holds',e(result['cases_on_hold'])),('With prepared dispositions',e(result['cases_with_pending_disposition']))])
            body+='<h2>Open case ownership</h2><p>Uses only the latest recorded assignment. Unavailable means the assigned member can no longer act in that role. This report does not reassign cases.</p>'
            body+=table(['Measure','Cases'],[('Open with no assignee',e(result['open_unassigned'])),
                  ('Open with an unavailable assignee',e(result['open_assignee_unavailable']))])
            body+='<h2>Finding review backlog</h2><p>Current pending local escalations, independent of the reporting period. An escalation can be both overdue and assigned to an unavailable reviewer. A review target is not a service-level commitment. <a href="/escalations">Open finding escalations</a>.</p>'
            body+=table(['Measure','Escalations'],[('Pending review',e(result['escalations_pending'])),
                  ('Past a recorded target',e(result['escalations_overdue'])),
                  ('With an unavailable reviewer',e(result['escalations_reviewer_unavailable']))])
            return '200 OK',self._page('Organization case report',body,principal),[]
        if path=='/data-governance/lifecycle':
            from gabriel.identity.retention import POLICY_DEFAULTS,RetentionService
            if method!='POST' or principal.role not in {'owner','admin'}:
                raise AccessDenied('workbench_route_denied')
            names=set(POLICY_DEFAULTS)|{'revision'}
            apply='approval' in fields
            if (set(fields)!=names|{'csrf'}|({'approval','confirm'} if apply else set())
                    or any(not re.fullmatch('[0-9]{1,4}',fields[key]) for key in names)):
                raise AccessDenied('invalid_retention_policy_form')
            policy={key:int(fields[key]) for key in POLICY_DEFAULTS}
            revision=int(fields['revision'])
            payload=json.dumps([str(principal.organization_id),revision,policy],sort_keys=True).encode()
            signature=hmac.new(self._csrf.encode(),b'lifecycle/'+self._token.encode()+payload,sha256).hexdigest()
            if apply and (fields['confirm']!='yes' or not fields['approval'].isascii()
                          or not hmac.compare_digest(fields['approval'],signature)):
                raise AccessDenied('lifecycle_preview_required')
            result=RetentionService(self.service._dsn,self.service.store).lifecycle(self._token,policy,revision,apply=apply)
            if apply:
                return '303 See Other',b'',[('Location','/data-governance')]
            impact=result['impact']
            body='<p><a href="/data-governance">Change proposed values</a></p><h2>Preview before saving</h2>'
            body+=table(['Record','Proposed days','Records at or past that review age'],[
                ('Evidence · effective minimum '+e(result['floor_days']),e(policy['days']),e(impact['evidence_past_floor'])),
                ('Closed cases',e(policy['case_days']),e(impact['closed_cases'])),
                ('Audit entries',e(policy['audit_days']),e(impact['audit_entries'])),
                ('Backup snapshots',e(policy['backup_days']),'Run assess-backup on each archive'),
                ('Memory with remaining original lifetime',e(policy['memory_days']),e(impact['memory_past_ceiling']))])
            body+='<p>Active holds · '+e(impact['active_holds'])+'. Counts can include held or already excluded records. Cases, audit entries and backups require separate review. Saving cannot erase records or release a hold. Shorter memory limits restrict retrieval immediately and cannot be reversed for existing references.</p>'
            hidden=''.join('<input type="hidden" name="'+key+'" value="'+e(value)+'">' for key,value in
                           dict(policy,revision=revision,approval=signature).items())
            body+=self._form(path,'Save reviewed policy',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Record this revision for my organization.</label>')
            return '200 OK',self._page('Organization data governance',body,principal),[]
        if path=='/data-governance/action-policy':
            if method!='POST' or principal.role not in {'owner','admin'}:
                raise AccessDenied('workbench_route_denied')
            if (set(fields)!={'csrf','revision','distinct_approver','approval_ttl','confirm'}
                    or fields['confirm']!='yes' or fields['distinct_approver'] not in {'yes','no'}
                    or not re.fullmatch('[0-9]{1,4}',fields['revision'])
                    or not re.fullmatch('[0-9]{2,3}',fields['approval_ttl'])):
                raise AccessDenied('invalid_action_policy_form')
            from gabriel.identity.actions import ActionService
            ActionService(self.service._dsn,self.service.store).set_policy(self._token,
                distinct_approver=fields['distinct_approver']=='yes',approval_ttl=int(fields['approval_ttl']),
                expected_revision=int(fields['revision']))
            return '303 See Other',b'',[('Location','/data-governance')]
        if path=='/data-governance/retention':
            if method!='POST' or principal.role not in {'owner','admin'}:
                raise AccessDenied('workbench_route_denied')
            if set(fields)!={'csrf','days'} or not re.fullmatch('[0-9]{1,4}',fields['days']):
                raise AccessDenied('invalid_retention_policy_form')
            from gabriel.identity.retention import RetentionService
            RetentionService(self.service._dsn,self.service.store).set_retention(self._token,int(fields['days']))
            return '303 See Other',b'',[('Location','/data-governance')]
        if path=='/data-governance':
            if method!='GET':raise AccessDenied('workbench_route_denied')
            from gabriel.identity.actions import ActionService
            from gabriel.identity.retention import RetentionService
            retention=RetentionService(self.service._dsn,self.service.store)
            result=retention.workbench_organization_attention(self._token)
            try:
                policy=retention.get_retention(self._token)
            except AccessDenied as exc:
                if str(exc)!='retention_policy_required':raise
                policy=None
            try:
                action_policy=ActionService(self.service._dsn,self.service.store).get_policy(self._token)
            except AccessDenied as exc:
                if str(exc)!='action_policy_required':raise
                action_policy=None
            body='<p><a href="/operations">Back to operations</a> · <a href="/data-governance">Refresh organization governance</a></p>'
            body+='<p class="notice">Policy changes are audited. This view shows active holds and primary-store dispositions awaiting an outcome. A prepared disposition is not removal. This view does not establish the status of backups or other copies.</p>'
            body+='<h2>Organization retention policy</h2>'
            if policy:
                body+='<p>Policy revision '+e(policy['revision'])+' · Configured: '+e(policy['days'])+' days · Historical floor: '+e(policy['floor_days'])+' days.</p><p>Lowering the current setting does not shorten this historical floor. Meeting the floor alone does not authorize deletion.</p>'
            else:
                body+='<p>No retention policy configured. Evidence disposition is not permitted without a policy.</p>'
            body+='<h2>Local approval policy</h2>'
            if action_policy:
                distinct='A different owner/administrator must approve' if action_policy['distinct_approver'] else 'The requester may approve'
                body+='<p>Policy revision '+e(action_policy['revision'])+' · '+e(distinct)+' · Approval validity '+e(action_policy['approval_ttl'])+' seconds.</p>'
            else:
                body+='<p>No local approval policy configured. Case-closure proposals are not admitted without one.</p>'
            if principal.role in {'owner','admin'}:
                action_inputs=('<input type="hidden" name="revision" value="'+e(action_policy['revision'] if action_policy else 0)+'">'
                    '<label>Distinct approver<select name="distinct_approver"><option value="yes"'+(' selected' if not action_policy or action_policy['distinct_approver'] else '')+'>Required</option><option value="no"'+(' selected' if action_policy and not action_policy['distinct_approver'] else '')+'>Not required</option></select></label>'
                    '<label>Approval validity (seconds)<input name="approval_ttl" type="number" min="60" max="900" step="1" value="'+e(action_policy['approval_ttl'] if action_policy else 300)+'" required></label>'
                    '<label><input type="checkbox" name="confirm" value="yes" required> Replace the organization approval policy. This invalidates pending case-closure consent.</label>')
                body+=self._form('/data-governance/action-policy','Set local approval policy',action_inputs)
                body+=self._form('/data-governance/retention','Set organization retention policy',
                    '<label>Retention period (days)<input name="days" type="number" min="1" max="3650" step="1" value="'+e(policy['days'] if policy else '')+'" required></label><p>Changes create an audited revision. The longest configured period remains the historical minimum; legal holds and separate disposition approval still apply.</p>')
                from gabriel.identity.retention import POLICY_DEFAULTS
                labels=dict(days='Evidence minimum',case_days='Closed case review',audit_days='Audit history review',
                            backup_days='Backup review',memory_days='Maximum memory use')
                values=policy or POLICY_DEFAULTS
                inputs='<input type="hidden" name="revision" value="'+e(policy['revision'] if policy else 0)+'">'
                for key,label in labels.items():
                    inputs+='<label>'+label+' (days)<input type="number" name="'+key+'" min="1" max="'+('30' if key=='memory_days' else '3650')+'" value="'+e(values[key])+'" required></label>'
                body+='<h2>Retention by record type</h2><p>Review periods guide manual decisions. Only the evidence minimum and memory ceiling restrict use directly. No automatic deletion occurs. Unsaved defaults apply only after confirmation.</p>'
                body+=self._form('/data-governance/lifecycle','Preview policy effects',inputs)
            if result['rows']:
                body+=table(['Case governance','Case state','Active holds','Prepared dispositions','Latest recorded attention item (UTC)'],[
                    ('<a href="/cases/'+e(r['id'])+'/governance">'+e(r['title'])+'</a>',
                     e(r['state'].title()),e(r['holds']),e(r['prepared']),e(r['latest'])) for r in result['rows']])
            else:body+='<p>No active holds or prepared dispositions are recorded for this organization.</p>'
            if result['truncated']:body+='<p>Showing 30 cases. Other cases needing governance review are omitted.</p>'
            return '200 OK',self._page('Organization data governance',body,principal),[]
        if path=='/environment':
            if method!='GET' or principal.role not in {'owner','admin'}:raise AccessDenied('environment_owner_required')
            from gabriel.identity.environment import organization_view
            bundle=organization_view(self.service,self._token);profile=bundle['profile']
            body='<p class="notice">Organization-wide counts summarize owner/admin-reported assessments. They do not confirm source ownership, live coverage, control effectiveness or compliance.</p>'
            body+='<h2>Cases and source snapshots</h2>'
            body+=table(['Measure','Reported count'],[
                ('Cases',e(profile['cases']['total'])),('Open cases',e(profile['cases']['open'])),
                ('Closed cases',e(profile['cases']['closed'])),('Cases with reviewed event snapshots',e(profile['cases_with_reviewed_snapshots']))])
            source=profile['source_assessments']
            body+='<h2>Source assessment summary</h2>'
            body+=table(['Reported measure','Count'],[
                ('Source assessment records',e(source['reported_sources'])),
                ('Coverage reported complete / partial / unknown',e(source['coverage_complete'])+' / '+e(source['coverage_partial'])+' / '+e(source['coverage_unknown'])),
                ('Freshness reported current / stale / unknown',e(source['freshness_current'])+' / '+e(source['freshness_stale'])+' / '+e(source['freshness_unknown'])),
                ('Authority reported confirmed / limited / unverified',e(source['authority_reported_confirmed'])+' / '+e(source['authority_limited'])+' / '+e(source['authority_unverified'])),
                ('Effectiveness reported effective / partial / ineffective / not assessed',
                    e(source['effectiveness_reported_effective'])+' / '+e(source['effectiveness_partial'])+' / '+e(source['effectiveness_reported_ineffective'])+' / '+e(source['effectiveness_not_assessed']))])
            controls=profile['control_assessments']
            body+='<h2>Control configuration summary</h2>'
            body+=table(['Reported measure','Count'],[
                ('Control records',e(controls['reported_controls'])),
                ('Effectiveness reported effective / partial / ineffective / not assessed',
                    e(controls['effectiveness_reported_effective'])+' / '+e(controls['effectiveness_partial'])+' / '+e(controls['effectiveness_reported_ineffective'])+' / '+e(controls['effectiveness_not_assessed']))])
            body+='<h2>Recent reviewed snapshots</h2><p>Up to five recent event snapshots per case are listed, with a 200-snapshot page limit. “Prior” means an older supplied snapshot, not a verified historical state. Open a case to inspect its evidence.</p>'
            body+=table(['Case','Snapshot observed','Position','Source references'],[
                ('<a href="/cases/'+e(row['case_id'])+'/environment">'+e(row['case_title'])+'</a> · '+e(row['case_state']),
                 e(row['observed_at']),e(row['position']),e(row['source_reference_count'])+' · <a href="/cases/'+e(row['case_id'])+'/attack-reviews/'+e(row['snapshot_id'])+'">Inspect saved review</a>')
                for row in profile['reviewed_snapshots']]) if profile['reviewed_snapshots'] else '<p>No reviewed event snapshots have been recorded.</p>'
            if profile['reviewed_snapshots_truncated']:body+='<p>Showing 200 recent snapshots; older snapshot records are omitted from this page.</p>'
            if profile['reviewed_snapshots_unavailable']:body+='<p>'+e(profile['reviewed_snapshots_unavailable'])+' saved snapshot records could not be verified and are omitted. Their source references are not included in this inventory.</p>'
            body+='<h2>Evidence-linked source inventory</h2><p>The inventory combines sources seen in the recent reviewed event snapshots with saved owner/admin assessments. Unassessed sources remain unknown and are not counted as covered.</p>'
            body+=table(['Case','Source record','Reported owner','Coverage / authority / freshness','Reported effectiveness','Controls','Assessment / revision','Updated / last seen'],[
                ('<a href="/cases/'+e(row['case_id'])+'/environment">'+e(row['case_title'])+'</a> · '+e(row['case_state']),
                 '<a href="/cases/'+e(row['case_id'])+'/evidence/'+e(row['evidence_id'])+'">Review '+e(row['evidence_id'])+'</a>',
                 e(row['owner']),e(row['coverage'])+' / '+e(row['authority'])+' / '+e(row['freshness']),
                 e(row['effectiveness']),e(', '.join(control['control_name'] for control in row['controls']) or 'No control reports'),
                 e(row['assessment_state'])+' · rev '+e(row['revision']),
                 e(row['updated_at'] or 'not recorded')+' · '+e(row['last_seen_snapshot_at'] or 'not seen in listed snapshots'))
                for row in profile['source_inventory']]) if profile['source_inventory'] else '<p>No owner/admin source assessments have been recorded.</p>'
            if profile['source_inventory_truncated']:body+='<p>Showing 200 assessed sources; additional records are omitted.</p>'
            body+='<p>System state: '+e(profile['assessment_state'])+'. Live environment verified: no. Security effectiveness validated: no. Compliance assessed: no.</p><p>Summary checksum '+e(bundle['digest'])+'</p>'
            return '200 OK',self._page('Organization environment summary',body,principal),[]
        if path=='/operations/entity-candidates':
            if principal.role not in {'owner','admin'}: raise AccessDenied('operation_not_permitted')
            if method not in {'GET','POST'}: raise AccessDenied('workbench_route_denied')
            body='<p><a href="/operations">Back to operations</a></p>'
            body+='<p class="notice">Compare recent investigation reports by entity key and fact type or by a shared rule, service, asset, session, token or artifact reference. Raw keys remain hidden. Gabriel checks each cited receipt and saves no association. A match cannot establish identity or cause. Missing matches do not prove cases are unrelated.</p>'
            if method=='POST':
                if set(fields)!={'csrf','confirm'} or fields['confirm']!='yes': raise AccessDenied('explicit_entity_candidate_scan_required')
                from gabriel.identity.case_workflow import discover_supplied_entity_key_candidates
                result=discover_supplied_entity_key_candidates(self.service,self._token)
                body+='<h2>Scan result</h2><p>Checked '+e(result['cases_considered'])+' of '+e(result['cases_available'])+' investigation cases and '+e(result['reports_checked'])+' recent ready evidence artifacts.</p>'
                if result['state']=='none': body+='<p>No supported match was found in the evidence that could be checked.</p>'
                else:
                    rows=[]
                    for number,candidate in enumerate(result['candidates'],1):
                        basis='Entity key' if candidate['basis']=='entity' else 'Typed reference'
                        basis+=' · '+candidate['kind'].replace('_',' ').title()
                        context='Distinct source contents · '+str(candidate['distinct_source_contents'])
                        context+=' · '+('Overlapping reported times' if candidate['windows_overlap'] else 'Separate reported times')
                        if candidate['different_reported_aliases']:
                            context+=' · Different aliases reported'
                        for item in candidate['cases']:
                            base='/cases/'+item['case_id']
                            reports=' · '.join('<a href="'+base+'/evidence/'+e(ref)+'">Fact report</a>' for ref in item['reports'])
                            sources=' · '.join('<a href="'+base+'/evidence/'+e(ref)+'">Source receipt</a>' for ref in item['sources'])
                            rows.append(('Lead '+str(number),e(basis),e(context),'<a href="'+base+'">Open case</a>',reports,sources,e(item['first_time'])+' to '+e(item['last_time'])))
                    if rows:
                        body+=table(['Unverified lead','Match basis','Evidence context','Case','Fact reports','Verified sources','Reported time range'],rows)
                    body+='<h2>Cross-case event timelines</h2><p>Two different fact types reference the same supplied identity or service within 15 minutes. The source contents differ. Check both receipts and the reported times. A shared reference cannot prove identity, independence or cause.</p>'
                    events=[]
                    for number,pair in enumerate(result['timelines'],1):
                        for event in pair['events']:
                            base='/cases/'+event['case_id']
                            events.append(('Pair '+str(number),e(pair['domain']),e(event['time']),e(event['fact_type']),
                                '<a href="'+base+'">Open case</a> · <a href="'+base+'/evidence/'+e(event['report_id'])+'">Fact report</a> · '
                                '<a href="'+base+'/evidence/'+e(event['source_id'])+'">Source receipt</a>'))
                    if events:
                        body+=table(['Candidate','Shared reference','Reported time (UTC)','Fact','Provenance'],events)
                    else:
                        body+='<p>No eligible pair in the checked records.</p>'
                    if result['timelines_truncated']:
                        body+='<p>Partial timeline. At most 256 recent events per reference and 20 pairs are included.</p>'
                    body+='<h2>Multi-key case bundles</h2><p>These navigation groups contain case pairs with at least two distinct exact supplied entity-key leads in the bounded scan. The keys stay hidden. A bundle is not a verified identity, incident, cause or confidence score; no case link is saved.</p>'
                    if result['correlated_bundles']:
                        bundle_rows=[]
                        for number,bundle in enumerate(result['correlated_bundles'],1):
                            cases=[];sources=set()
                            for item in bundle['cases']:
                                base='/cases/'+item['case_id']
                                cases.append('<a href="'+base+'">Open case '+e(item['case_id'])+'</a>')
                                sources.update('<a href="'+base+'/evidence/'+e(ref)+'">Inspect verified source receipt</a>' for ref in item['sources'])
                            bundle_rows.append(('Bundle '+str(number),e(bundle['shared_key_count']),
                                e(', '.join(kind.replace('_',' ').title() for kind in bundle['fact_types'])),
                                ' · '.join(cases),' · '.join(sorted(sources))))
                        body+=table(['Bundle','Exact key leads','Fact types','Cases','Verified source receipts'],bundle_rows)
                        if result['bundles_truncated']:body+='<p>Showing 20 bundles; additional pairs are omitted.</p>'
                    else:
                        body+='<p>No case pair met the two-key bundle display threshold in this bounded scan.</p>'
                if result['unavailable_candidates']: body+='<p>'+e(result['unavailable_candidates'])+' candidate groups were hidden because their sources could not be verified.</p>'
                if result['unavailable_artifacts']: body+='<p>'+e(result['unavailable_artifacts'])+' artifacts could not be verified or exceeded the source limits.</p>'
                if result['truncated']: body+='<p>Scan limits were reached; older cases, artifacts or leads may be omitted.</p>'
                body+='<h2>Limitations</h2>'+''.join('<p>'+e(item)+'</p>' for item in result['limitations'])
            body+=self._form('/operations/entity-candidates','Scan recent evidence','<label><input type="checkbox" name="confirm" value="yes" required> I understand these are unverified leads, not confirmed identities or incidents.</label>')
            return '200 OK',self._page('Supplied entity-key candidates',body,principal),[]
        if path=='/operations/organization-report':
            if (method!='POST' or principal.role not in {'owner','admin'}
                    or set(fields)!={'csrf','days'} or fields['days'] not in {'1','7','30','90'}):
                raise AccessDenied('organization_report_denied')
            from gabriel.identity.operations import organization_report
            snapshot=organization_report(self.service,self._token,int(fields['days']))
            return '200 OK',json.dumps(snapshot,allow_nan=False,sort_keys=True).encode(),[
                ('Content-Type','application/json'),('Content-Disposition','attachment; filename="gabriel-organization-report.json"')]
        if path=='/operations':
            if method!='GET': raise AccessDenied('workbench_route_denied')
            result=operations_overview(self.service,self._token)
            body='<details class="setup"><summary>How to read saved priorities and capture freshness</summary><p>Saved metadata only. A recent capture is not proof of a live connection, coverage, or source accuracy. Captures are marked stale after 15 minutes. Priority, exposure and confidence are independent human assessments. Explicit priority sorts urgent first; blank assessments are not inferred from a case, run or source status. Compliance mapping is separate and is not assessed in this operations queue.</p></details>'
            body+='<p><a href="#open-queue">Open cases ↓</a> · <a href="/escalations">Review finding escalations</a> · '+('<a href="/environment">Organization environment summary</a>' if principal.role in {'owner','admin'} else '')+'</p>'
            from gabriel.identity.operations import review_signals
            body+='<h2>Urgent review suggestions</h2>'
            try:
                signals=review_signals(self.service,self._token)
            except IdentityUnavailable:
                body+='<p role="alert">Gabriel could not load the local hunt queue. Check saved reviews in each case before concluding that no items need attention.</p>'
            else:
                body+='<p>These are saved local pattern matches in open investigations, oldest first. Check the source time and possible benign explanations. A suggestion starts a local reminder and leaves the human assessment unchanged. A later triage entry for the same input clears the suggestion.</p>'
                if signals['rows']:
                    pending=[]
                    for signal in signals['rows']:
                        location='/cases/'+signal['case_id']
                        next_step=('<a href="'+location+'/triage/'+e(signal['input_id'])+'">Triage this input</a>'
                            if signal['can_triage'] else 'Triage requires case assignment or an administrator')
                        pending.append((e(signal['title']),e(signal['findings']),e(signal['as_of']),e(signal['created_at']),
                            '<a href="'+location+'/attack-reviews/'+e(signal['run_id'])+'">Inspect saved findings</a> · '+next_step))
                    body+=table(['Case','Candidates','Source snapshot','Review saved','Human review'],pending)
                elif not signals['unverifiable']:
                    body+='<p>No visible local hunt findings await triage.</p>'
                if signals['unverifiable']:
                    body+='<p role="alert">Records omitted because the result or evidence reference could not be checked · '+e(signals['unverifiable'])+'</p>'
                if signals['truncated']:
                    body+='<p>Showing the oldest 50 pending reviews. Additional records are omitted.</p>'
            if principal.role in {'owner','admin'}:
                body+='<details><summary>Organization activity and retention report</summary><p>Download investigation counts for the selected period plus the current open cases, human assessments, evidence volume, retention policy and holds. Performance cases, evidence text and names are excluded. Export counts do not confirm deletion of external copies. Each download request is audited.</p>'
                body+=self._form('/operations/organization-report','Download organization report (JSON)',
                    '<label>Activity period<select name="days"><option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30" selected>Last 30 days</option><option value="90">Last 90 days</option></select></label>')+'</details>'
            from gabriel.identity.case_workflow import finding_escalations
            try:
                escalation_rows,escalations_truncated=finding_escalations(self.service,self._token)
                escalation_queue_available=True
            except IdentityUnavailable:
                escalation_rows,escalations_truncated=[],False
                escalation_queue_available=False
            if not escalation_queue_available:
                body+='<h2>Finding escalation queue unavailable</h2><p>The operations snapshot loaded, but Gabriel could not load the review queue. This is not an empty queue; reload the overview to check current escalation state.</p>'
            elif escalation_rows:
                def escalation_status(row):
                    if row['decision']:return row['decision'].title()
                    if row['reviewer_unavailable']:return 'Reviewer unavailable — reassign'
                    if row['overdue']:return 'Past review target'
                    return 'Awaiting reviewer'
                body+='<h2>Finding escalation queue</h2><p>Local human handoffs only. Pending urgent and elevated items appear first, followed by overdue and unavailable-reviewer items; completed decisions follow pending requests. Priority is a human assessment; this list does not infer urgency, confirm an incident or trigger an external action.</p>'
                body+=table(['Case','Accountable reviewer','Human priority','State','Created (UTC)','Target (UTC)','Record'],[
                    (e(row['title']),e(row['reviewer_name']),e(row['priority'].title()),e(escalation_status(row)),e(iso(row['created_at'])),
                     e(iso(row['review_due_at']) if row['review_due_at'] else 'No target'),
                     '<a href="/escalations/'+e(row['id'])+'">Review or reassign</a>')
                    for row in escalation_rows])
                if escalations_truncated:body+='<p>Showing the first 50 entries; older escalation requests are omitted.</p>'
                routine_by_reviewer={}
                for row in escalation_rows:
                    if (row['decision'] is None and row['priority']=='routine'
                            and row['reviewer_eligible'] and not row['reviewer_unavailable'] and not row['reminder_due']):
                        routine_by_reviewer.setdefault(row['reviewer_name'],[]).append(row)
                if routine_by_reviewer:
                    routine_count=sum(len(items) for items in routine_by_reviewer.values())
                    body+='<details class="routine-review-batch"><summary>Routine reviews grouped by reviewer ('+e(routine_count)+')</summary><p>This is a navigation aid only. Each review is separate and requires its own decision; no batch decision is applied.</p>'
                    for reviewer,items in sorted(routine_by_reviewer.items()):
                        body+='<h3>'+e(reviewer)+'</h3>'+table(['Case','Review target (UTC)','Review individually'],[
                            (e(row['title']),e(iso(row['review_due_at']) if row['review_due_at'] else 'No target'),
                             '<a href="/escalations/'+e(row['id'])+'">Open review</a>')
                            for row in items])
                    body+='</details>'
            elif escalation_queue_available:body+='<h2>Finding escalation queue</h2><p>No finding escalations are visible to this account.</p>'
            if principal.role in {'owner','admin'}:
                from gabriel.identity.case_workflow import organization_case_association_candidates
                try:
                    bundles,bundles_truncated=organization_case_association_candidates(self.service,self._token)
                except IdentityUnavailable:
                    body+='<h2>Candidate case links unavailable</h2><p>Gabriel could not confirm recorded candidate links. The operations snapshot and any loaded escalation queue remain available; this is not an empty link list.</p>'
                else:
                    body+='<h2>Manually recorded candidate case links</h2><p class="notice">These analyst-reviewed links are leads for investigation. They do not establish a shared entity, incident, cause or independent corroboration and do not change case priority.</p>'
                    body+='<p><a href="/operations/entity-candidates">Scan recent evidence for repeated supplied entity keys</a></p>'
                    if bundles:
                        body+=table(['Case A','Evidence A','Case B','Evidence B','Reviewer confidence','Rationale','Recorded (UTC)'],[
                            ('<a href="/cases/'+e(row['case_a'])+'">'+e(row['title_a'])+'</a>',
                             '<a href="/cases/'+e(row['case_a'])+'/evidence/'+e(row['evidence_a'])+'">Inspect evidence</a>',
                             '<a href="/cases/'+e(row['case_b'])+'">'+e(row['title_b'])+'</a>',
                             '<a href="/cases/'+e(row['case_b'])+'/evidence/'+e(row['evidence_b'])+'">Inspect evidence</a>',
                             e(row['review_confidence'].title()),e(row['rationale']),e(iso(row['created_at'])))
                            for row in bundles])
                    else:
                        body+='<p>No active candidate links have been recorded between investigation cases.</p>'
                    if bundles_truncated:body+='<p>Showing the latest 20 candidate case links; older links are omitted.</p>'
            if principal.role in {'owner','admin'}:
                body+='<p><a href="/data-governance">Review organization data governance</a> · <a href="/operations/report/7">Open organization case report</a></p>'
            body+='<p>Snapshot as of <time datetime="'+e(result['checked_at'])+'">'+e(result['checked_at'])+'</time> (UTC). <a href="/operations">Refresh operations overview</a></p>'
            if not result['cases']:
                body+='<p>No open cases. Closed cases remain in the case list. <a href="/cases">Review investigations</a></p>'
                body+='<span id="open-queue"></span>'
                if principal.role!='viewer':body+='<p><a href="/cases/new">Create an investigation</a></p>'
            else:
                body+='<h2 id="open-queue">Open cases</h2>'
                rows=[]
                for row in result['cases']:
                    base='/cases/'+row['id']
                    state='<a href="'+base+'/gabriel/activity/run/'+e(row['run_id'])+'">'+e(row['run_state'])+'</a>' if row['run_id'] else e(row['run_state'])
                    title='<a href="'+base+'">'+e(row['title'])+'</a>'
                    if row['purpose']=='performance_test': title+=' (performance test)'
                    priority='<a data-priority="'+e(row['priority'])+'" href="'+base+'/triage">'+e(row['priority'].title())+'</a>' if row['priority'] else 'Not recorded'
                    rows.append((title+'<small>'+e(row['owner'])+'</small>',priority,
                        e(row['exposure'].title()) if row['exposure'] else 'Not assessed',
                        e(row['confidence'].title()) if row['confidence'] else 'Not assessed',
                        state,guardian_ui.desk.stamp(row['tracked_at']),e(row['freshness'])+
                        '<small>'+guardian_ui.desk.stamp(row['last_capture'],'No receipt')+'</small>'))
                body+=table(['Case / owner','Priority','Exposure','Confidence','Latest supervisor run','Last tracked update (UTC)','Browser source freshness'],rows)
            if result['truncated']: body+='<p>Showing 100 open cases. Some older cases are omitted.</p>'
            return '200 OK',self._page('Operations overview',body,principal),[]
        if method=='GET' and path in {'/','/cases'}:
            rows=self.service.list_cases(self._token)
            body='<p class="notice">Coverage is partial. Case priority reflects analyst triage. Gabriel only reviews sources you explicitly select for a case.</p>'
            if not rows:
                body+='<section class="start-here"><p class="eyebrow">YOUR FIRST INVESTIGATION</p><h2>Start with a case. Gabriel will guide the review.</h2><p>Create a case for the incident. Then use the case’s browser connection or review evidence already saved to it.</p><ol><li>Create a case and state the investigation question.</li><li>Choose Connect a browser tab from the case, or work with evidence already saved to it.</li><li>Open Chat with Gabriel to check readiness, review the scope and start the investigation.</li><li>Open Live activity to follow the supervisor and delegated specialists, then review the cited report.</li></ol>'
                if principal.role!='viewer':body+='<div class="start-actions"><a class="primary" href="/cases/new">Create an investigation</a><a href="/sources">View browser health</a></div>'
                else:body+='<p>Ask an analyst or administrator to create and assign a case to you.</p>'
                body+='</section><div class="empty-state"><span class="empty-mark" aria-hidden="true">◇</span><h2>Your case workspace is ready</h2><p id="empty">No cases yet.</p><p>Case notes, evidence, specialist reviews and Gabriel’s supervisor stay together in the case record.</p></div>'
            else:
                body+='<div class="queue-actions">'
                if principal.role!='viewer':body+='<div class="start-actions"><a class="primary" href="/cases/new">Create an investigation</a><a href="/sources">View browser health</a></div>'
                body+='</div>'
                cases=operations_overview(self.service,self._token)['cases'] if principal.role!='viewer' else []
                body+=guardian_ui.desk.queue(rows,cases,table)+'<script>'+guardian_ui.FILTER+'</script>'
            body+='<p class="muted">Showing up to 100 most recently created cases.</p>'
            return '200 OK',self._page('Investigations',body,principal),[]
        if path=='/cases/new' and method=='GET':
            if principal.role=='viewer': raise AccessDenied('operation_not_permitted')
            form_nonce=secrets.token_urlsafe(32)
            body=self._form('/cases','Create case','<input type="hidden" name="nonce" value="'+form_nonce+'"><label>Case title<input name="title" maxlength="160" required></label><label>Purpose<select name="purpose"><option value="investigation">Investigation</option><option value="performance_test">Performance test — learning disabled</option></select></label>')
            return '200 OK',self._page('New investigation',body,principal),[]
        if path=='/cases' and method=='POST':
            if set(fields)-{'purpose'}!={'csrf','nonce','title'}: raise AccessDenied('fresh_case_form_required')
            case=self.service.create_case(self._token,fields['title'],purpose=fields.get('purpose','investigation'),request_id=fields['nonce'])
            return '303 See Other',b'',[('Location','/cases/'+str(case['id']))]
        close=re.fullmatch('/cases/('+ID+')/close/(propose|'+ID+')(?:/(submit|execute|cancel))?',path)
        if close:
            from gabriel.identity.actions import ActionService
            case_id,target,operation=close.groups()
            actions=ActionService(self.service._dsn,self.service.store)
            detail_path='/cases/'+case_id+'/close/'+target
            if target=='propose':
                if (operation or method!='POST' or principal.role=='viewer'
                        or set(fields)!={'csrf','request_id','rationale','confirm'} or fields['confirm']!='yes'):
                    raise AccessDenied('explicit_case_closure_proposal_required')
                proposal=actions.propose_close(self._token,case_id,fields['request_id'],fields['rationale'])
                return '303 See Other',b'',[('Location','/cases/'+case_id+'/close/'+str(proposal['id']))]
            row=actions.get_action(self._token,target)
            if method=='POST':
                if (operation not in {'submit','execute','cancel'} or set(fields)!={'csrf','digest','confirm'}
                        or fields['confirm']!='yes' or not re.fullmatch('[a-f0-9]{64}',fields['digest'])
                        or fields['digest']!=row['digest']):
                    raise AccessDenied('explicit_case_closure_action_required')
                if operation=='submit':
                    actions.submit(self._token,target)
                elif operation=='execute':
                    actions.execute(self._token,target)
                else:
                    actions.end(self._token,target,'cancelled')
                return '303 See Other',b'',[('Location',detail_path)]
            if method!='GET' or operation:
                raise AccessDenied('workbench_route_denied')
            base='/cases/'+case_id
            body='<p><a href="'+base+'">Return to case</a> · <a href="/reviews">Open review inbox</a></p>'
            body+='<p class="notice">Case closure affects only this Gabriel case record. It does not declare an incident outcome, erase evidence, close external tickets or authorize response.</p>'
            body+='<h2>Closure request</h2><p>State: '+e(row['effective_state'])+' · Recorded state: '+e(row['state'])+' · Expires '+e(iso(row['expires_at']))+'</p>'
            body+='<p><strong>Rationale:</strong> '+e(row['payload']['rationale'])+'</p>'
            if row['state']=='pending_approval':
                body+='<p><a href="/reviews/'+e(row['id'])+'">Open the pending human review</a></p>'
            body+='<h3>Evidence bound at proposal</h3><ul>'
            body+=''.join('<li><a href="'+base+'/evidence/'+e(item['id'])+'">'+e(item['id'])+'</a></li>' for item in row['payload']['evidence'])+'</ul>'
            if row['execution']:
                body+='<h3>Execution receipt</h3>'+table(['Executor','Digest','Recorded (UTC)'],[(e(row['execution']['executor_id']),e(row['execution']['digest']),e(iso(row['execution']['created_at'])))])
                body+='<p>Result state: '+e(row['execution']['result'].get('state','unrecorded'))+'</p>'
            hidden='<input type="hidden" name="digest" value="'+e(row['digest'])+'">'
            if row['state']=='proposed' and row['effective_state']=='proposed' and row['requested_by']==principal.user_id:
                body+=self._form(detail_path+'/submit','Submit for human review',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Submit this exact closure proposal for review.</label>')
            if row['state']=='approved' and row['effective_state']=='approved' and principal.role in {'owner','admin'}:
                body+=self._form(detail_path+'/execute','Close this Gabriel case',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Execute the approved local case closure. Evidence and custody are retained.</label>')
            if row['state'] in {'proposed','pending_approval','approved'} and (principal.role in {'owner','admin'} or row['requested_by']==principal.user_id):
                body+=self._form(detail_path+'/cancel','Cancel this closure request',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Cancel this exact closure request before execution.</label>')
            return '200 OK',self._page('Case closure',body,principal),[]
        action=re.fullmatch('/cases/('+ID+')/(assign|question|answer)',path)
        if method=='POST' and action:
            case_id,operation=action.groups()
            if operation=='assign' and set(fields)=={'csrf','request_id','assigned_to'}:
                self.service.assign_case(self._token,case_id,fields['request_id'],fields['assigned_to'] or None)
            elif operation=='question' and set(fields)=={'csrf','request_id','question'}:
                self.service.add_question(self._token,case_id,fields['request_id'],fields['question'])
            elif operation=='answer' and set(fields)=={'csrf','question_id','evidence_id','answer'}:
                self.service.answer_question(self._token,case_id,fields['question_id'],fields['evidence_id'],fields['answer'])
            else: raise AccessDenied('invalid_case_workflow_form')
            return '303 See Other',b'',[('Location','/cases/'+case_id)]
        memory=re.fullmatch('/cases/('+ID+')/memory(?:/(routing|propose|review|forget|reset))?',path)
        if memory:
            case_id,operation=memory.groups()
            path='/cases/'+case_id+'/memory'
            case=self.service.get_case(self._token,case_id)
            if case['case']['purpose']=='performance_test':
                if method!='GET' or operation:raise AccessDenied('performance_test_memory_excluded')
                return '200 OK',self._page('Performance test — learning disabled',
                    '<p class="notice">This case is for performance testing. Learning proposals and reference reuse are disabled. Evidence and investigation results remain available for performance review. No model training is performed.</p>',principal),[]
            history=self.service.list_memory(self._token,case_id)
            if method=='POST':
                if operation=='routing' and set(fields)=={'csrf','request_id','lead','recipient','confirm'}:
                    from gabriel.identity.route_learning import VERSION as routing_version
                    from gabriel.identity.specialist_contracts import role_name
                    from uuid import uuid5
                    if (principal.role not in {'owner','admin'} or case['case']['state']!='open'
                            or fields['confirm']!='yes' or fields['lead']==fields['recipient']):
                        raise AccessDenied('invalid_routing_preference')
                    lead,recipient=role_name(fields['lead']),role_name(fields['recipient'])
                    request=identifier(fields['request_id'])
                    raw=json.dumps([routing_version,lead,recipient])
                    record=self.service.acquire(self._token,case_id,uuid5(request,'routing.note'),raw,
                        'Analyst routing preference',approved=True)
                    self.service.propose_memory(self._token,case_id,record['id'],request,
                        'preference','organization','routing.'+request.hex,ttl_seconds=30*86400)
                elif operation=='propose' and set(fields)=={'csrf','request_id','evidence_id','kind','scope','topic','supersedes'}:
                    self.service.propose_memory(self._token,case_id,fields['evidence_id'],fields['request_id'],fields['kind'],fields['scope'],fields['topic'],supersedes=fields['supersedes'] or None)
                elif operation in {'review','forget'}:
                    if fields.get('memory_id') not in {row['id'] for row in history['records']}: raise AccessDenied('memory_not_on_page')
                    if operation=='review' and set(fields)=={'csrf','memory_id','decision','expected_digest','acknowledged'}:
                        self.service.review_memory(self._token,fields['memory_id'],fields['decision'],fields['expected_digest'],fields['acknowledged']=='yes')
                    elif operation=='forget' and set(fields)=={'csrf','memory_id'}:
                        self.service.forget_memory(self._token,fields['memory_id'])
                    else: raise AccessDenied('invalid_memory_form')
                elif operation=='reset' and set(fields)=={'csrf','epoch'}:
                    self.service.reset_memory(self._token,int(fields['epoch']))
                else: raise AccessDenied('invalid_memory_form')
                return '303 See Other',b'',[('Location',path)]
            if method!='GET' or operation: raise AccessDenied('workbench_route_denied')
            writable=principal.role!='viewer' and case['case']['state']=='open'
            body='<p class="notice">Browser investigations automatically propose candidate passages here. Only explicitly approved references are reused in later browser review context, with up to eight references per review. This is reviewed learning, not model training. Reviewed reference data grants no authority and does not establish source truth. Forget and reset remove future retrieval; encrypted source evidence and historical review context remain under case retention and legal holds.</p>'
            if writable:
                options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in case['evidence'] if row['state']=='ready' and row['storage_state']=='active' and row['byte_length']<=4096)
                if options:
                    scopes='<option value="case">This case</option>'+('<option value="organization">Organization</option>' if principal.role in {'owner','admin'} else '')
                    body+=self._form(path+'/propose','Propose reference','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Source evidence<select name="evidence_id">'+options+'</select></label><label>Kind<select name="kind"><option value="fact">Fact</option><option value="preference">Preference</option></select></label><label>Scope<select name="scope">'+scopes+'</select></label><label>Topic identifier<input name="topic" pattern="[a-z][a-z0-9_.-]{0,63}" required></label><label>Correct a prior record (optional UUID)<input name="supersedes"></label><p>Internal classification; expires 24 hours after proposal. Review is a separate step.</p>')
            if writable and principal.role in {'owner','admin'}:
                from gabriel.identity.specialist_contracts import ROLES as routing_roles
                choices='<option value="">Choose a specialist</option>'+''.join(
                    '<option value="'+r+'">'+e(r.replace('_',' ').title().replace('Dfir','DFIR'))+'</option>'
                    for r in sorted(routing_roles))
                body+='<section><h2>Teach Gabriel a handoff</h2><p>When two specialists could take the next step, who should follow the current lead? Gabriel checks reviewed examples from at least four other cases. Current evidence takes priority.</p>'
                body+=self._form(path+'/routing','Save for review',
                    '<input type="hidden" name="request_id" value="'+str(uuid4())+'">'
                    '<label>Current lead<select name="lead" required>'+choices+'</select></label>'
                    '<label>Suggested next specialist<select name="recipient" required>'+choices+'</select></label>'
                    '<label><input type="checkbox" name="confirm" value="yes" required>Save this pair as case evidence and propose it for organization-wide review.</label>'
                    '<p>Approval is separate. The preference lasts up to 30 days under your retention policy. Forgetting the preference keeps the case evidence.</p>')+'</section>'
            for row in history['records']:
                labels={'proposed':'Needs review','eligible_pending_content_check':'Reviewed; source content will be verified before use',
                    'forgotten':'Excluded from retrieval','reset':'Excluded by organization reset','superseded':'Superseded by a proposed correction',
                    'expired':'Expired','rejected':'Rejected','authority_unavailable':'Excluded: contributor or reviewer access changed',
                    'source_unavailable':'Excluded: source evidence is unavailable','performance_test_excluded':'Excluded: performance test data'}
                body+='<section><h2>'+e(row['topic'])+'</h2><p data-memory-status="'+e(row['status'])+'">'+e(labels[row['status']])+'</p><p>'+e(row['id'])+' · '+e(row['scope'])+' · '+e(row['sensitivity'])+' · Expires '+e(row['expires_at'])+'</p><p><a href="/cases/'+e(row['case_id'])+'/evidence/'+e(row['evidence_id'])+'">Review source evidence</a></p>'
                if writable and row['status']=='proposed' and (row['scope']=='case' or principal.role in {'owner','admin'}):
                    body+=self._form(path+'/review','Record review','<input type="hidden" name="memory_id" value="'+e(row['id'])+'"><input type="hidden" name="expected_digest" value="'+e(row['source_digest'])+'"><label>Decision<select name="decision"><option value="approved">Approve as reference data</option><option value="rejected">Reject</option></select></label><label><input type="checkbox" name="acknowledged" value="yes" required>I reviewed this source and decision; approval is not proof of source truth.</label>')
                if principal.role!='viewer' and row['status'] not in {'forgotten','reset'} and (row['scope']=='case' or principal.role in {'owner','admin'}):
                    body+=self._form(path+'/forget','Forget from retrieval','<input type="hidden" name="memory_id" value="'+e(row['id'])+'">')
                body+='</section>'
            if not history['records']: body+='<p>No memory references recorded.</p>'
            if principal.role in {'owner','admin'}:
                body+=self._form(path+'/reset','Reset all organization memory retrieval','<input type="hidden" name="epoch" value="'+str(history['current_epoch'])+'"><p>This removes all current reference retrieval for the organization; source evidence is retained.</p>')
            body+='<p>Showing up to 128 latest applicable records.'+(' Older records are omitted.' if history['truncated'] else '')+'</p>'
            return '200 OK',self._page('Memory review',body,principal),[]
        coordinator=re.fullmatch('/cases/('+ID+')/coordinator(?:/(new|'+ID+')(?:/(next|run|stop|collaborate))?)?',path)
        if coordinator:
            case_id,run_id,operation=coordinator.groups()
            path='/cases/'+case_id+'/coordinator'
            case=self.service.get_case(self._token,case_id)['case']
            if run_id=='new':
                if method!='POST' or operation or set(fields) not in ({'csrf','request_id'},{'csrf','request_id','input_evidence_id'}):
                    raise AccessDenied('invalid_coordinator_form')
                run=self.service.begin_coordinator(self._token,case_id,fields['request_id'],input_evidence_id=fields.get('input_evidence_id'))
                return '303 See Other',b'',[('Location',path+'/'+run['id'])]
            run=None
            if run_id:
                run=self.service.get_coordinator(self._token,run_id)
                if run['case_id']!=case_id: raise AccessDenied('coordinator_case_mismatch')
            if method=='GET' and operation=='collaborate':
                if not run:
                    raise AccessDenied('coordinator_run_required')
                report=self.service.collaborate_coordinator(self._token,run_id)
                body='<p class="notice">Cross-specialist detective synthesis. Each role contributed a bounded local review; disagreements, visibility gaps and benign alternatives remain visible. This receipt does not prove source truth, compromise or a zero-day, and it cannot authorize response.</p>'
                body+='<p id="collaboration-status">'+e(report['status'])+' · '+e(report['completed_role_count'])+' of '+e(report['expected_role_count'])+' specialists combined</p>'
                body+='<h2>Role contributions</h2>'+table(['Specialist','Observations','Hypotheses','Contradictions','Urgency'],[
                    (e(row['role'].replace('_',' ')),e(row['observation_count']),e(row['hypothesis_count']),
                     e(row['contradiction_count']),e(row['urgency'])) for row in report['roles']])
                body+='<h2>Attention order</h2><p>'+e(', '.join(report['attention_order']) or 'No role reported urgent review or a visibility gap.')+'</p>'
                body+='<h2>Disagreements</h2>'
                if not report['disagreements']:
                    body+='<p>No cross-specialist disagreement was reported by the bounded result states.</p>'
                for item in report['disagreements']:
                    body+='<h3>'+e(item['dimension'].replace('_',' ').capitalize())+'</h3><p>'+e(item['interpretation'])+'</p>'
                    body+=table(['Reported state','Contributing specialists'],[
                        (e(state.replace('_',' ')),e(', '.join(roles).replace('_',' ')))
                        for state,roles in item['roles_by_value'].items()])
                if report['review_signals']:
                    body+='<h2>Evidence to revisit</h2><p>Compare the original receipts before drawing conclusions.</p>'
                    body+=table(['Specialist','Review reason'],[
                        (e(row['role'].replace('_',' ')),e(', '.join(row['reasons'])))
                        for row in report['review_signals']])
                body+='<h2>Handoff map</h2>'+table(['From','Next specialist lanes','Reason'],[
                    (e(item['source'].replace('_',' ')),e(', '.join(item['targets']).replace('_',' ')),e(item['reason'])) for item in report['handoffs']])
                body+='<h2>Limitations</h2>'+''.join('<p>'+e(item)+'</p>' for item in report['limitations'])
                body+='<p>Source-set checksum '+e(report['source_digest'])+' · '+e(len(report['specialist_run_ids']))+' specialist receipts linked.</p>'
                body+='<p><a href="'+path+'/'+run_id+'">Back to coordinated plan</a></p>'
                return '200 OK',self._page('Cross-specialist detective synthesis',body,principal),[]
            if method=='POST':
                expected={'csrf','sequence'} if operation=='next' else {'csrf'}
                if not run or operation not in {'next','run','stop'} or set(fields)!=expected:
                    raise AccessDenied('invalid_coordinator_form')
                if operation in {'next','run'}:
                    if operation=='next' and fields['sequence'] not in {str(n) for n in range(1,run['max_steps']+1)}: raise AccessDenied('invalid_coordinator_form')
                    try:
                        if operation=='run': self.service.complete_coordinator(self._token,run_id)
                        else: self.service.advance_coordinator(self._token,run_id,expected_sequence=int(fields['sequence']))
                    except AccessDenied as error:
                        if str(error)!='coordinator_source_scope_changed': raise
                        body='<p>The evidence set changed. This plan cannot continue. Stop it and create a new plan for the current evidence.</p><p><a href="'+path+'/'+run_id+'">Review this plan</a> · <a href="'+path+'">Local plan history</a></p>'
                        return '409 Conflict',self._page('Evidence changed',body,principal),[]
                else: self.service.stop_coordinator(self._token,run_id)
                return '303 See Other',b'',[('Location',path+'/'+run_id)]
            if method!='GET' or operation: raise AccessDenied('workbench_route_denied')
            labels={'pending_local_steps':'Waiting for the next local step','local_plan_complete':'Local checks complete',
                'stopped':'Stopped','expired':'Expired','authority_lost':'Creator access changed'}
            body='<p class="notice">The two-step plan does not assess an attack. Thirteen-specialist plans review rules over a selected typed facts artifact. Coverage is partial and confidence is unqualified. No AI model or external action is enabled.</p>'
            if run:
                body+='<p id="coordinator-status">'+e(labels[run['status']])+'</p><p id="coordinator-progress">'+e(run['completed_steps'])+' of '+e(run['max_steps'])+' local steps complete</p><p>Created '+e(run['created_at'])+' · Expires '+e(run['expires_at'])+'</p>'
                body+='<p>Stored results are historical. Current source availability and access have not been checked by viewing this page. They are checked again when a step runs. A changed evidence set requires a new plan.</p>'
                controllable=principal.role in {'owner','admin'} or (principal.role=='analyst' and str(principal.user_id)==run['requested_by'])
                if controllable and run['status']!='stopped':
                    body+=self._form(path+'/'+run_id+'/stop','Stop this plan')
                if controllable and case['state']=='open' and run['status']=='pending_local_steps':
                    body+=self._form(path+'/'+run_id+'/next','Run next local step','<input type="hidden" name="sequence" value="'+str(run['completed_steps']+1)+'">')
                    if run['input_evidence_id']:
                        body+=self._form(path+'/'+run_id+'/run','Run remaining specialist reviews','<p>Runs up to thirteen local reviews. Access, Stop and evidence scope are checked between reviews.</p>')
                if run['input_evidence_id']:
                    body+='<p>Typed facts artifact <a href="/cases/'+case_id+'/evidence/'+e(run['input_evidence_id'])+'">'+e(run['input_evidence_id'])+'</a></p>'
                if run['input_evidence_id'] and run['status']=='local_plan_complete':
                    body+='<p><a href="'+path+'/'+run_id+'/collaborate">View cross-specialist detective synthesis</a></p>'
                for step in run['steps']:
                    name={'evidence_inventory':'Evidence record inventory','telemetry_health':'Telemetry coverage check'}.get(step['operation'],step['operation'].replace('_',' ').title())
                    state='Complete' if step['completed_at'] else 'Interrupted or in progress; safe to retry' if step['claimed_at'] else 'Waiting'
                    body+='<section><h2>'+e(name)+'</h2><p>'+e(state)+'</p>'
                    if step['result'] is not None:
                        body+='<p>Completed '+e(step['completed_at'])+' · Receipt checksum '+e(step['result_digest'])+'</p>'
                        if step['operation']=='evidence_inventory':
                            body+='<p>Content integrity was not checked. Source authenticity and independent corroboration remain unverified.</p>'
                            body+=table(['Evidence record','Stored checksum'],[('<a href="/cases/'+case_id+'/evidence/'+e(item['evidence_id'])+'">'+e(item['evidence_id'])+'</a>',e(item['digest'])) for item in step['result']['sources']])
                        else:
                            body+='<p><a href="/cases/'+case_id+'/specialists/'+e(step['result']['specialist_id'])+'">'+('Review specialist assessment' if run['input_evidence_id'] else 'Review telemetry assessment')+'</a></p>'
                    body+='</section>'
                body+='<p>Evidence set checksum '+e(run['source_digest'])+'</p><p><a href="'+path+'">Local plan history</a></p>'
            else:
                if principal.role!='viewer' and case['state']=='open':
                    body+=self._form(path+'/new','Create local plan','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><p>Two steps maximum. Expires after fifteen minutes. Each step runs only when you request it.</p>')
                    evidence=self.service.get_case(self._token,case_id)['evidence']
                    options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in evidence if row['state']=='ready' and row['storage_state']=='active')
                    if options:
                        body+=self._form(path+'/new','Create thirteen-specialist plan','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Typed facts artifact<select name="input_evidence_id" required>'+options+'</select></label><p>Select an approved specialist-facts-v1 artifact with source evidence in this case. Unsupported formats are rejected.</p>')
                history=self.service.list_coordinator_runs(self._token,case_id)
                body+=table(['Created','Status','Progress'],[('<a href="'+path+'/'+e(row['id'])+'">'+e(row['created_at'])+'</a>',e(labels[row['status']]),e(str(row['completed_steps'])+' of '+str(row['max_steps']))) for row in history['runs']]) if history['runs'] else '<p>No local plans recorded.</p>'
                body+='<p>Showing up to 32 most recent plans.'+(' Older plans are omitted.' if history['truncated'] else '')+'</p>'
            body+='<p><a href="/cases/'+case_id+'">Back to case</a></p>'
            return '200 OK',self._page('Local investigation plan',body,principal),[]
        hunt_review=re.fullmatch('/hunt-playbooks',path)
        if hunt_review:
            from gabriel.identity.hunt_playbooks import list_playbooks
            plans=list_playbooks()
            if method=='POST':
                if principal.role not in {'owner','admin'} or set(fields)!={'csrf','playbook_id','playbook_version','decision','rationale'}:
                    raise AccessDenied('owner_admin_hunt_playbook_review_required')
                self.service.review_hunt_playbook(self._token,fields['playbook_id'],fields['playbook_version'],
                    fields['decision'],fields['rationale'])
                return '303 See Other',b'',[('Location','/hunt-playbooks')]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            reviews={row['playbook_id']:row for row in self.service.list_hunt_playbook_reviews(self._token)}
            states={'approved':'Approved for use by a different analyst','rejected':'Not approved','revoked':'Approval revoked'}
            body='<p class="notice">An owner or administrator reviews each exact playbook version before use. The reviewer cannot run the version they approved; another analyst must run it. Changes to the playbook manifest require a new review. Approval covers only the bounded local analysis and does not qualify detection effectiveness.</p>'
            rows=[]
            for item in plans:
                row=reviews.get(item['id'])
                current=bool(row and row['current_manifest'] is True)
                state=states.get(row['state'],'Not reviewed') if current else 'Review required for this version'
                if current and row['state']=='approved' and not row['reviewer_eligible']:
                    state='New approval required because the reviewer is no longer an active administrator'
                rows.append((e(item['title']),e(item['id']),e(item['version']),e(', '.join(item['required_sources'])),e(state),
                    e(row['decided_by']) if current else '—',e(row['created_at']) if current else '—'))
            body+=table(['Local playbook','ID','Version','Required source coverage','Latest review','Reviewer member ID','Reviewed (UTC)'],rows)
            if principal.role in {'owner','admin'}:
                body+='<h2>Record a review</h2><p>Use “approved” only for the shown version. A later rejection or revocation takes effect immediately for new runs.</p>'
                for item in plans:
                    body+=self._form('/hunt-playbooks','Review '+item['title'],
                        '<input type="hidden" name="playbook_id" value="'+e(item['id'])+'"><input type="hidden" name="playbook_version" value="'+e(item['version'])+'">'
                        '<label>Decision<select name="decision"><option value="approved">Approve this version</option><option value="rejected">Reject this version</option><option value="revoked">Revoke latest approval</option></select></label>'
                        '<label>Reason for review<textarea name="rationale" maxlength="500" required></textarea></label>')
            body+='<p><a href="/cases">Return to investigations</a></p>'
            return '200 OK',self._page('Hunt playbook reviews',body,principal),[]
        filtered=re.fullmatch('/cases/('+ID+')/attack-reviews/('+ID+')/events',path)
        if filtered:
            from gabriel.identity.attack_pattern_runs import filter_snapshot
            if (method!='POST' or set(fields)!={'csrf','event_type','from','to','limit'}
                    or fields['limit'] not in {'5','25','50','100'}):
                raise AccessDenied('invalid_snapshot_filter')
            case_id,run_id=filtered.groups()
            filters=dict(event_type=fields['event_type'],limit=int(fields['limit']))
            filters.update({key:fields[key] for key in ('from','to') if fields[key]})
            body='<p><a href="/cases/'+case_id+'/attack-reviews/'+run_id+'">Return to the saved review</a></p>'
            try:
                result=filter_snapshot(self.service,self._token,case_id,run_id,filters)
            except (InvalidIdentityInput,EvidenceError,AccessDenied):
                body+='<p role="alert">Filter unavailable. Check the event type, dates, active playbook approval, your role and the cited receipts. No result can be inferred.</p>'
                return '403 Forbidden',self._page('Snapshot unavailable',body,principal),[]
            body+='<p>Saved input as of '+e(result['as_of'])+'. Source accuracy is unverified. No external query was sent.</p>'
            body+='<p>Distinct events matched · '+e(result['matched'])+' · Omitted by limit · '+e(result['omitted'])+'</p>'
            body+='<p>Reported source gaps · '+e(', '.join(result['missing_sources']) or 'None declared')+'</p>'
            if result['rows']:
                body+=table(['Reported time','Event type','Reported authorization','Source receipts'],[
                    (e(r['time']),e(r['kind']),e(r['authorization']),' · '.join(
                        '<a href="/cases/'+case_id+'/'+e(ref)+'">Inspect receipt</a>' for ref in r['references']))
                    for r in result['rows']])
            else:
                body+='<p>No matches in this snapshot. Activity outside its coverage is unknown.</p>'
            return '200 OK',self._page('Filtered snapshot events',body,principal),[]
        attack=re.fullmatch('/cases/('+ID+')/attack-reviews(?:/('+ID+'))?',path)
        if attack:
            case_id,run_id=attack.groups()
            base='/cases/'+case_id+'/attack-reviews'
            if method=='POST':
                if not run_id and set(fields)=={'csrf','request_id','next_snapshot'} and fields['next_snapshot']=='yes':
                    from gabriel.identity.attack_pattern_runs import run_next
                    run=run_next(self.service,self._token,case_id,fields['request_id'])
                    if run is None:
                        body='<p>No unreviewed event snapshot was found among the eight most recent eligible inputs. Older records and other evidence formats may exist. No hunt ran.</p><p><a href="'+base+'">Select a snapshot or inspect earlier reviews</a></p>'
                        return '200 OK',self._page('No pending snapshot found',body,principal),[]
                    return '303 See Other',b'',[('Location',base+'/'+run['id'])]
                if run_id or set(fields)!={'csrf','request_id','input_evidence_id','playbook_id'}: raise AccessDenied('invalid_attack_review_form')
                run=self.service.run_attack_review(self._token,case_id,fields['request_id'],fields['input_evidence_id'],playbook_id=fields['playbook_id'])
                return '303 See Other',b'',[('Location',base+'/'+run['id'])]
            if method!='GET': raise AccessDenied('workbench_route_denied')
            body='<p class="notice">Historical review of supplied events, including authorized assessment sequences and novel exploit-like behavior. Patterns are hypotheses that need investigation; a possible zero-day label is not proof that a zero-day exists. Source authenticity, current visibility and detection quality remain unverified. No model, exploit or response action is enabled here.</p>'
            if principal.role in {'owner','admin'}:body+='<p><a href="/hunt-playbooks">Review local hunt playbooks</a></p>'
            if run_id:
                run=self.service.get_attack_review(self._token,case_id,run_id)
                result=run['result']
                body+='<p>Recorded '+e(run['created_at'])+' · Supplied event snapshot '+e(run['packet']['as_of'])+'</p>'
                playbook=run['packet'].get('hunt_playbook')
                if playbook:
                    body+='<p>Playbook '+e(playbook['title'])+' · version '+e(playbook['version'])+' · '+e(len(playbook['rule_ids']))+' bounded rules. Input scope: supplied events in this case only; 0 console queries, 0 model calls and 0 external actions.</p>'
                else: body+='<p>Legacy review used the all-pattern local event kernel. It did not query a console or invoke a model.</p>'
                body+='<p id="attack-review-priority">'+('Candidate patterns need urgent review.' if result['findings'] else 'No candidate pattern matched. This does not establish that activity is safe.')+'</p>'
                body+='<p>'+e(result['unique_event_count'])+' distinct supplied events; '+e(result['forwarded_duplicate_count'])+' repeated copies excluded.</p>'
                if playbook and principal.role!='viewer':
                    from gabriel.identity.attack_patterns import KINDS
                    options=''.join('<option value="'+kind+'">'+e(kind.replace('_',' '))+'</option>' for kind in sorted(KINDS))
                    body+='<details><summary>Filter this saved snapshot</summary><p>Requires current playbook approval from a different member. Optional ISO timestamps must include a time zone and span at most seven days. The end is exclusive. No live console access.</p>'
                    body+=self._form(path+'/events','Filter saved events','<label>Event type<select name="event_type">'+options+'</select></label>'
                        '<label>From<input name="from" maxlength="40"></label><label>To<input name="to" maxlength="40"></label>'
                        '<label>Limit<select name="limit"><option>5</option><option>25</option><option>50</option><option>100</option></select></label>')+'</details>'
                if result['findings'] and principal.role!='viewer':
                    body+='<p><a href="/cases/'+case_id+'/triage/'+e(run['packet']['input_evidence_id'])+'">Record human triage for this candidate, then route a local escalation to an owner/admin if needed</a>. This does not confirm an incident or send an external action.</p>'
                for finding in result['findings']:
                    body+='<section><h2>'+e(finding['family'].replace('_',' '))+'</h2><p>Suspected; needs review. Confidence is unqualified.</p>'
                    body+='<p>'+e(finding['observed_event_count'])+' events across '+e(finding['affected_asset_count'])+' supplied assets.</p>'
                    body+='<p>Reported interval: '+e(finding['first_event_time'])+' to '+e(finding['last_event_time'])+'. Source clocks are unverified.</p>'
                    body+='<p>Alternative explanation: '+e(finding['alternative'])+'</p>'
                    body+='<p>Evidence: '+', '.join('<a href="/cases/'+case_id+'/evidence/'+e(ref.removeprefix('evidence/'))+'">'+e(ref)+'</a>' for ref in finding['references'])+'</p></section>'
                body+='<h2>Missing source coverage</h2><p>'+e(', '.join(result['missing_sources']) or 'No gaps were declared; completeness is unverified.')+'</p>'
                body+='<h2>Limitations</h2>'+''.join('<p>'+e(item)+'</p>' for item in result['limitations'])
                body+='<p>Result checksum '+e(run['result_digest'])+' · Model cost $0</p><p><a href="'+base+'">Review history</a></p>'
            else:
                snapshot=self.service.get_case(self._token,case_id)
                if principal.role!='viewer' and snapshot['case']['state']=='open':
                    options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in snapshot['evidence'] if row['state']=='ready' and row['storage_state']=='active')
                    if options:
                        from gabriel.identity.hunt_playbooks import list_playbooks
                        plans=list_playbooks()
                        approvals={row['playbook_id']:row for row in self.service.list_hunt_playbook_reviews(self._token)}
                        eligible=[]
                        for item in plans:
                            row=approvals.get(item['id'])
                            if (row and row['state']=='approved' and row['current_manifest'] is True and row['reviewer_eligible']
                                    and row['decided_by']!=principal.user_id):
                                eligible.append(item)
                        plan_options=''.join('<option value="'+e(item['id'])+'">'+e(item['title'])+' · v'+e(item['version'])+' · requires '+e(', '.join(item['required_sources']))+'</option>' for item in eligible)
                        if eligible:
                            if snapshot['case']['purpose']=='investigation':
                                body+='<h2>Check recent evidence without an alert</h2><p>Gabriel looks through up to eight recent unreviewed inputs in this case for one event snapshot. It chooses a playbook by event type and stops if approval or required coverage is missing. No fallback, paid model or external query runs.</p>'
                                body+=self._form(base,'Check the next snapshot',
                                    '<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label><input type="checkbox" name="next_snapshot" value="yes" required> Inspect these case inputs and run at most one eligible local review.</label>')
                                body+='<h2>Choose a snapshot and playbook</h2>'
                            body+=self._form(base,'Run bounded local hunt','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Approved playbook<select name="playbook_id" required>'+plan_options+'</select></label><label>Event snapshot<select name="input_evidence_id" required>'+options+'</select></label>')
                        else:
                            body+='<p>No playbook version is approved by a different owner/admin for your account. Ask an owner/admin to review a playbook first.</p>'
                        body+='<p>Choose a security-events-v1 snapshot with source evidence in this case. Each playbook reviews up to 256 events and 32 linked source records with 0 console queries, 0 model calls and 0 external actions.</p>'
                history=self.service.list_attack_reviews(self._token,case_id)
                body+=table(['Recorded review'],[(f'<a href="{base}/{e(row["id"])}">{e(row["created_at"])}</a>',) for row in history['runs']]) if history['runs'] else '<p>No attack-pattern reviews recorded.</p>'
                if history['truncated']: body+='<p>Showing the latest 32 reviews.</p>'
            body+='<p><a href="/cases/'+case_id+'">Back to case</a></p>'
            return '200 OK',self._page('Attack pattern review',body,principal),[]
        specialist=re.fullmatch('/cases/('+ID+')/specialists(?:/('+ID+'))?',path)
        if specialist:
            case_id,run_id=specialist.groups()
            path='/cases/'+case_id+'/specialists'
            if method=='POST':
                if run_id or set(fields) not in ({'csrf','request_id','role'},{'csrf','request_id','role','input_evidence_id'}):
                    raise AccessDenied('invalid_specialist_form')
                run=self.service.run_specialist(self._token,case_id,fields['request_id'],fields['role'],input_evidence_id=fields.get('input_evidence_id'))
                return '303 See Other',b'',[('Location',path+'/'+run['id'])]
            if method!='GET': raise AccessDenied('workbench_route_denied')
            body='<p class="notice">Local evidence review. Stored results are historical and partial; specialist quality is unqualified. A heartbeat does not prove page visibility. No model, search or external action is enabled here.</p>'
            if run_id:
                run=self.service.get_specialist_run(self._token,case_id,run_id)
                result=run['result']
                body+='<p id="specialist-attack-status">Attacker status: '+e(result['attack_status'])+'</p><p>Recorded '+e(run['created_at'])+' · No model was called.</p>'
                body+='<h2>Observations</h2>'+table(['Observation','Recorded reference'],[(e(row['statement']),e(', '.join(row['references']))) for row in result['observations']])
                body+='<h2>Hypotheses for review</h2>'+table(['Hypothesis','Recorded reference'],[(e(row['statement']),e(', '.join(row['references']))) for row in result['hypotheses']])
                body+='<h2>Contradictions</h2>'+table(['Discrepancy','Recorded reference'],[(e(row['statement']),e(', '.join(row['references']))) for row in result['contradictions']])
                body+='<h2>Alternative explanation</h2>'+''.join('<p>'+e(row['statement'])+'</p>' for row in result['alternatives'])
                body+='<h2>Uncertainty</h2>'+''.join('<p>'+e(item)+'</p>' for item in result['uncertainty'])
                if result.get('schema_version')==2:
                    body+='<p id="specialist-urgency">Review priority: '+e(result['urgency'].replace('_',' '))+' · Confidence: unqualified</p>'
                body+='<h2>Suggested review steps</h2>'+''.join('<p>'+e(item.replace('_',' '))+'</p>' for item in result['next_steps'])
                body+='<p>Result checksum '+e(run['result_digest'])+'</p><p><a href="'+path+'">Assessment history</a></p>'
            else:
                history=self.service.list_specialist_runs(self._token,case_id)
                snapshot=self.service.get_case(self._token,case_id)
                case=snapshot['case']
                if principal.role!='viewer' and case['state']=='open':
                    body+=self._form(path,'Check telemetry coverage','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><input type="hidden" name="role" value="telemetry_health">')
                    options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in snapshot['evidence'] if row['state']=='ready' and row['storage_state']=='active')
                    if options:
                        from gabriel.identity.specialist_contracts import ROLES
                        body+=self._form(path,'Review typed evidence','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Specialist<select name="role">'+''.join('<option value="'+role+'">'+e(role.replace('_',' '))+'</option>' for role in ROLES)+'</select></label><label>Typed facts artifact<select name="input_evidence_id" required>'+options+'</select></label>')
                        body+='<p>Select an approved specialist-facts-v1 artifact whose cited source evidence belongs to this case. Unsupported formats are rejected.</p>'
                body+=table(['Recorded','Specialty'],[(f'<a href="{path}/{e(row["id"])}">{e(row["created_at"])}</a>',e(row['role'].replace('_',' '))) for row in history['runs']]) if history['runs'] else '<p>No specialist assessments recorded.</p>'
                body+='<p>Showing up to 50 most recent assessments.'+(' Older records are omitted.' if history['truncated'] else '')+'</p>'
            return '200 OK',self._page('Specialist assessments',body,principal),[]
        environment=re.fullmatch('/cases/('+ID+')/environment(?:/(content|assess|control))?',path)
        if environment:
            case_id,action=environment.groups()
            base='/cases/'+case_id+'/environment'
            if action=='assess':
                required={'csrf','evidence_id','owner','coverage','authority','freshness','effectiveness','discrepancy_review','recovery_dependencies','correction_reason'}
                if method!='POST' or set(fields)!=required:raise AccessDenied('invalid_environment_assessment_form')
                from gabriel.identity.environment import assess_source
                assess_source(self.service,self._token,case_id,fields['evidence_id'],owner=fields['owner'],coverage=fields['coverage'],
                    authority=fields['authority'],freshness=fields['freshness'],effectiveness=fields['effectiveness'],
                    discrepancy_review=fields['discrepancy_review'],recovery_dependencies=fields['recovery_dependencies'],correction_reason=fields['correction_reason'])
                return '303 See Other',b'',[('Location',base+'/content')]
            if action=='control':
                required={'csrf','evidence_id','control_key','control_name','configuration','effectiveness','correction_reason'}
                if method!='POST' or set(fields)!=required:raise AccessDenied('invalid_environment_control_form')
                from gabriel.identity.environment import assess_control
                assess_control(self.service,self._token,case_id,fields['evidence_id'],control_key=fields['control_key'],
                    control_name=fields['control_name'],configuration=fields['configuration'],effectiveness=fields['effectiveness'],
                    correction_reason=fields['correction_reason'])
                return '303 See Other',b'',[('Location',base+'/content')]
            if action=='content':
                if method!='POST' or set(fields)!={'csrf'}:raise AccessDenied('explicit_environment_content_view_required')
            elif method!='GET':raise AccessDenied('workbench_route_denied')
            bundle=self.service.environment_profile(self._token,case_id,include_identifiers=action=='content')
            profile=bundle['profile'];snapshot=profile['snapshot']
            body='<p class="notice">Partial historical view from the latest reviewed event snapshot. Reported identifiers do not verify an asset, identity, owner or live connection.</p>'
            body+='<p id="environment-security">Security-control effectiveness: Not validated</p><p id="environment-compliance">Compliance coverage: Not assessed</p>'
            body+='<p>Control configuration and current environment coverage remain unverified. Owner/admin source notes below are reported input, not independently confirmed facts.</p>'
            if snapshot:
                body+='<p>Supplied snapshot time '+e(snapshot['supplied_as_of'])+' · Recorded review '+e(snapshot['review_created_at'])+' · Age at last read '+e(profile['snapshot_age_seconds'])+' seconds</p>'
                body+='<p>Freshness assessment: Not assessed; no source-specific freshness policy is configured.</p>'
                if profile['source_clock_ahead']: body+='<p class="notice">The supplied snapshot time is ahead of Gabriel’s server clock. Time-based interpretation needs review.</p>'
                body+='<p>'+e(snapshot['unique_event_count'])+' distinct supplied events; '+e(snapshot['forwarded_duplicate_count'])+' forwarded copies excluded.</p>'
                body+='<p><a href="/cases/'+case_id+'/attack-reviews/'+e(snapshot['review_id'])+'">Review source-linked assessment</a></p>'
                body+='<h2>Recent reviewed snapshots</h2><p>Up to 20 saved local review records are listed. These are historical supplied snapshots, not proof of current source coverage.</p>'
                body+=table(['Saved review','Review recorded (UTC)','Snapshot time (UTC)','Playbook','Events','Forwarded duplicates','Declared missing sources'],[
                    ('<a href="/cases/'+case_id+'/attack-reviews/'+e(item['review_id'])+'">Open saved review</a>',
                     e(item['review_created_at']),e(item['supplied_as_of']),e(item['playbook_id']),
                     e(item['event_count']),e(item['forwarded_duplicate_count']),
                     e(', '.join(item['declared_missing_sources']) or 'None declared'))
                    for item in profile['snapshot_history']]) if profile['snapshot_history'] else '<p>No snapshot history is available.</p>'
                if profile['snapshot_history_truncated']: body+='<p>Only the 20 most recent saved reviews are shown; older reviews are omitted.</p>'
                if profile['snapshot_history_unavailable']: body+='<p>'+e(profile['snapshot_history_unavailable'])+' older saved review records could not be verified and are omitted.</p>'
                if action is None and principal.role!='viewer':
                    body+=self._form(base+'/content','View reported asset and identity keys','<p>Displays source-derived identifiers in this private workbench after checking their current evidence bytes.</p>')
                if action=='content':
                    def links(refs):
                        return ', '.join('<a href="/cases/'+case_id+'/evidence/'+e(ref.removeprefix('evidence/'))+'">'+e(ref)+'</a>' for ref in refs)
                    body+='<h2>Reported asset keys</h2>'+table(['Identifier','Event references','Source evidence'],[(e(row['id']),e(row['event_count']),links(row['references'])) for row in profile['assets']])
                    body+='<h2>Reported identity keys</h2>'+table(['Identifier','Event references','Source evidence'],[(e(row['id']),e(row['event_count']),links(row['references'])) for row in profile['identities']])
                    body+='<h2>Reported event paths</h2>'+table(['From','To','Supplied event kinds','Source evidence'],[(e(row['source']),e(row['target']),e(', '.join(row['event_kinds'])),links(row['references'])) for row in profile['relationships']])
                    body+='<h2>Source records and assessments</h2><p>These records are not confirmed live sources. Owner/admin notes are marked unverified; source truth and current effectiveness remain unvalidated.</p>'
                    body+=table(['Evidence record','Record type','Owner (reported)','Coverage','Authority','Freshness','Effectiveness','Discrepancy review','Recovery dependencies','Assessment state'],[
                        ('<a href="/cases/'+case_id+'/evidence/'+e(item['evidence_id'])+'">Review source record</a>',e(item['source_kind']),e(item['owner']),
                         e(item['coverage']),e(item['authority']),e(item['freshness']),e(item['effectiveness']),e(item['discrepancy_review']),e(item['recovery_dependencies']),
                         e(item['assessment_state'])+(' · revision '+e(item['revision'])+' · '+e(item['updated_at']) if item['revision'] else ''))
                        for item in profile['source_assessments']])
                    if principal.role in {'owner','admin'}:
                        def select_field(name,label,current,choices):
                            return '<label>'+e(label)+'<select name="'+e(name)+'">'+''.join('<option value="'+e(value)+'"'+(' selected' if current==value else '')+'>'+e(label)+'</option>' for value,label in choices)+'</select></label>'
                        for item in profile['source_assessments']:
                            fields_html='<input type="hidden" name="evidence_id" value="'+e(item['evidence_id'])+'">'
                            fields_html+='<label>Reported owner<input name="owner" maxlength="200" value="'+e(item['owner'])+'" required></label>'
                            fields_html+=select_field('coverage','Reported coverage',item['coverage'],(('complete','Complete'),('partial','Partial'),('unknown','Unknown')))
                            fields_html+=select_field('authority','Source authority',item['authority'],(('confirmed','Reported confirmed'),('limited','Limited'),('unverified','Unverified')))
                            fields_html+=select_field('freshness','Source freshness',item['freshness'],(('current','Reported current'),('stale','Stale'),('unknown','Unknown')))
                            fields_html+=select_field('effectiveness','Control effectiveness',item['effectiveness'],(('effective','Reported effective'),('partial','Partial'),('ineffective','Ineffective'),('not_assessed','Not assessed')))
                            fields_html+='<label>Discrepancy review<textarea name="discrepancy_review" maxlength="500" required>'+e(item['discrepancy_review'])+'</textarea></label>'
                            fields_html+='<label>Recovery dependencies<textarea name="recovery_dependencies" maxlength="500" required>'+e(item['recovery_dependencies'])+'</textarea></label>'
                            fields_html+='<label>Reason for this assessment or correction<textarea name="correction_reason" maxlength="500" required placeholder="State why this assessment is being added or corrected"></textarea></label>'
                            body+=self._form(base+'/assess','Save assessment for source '+e(item['evidence_id']),fields_html)
                    body+='<h2>Reported controls and configuration</h2><p>Control settings are owner/admin reports tied to reviewed evidence; Gabriel does not inspect or validate a live control.</p>'
                    body+=table(['Evidence record','Control','Reported configuration','Reported effectiveness','State / revision'],[
                        ('<a href="/cases/'+case_id+'/evidence/'+e(row['evidence_id'])+'">Review source</a>',
                         e(row['control_name'])+' ('+e(row['control_key'])+')',e(row['reported_configuration']),
                         e(row['reported_effectiveness']),e(row['assessment_state'])+' · revision '+e(row['revision']))
                        for row in profile['controls']])
                    if principal.role in {'owner','admin'}:
                        for item in profile['source_assessments']:
                            control_fields='<input type="hidden" name="evidence_id" value="'+e(item['evidence_id'])+'">'
                            control_fields+='<label>Control key<input name="control_key" maxlength="64" required placeholder="endpoint.edr"></label>'
                            control_fields+='<label>Control name<input name="control_name" maxlength="120" required placeholder="Endpoint detection"></label>'
                            control_fields+='<label>Reported configuration<textarea name="configuration" maxlength="1000" required placeholder="Describe the reported setting and its scope"></textarea></label>'
                            control_fields+=select_field('effectiveness','Reported effectiveness','not_assessed',
                                (('effective','Reported effective'),('partial','Partial'),('ineffective','Reported ineffective'),('not_assessed','Not assessed')))
                            control_fields+='<label>Reason for this control assessment or correction<textarea name="correction_reason" maxlength="500" required placeholder="State why this control report is being added or corrected"></textarea></label>'
                            body+=self._form(base+'/control','Save reported control for source '+e(item['evidence_id']),control_fields)
                    body+='<h2>Assessment change history</h2><p>Most recent owner/admin assessment snapshots and correction reasons. Older changes remain retained but are not all shown here.</p>'
                    def assessment_values(snapshot):
                        if type(snapshot) is not dict:return e(str(snapshot))
                        labels={'owner':'Reported owner','coverage':'Reported coverage','authority':'Reported authority',
                            'freshness':'Reported freshness','effectiveness':'Reported effectiveness',
                            'discrepancy_review':'Discrepancy review','recovery_dependencies':'Recovery dependencies',
                            'control_key':'Control key','control_name':'Control name',
                            'reported_configuration':'Reported configuration',
                            'reported_effectiveness':'Reported control effectiveness',
                            'assessment_state':'Assessment state','source_verified':'Source bytes verified'}
                        enum_fields={'coverage','authority','freshness','effectiveness','reported_effectiveness','assessment_state'}
                        parts=[]
                        for key,value in sorted(snapshot.items()):
                            label=labels.get(key,key.replace('_',' ').capitalize())
                            if type(value) is bool:value_text='Yes' if value else 'No'
                            elif type(value) is str:value_text=value.replace('_',' ') if key in enum_fields else value
                            else:value_text=json.dumps(value,sort_keys=True)
                            parts.append('<p><strong>'+e(label)+':</strong> '+e(value_text)+'</p>')
                        return ''.join(parts)
                    body+=table(['Evidence record','Type / control','Revision','Reason for change','Saved values (unverified)','Recorded'],[
                        ('<a href="/cases/'+case_id+'/evidence/'+e(row['evidence_id'])+'">Review source</a>',
                         e(row['assessment_kind'].title())+(' · '+e(row['control_key']) if row['control_key'] else ''),
                         e(row['revision']),e(row['change_reason']),assessment_values(row['snapshot']),e(row['created_at']))
                        for row in profile['assessment_history']]) if profile['assessment_history'] else '<p>No assessment changes recorded.</p>'
                    if profile['assessment_history_truncated']:body+='<p>Only the 20 most recent assessment changes are displayed.</p>'
                    body+='<p>Source bytes and recorded custody were checked on this read. Assessments are versioned, audited owner/admin input and never change the source evidence or verify live telemetry.</p>'
                else: body+='<p>Source contents and current availability have not been checked by this metadata view.</p>'
            elif profile['latest_snapshot_unavailable']:
                body+='<p class="notice" id="environment-unavailable">The latest saved event snapshot could not be verified and is omitted. '+e(profile['snapshot_history_unavailable'])+' saved review records could not be verified. <a href="/cases/'+case_id+'/attack-reviews">Review saved hunt records</a>.</p>'
            else: body+='<p id="environment-empty">No supported event snapshot has been reviewed. Environment coverage remains unknown.</p>'
            body+='<h2>Visibility gaps and unknowns</h2>'+(''.join('<p>'+('Reported missing: ' if snapshot else 'Not established: ')+e(item.title())+'</p>' for item in profile['missing_sources']) or '<p>No gaps were declared by the source. Completeness remains unverified.</p>')
            body+='<p>Profile checksum '+e(bundle['digest'])+'</p><p><a href="/cases/'+case_id+'">Back to case</a></p>'
            return '200 OK',self._page('Environment and control profile',body,principal),[]
        purge_attempt=re.fullmatch('/cases/('+ID+')/evidence/('+ID+')/purge/('+ID+')/attempt/('+ID+')/(execute|reconcile|abort)',path)
        if purge_attempt:
            from gabriel.identity.retention import RetentionService
            case_id,evidence_id,request_id,attempt_id,operation=purge_attempt.groups()
            if (method!='POST' or principal.role not in {'owner','admin'}
                    or set(fields)!={'csrf','digest','confirm'} or fields['confirm']!='yes'
                    or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                raise AccessDenied('explicit_purge_reconciliation_required')
            retention=RetentionService(self.service._dsn,self.service.store)
            request=retention.get_purge(self._token,request_id)
            if (str(request['evidence_id'])!=evidence_id or request['payload']['case_id']!=case_id
                    or fields['digest']!=request['digest'] or not request['attempt']
                    or str(request['attempt']['id'])!=attempt_id):
                raise AccessDenied('purge_attempt_context_mismatch')
            if operation=='execute':
                retention.execute_purge(self._token,attempt_id)
            else:
                retention.reconcile_purge(self._token,attempt_id,abort=operation=='abort')
            return '303 See Other',b'',[('Location','/cases/'+case_id+'/evidence/'+evidence_id+'/purge/'+request_id)]
        purge=re.fullmatch('/cases/('+ID+')/evidence/('+ID+')/purge/(propose|'+ID+')(?:/(approve|prepare|cancel))?',path)
        if purge:
            from gabriel.identity.retention import RetentionService
            case_id,evidence_id,target,operation=purge.groups()
            retention=RetentionService(self.service._dsn,self.service.store)
            if target=='propose':
                if (operation or method!='POST' or principal.role not in {'owner','admin'}
                        or set(fields)!={'csrf','request_id','reason','confirm'} or fields['confirm']!='yes'):
                    raise AccessDenied('explicit_purge_proposal_required')
                case=self.service.get_case(self._token,case_id)
                if not any(str(row['id'])==evidence_id for row in case['evidence']):
                    raise AccessDenied('case_evidence_not_accessible')
                request=retention.propose_purge(self._token,evidence_id,fields['request_id'],fields['reason'])
                return '303 See Other',b'',[('Location','/cases/'+case_id+'/evidence/'+evidence_id+'/purge/'+str(request['id']))]
            detail_path='/cases/'+case_id+'/evidence/'+evidence_id+'/purge/'+target
            request=retention.get_purge(self._token,target)
            if str(request['evidence_id'])!=evidence_id or request['payload']['case_id']!=case_id:
                raise AccessDenied('purge_request_context_mismatch')
            if principal.role not in {'owner','admin'}:
                raise AccessDenied('purge_review_role_required')
            if method=='POST':
                if (operation not in {'approve','prepare','cancel'} or set(fields)!={'csrf','digest','confirm'}
                        or fields['confirm']!='yes' or not re.fullmatch('[a-f0-9]{64}',fields['digest'])
                        or fields['digest']!=request['digest']):
                    raise AccessDenied('explicit_purge_action_required')
                if operation=='approve':
                    retention.approve_purge(self._token,target,fields['digest'])
                elif operation=='prepare':
                    retention.prepare_purge(self._token,target)
                else:
                    retention.cancel_purge(self._token,target)
                return '303 See Other',b'',[('Location',detail_path)]
            if method!='GET' or operation:
                raise AccessDenied('workbench_route_denied')
            evidence_path='/cases/'+case_id+'/evidence/'+evidence_id
            body='<p><a href="'+evidence_path+'">Return to evidence</a> · <a href="/cases/'+case_id+'/governance">Review case governance</a></p>'
            body+='<p class="notice">This workflow can remove only the encrypted object in the configured primary evidence store. It does not erase metadata, custody, approvals, exports, backups, replicas, memory or external copies.</p>'
            body+='<h2>Purge request</h2><p>State: '+e(request['effective_state'])+' · Recorded state: '+e(request['state'])+' · Expires '+e(iso(request['expires_at']))+'</p>'
            payload=request['payload']
            body+='<p><strong>Rationale:</strong> '+e(payload['rationale'])+'</p>'
            body+=table(['Evidence','Retention floor reached','Policy revision','Custody sequence'],[(
                '<a href="'+evidence_path+'">'+e(evidence_id)+'</a>',e(payload['retain_until']),e(payload['policy_revision']),e(payload['custody_sequence']))])
            if request['approval']:
                body+='<h3>Approval</h3><p>Approved by '+e(request['approval']['approved_by'])+' · Approval expires '+e(iso(request['approval']['expires_at']))+'</p>'
            attempt=request['attempt']
            hidden='<input type="hidden" name="digest" value="'+e(request['digest'])+'">'
            if attempt:
                body+='<h3>Prepared attempt</h3>'+table(['Attempt','State','Outcome','Prepared by'],[(
                    e(attempt['id']),e(attempt['state']),e((attempt['outcome'] or 'unconfirmed').replace('_',' ')),e(attempt['prepared_by']))])
            if request['effective_state']=='proposed' and request['requested_by']!=principal.user_id:
                body+=self._form(detail_path+'/approve','Approve this exact purge request',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Approve deletion of only this encrypted primary-store object. Metadata and custody remain.</label>')
            if request['effective_state']=='approved' and not attempt:
                body+=self._form(detail_path+'/prepare','Prepare the deletion attempt',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Commit a prepared deletion attempt before any byte removal.</label>')
            if request['effective_state'] in {'proposed','approved'} and not attempt:
                body+=self._form(detail_path+'/cancel','Cancel this purge request',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Cancel this exact purge request before preparation.</label>')
            if attempt and attempt['state']=='prepared':
                attempt_base=detail_path+'/attempt/'+e(attempt['id'])
                if attempt['prepared_by']==principal.user_id:
                    body+=self._form(attempt_base+'/execute','Delete the encrypted primary object',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Execute deletion after the final integrity, approval, retention and store checks.</label>')
                body+=self._form(attempt_base+'/reconcile','Confirm the object is absent',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> I inspected the outcome and confirm only that the primary object is absent.</label>')
                body+=self._form(attempt_base+'/abort','Abort; content is verified present',hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Abort because the authentic encrypted object is still present and must be retained.</label>')
            return '200 OK',self._page('Evidence purge review',body,principal),[]
        export_disposition=re.fullmatch('/cases/('+ID+')/governance/export-disposition',path)
        if export_disposition:
            case_id=export_disposition[1]
            if method!='POST' or set(fields)!={'csrf','export_id','expected_revision','disposition','rationale','confirm'}:
                raise AccessDenied('invalid_export_disposition_form')
            if fields['confirm']!='yes' or not re.fullmatch('[0-9]{1,4}',fields['expected_revision']):
                raise AccessDenied('invalid_export_disposition_form')
            from gabriel.identity.retention import RetentionService
            RetentionService(self.service._dsn,self.service.store).record_external_copy_disposition(
                self._token,case_id,fields['export_id'],int(fields['expected_revision']),
                fields['disposition'],fields['rationale'])
            return '303 See Other',b'',[('Location','/cases/'+case_id+'/governance')]
        hold_action=re.fullmatch('/cases/('+ID+')/governance/hold/(place|'+ID+')(?:/(release))?',path)
        if hold_action:
            from gabriel.identity.retention import RetentionService
            case_id,target,operation=hold_action.groups()
            if method!='POST':
                raise AccessDenied('explicit_hold_action_required')
            retention=RetentionService(self.service._dsn,self.service.store)
            if target=='place':
                if operation or set(fields)!={'csrf','hold_reason','confirm'} or fields['confirm']!='yes':
                    raise AccessDenied('explicit_hold_placement_required')
                retention.place_hold(self._token,case_id,fields['hold_reason'])
            else:
                if (operation!='release' or set(fields)!={'csrf','digest','release_reason','confirm'}
                        or fields['confirm']!='yes' or not re.fullmatch('[a-f0-9]{64}',fields['digest'])):
                    raise AccessDenied('explicit_hold_release_required')
                retention.release_hold(self._token,target,fields['digest'],fields['release_reason'])
            return '303 See Other',b'',[('Location','/cases/'+case_id+'/governance')]
        governance=re.fullmatch('/cases/('+ID+')/governance',path)
        if governance:
            if method!='GET':raise AccessDenied('workbench_route_denied')
            from gabriel.identity.retention import RetentionService
            case_id=governance[1]
            result=RetentionService(self.service._dsn,self.service.store).workbench_summary(self._token,case_id)
            base='/cases/'+case_id
            body='<p><a href="'+base+'">Return to case</a> · <a href="/audit">Review recorded audit activity</a></p>'
            body+='<p class="notice">Governance controls here affect only Gabriel metadata and the configured primary evidence store. They cannot verify backups or locate external copies. A completed primary-store disposition does not prove other copies were removed.</p><h2>Organization retention policy</h2>'
            policy=result['policy']
            if policy:
                body+='<p>Policy revision '+e(policy['revision'])+' · Configured: '+e(policy['days'])+' days · Historical floor: '+e(policy['floor_days'])+' days.</p><p>Lowering the current setting does not shorten this historical floor. Meeting the floor alone does not authorize deletion.</p>'
            else:body+='<p>No retention policy configured. Evidence disposition is not permitted without a policy.</p>'
            body+='<h2>Case holds</h2><p>Active holds: '+e(result['active_holds'])+'. These records do not establish that every copy is available or preserved.</p>'
            hold_fields=('<label>Hold reason<textarea name="hold_reason" maxlength="400" required></textarea></label>'
                '<label><input type="checkbox" name="confirm" value="yes" required> Place a legal hold covering current and later evidence in this case. Reads remain permitted; primary deletion is denied.</label>')
            body+=self._form(base+'/governance/hold/place','Place legal hold',hold_fields)
            if result['holds']:
                body+=table(['Hold ID','Recorded state','Recorded time (UTC)'],[(e(r['id']),e(r['state'].title()),e(r['created_at'])) for r in result['holds']])
                releasable=[row for row in result['holds'] if row['state']=='active' and row['created_by']!=principal.user_id]
                if releasable:
                    body+='<h3>Release an active hold</h3><p>Release requires a different current owner/administrator than the member who placed the hold. It never revives earlier deletion consent.</p>'
                    for row in releasable:
                        release_fields=('<input type="hidden" name="digest" value="'+e(row['digest'])+'">'
                            '<label>Release reason<textarea name="release_reason" maxlength="400" required></textarea></label>'
                            '<label><input type="checkbox" name="confirm" value="yes" required> Release hold '+e(row['id'])+' after independent review.</label>')
                        body+=self._form(base+'/governance/hold/'+e(row['id'])+'/release','Release hold '+e(row['id']),release_fields)
            else:body+='<p>No holds recorded for this case.</p>'
            if result['holds_truncated']:body+='<p>Showing up to 20 hold records, active first.</p>'
            states={'prepared':'Prepared; removal not confirmed','completed':'Primary disposition recorded','aborted':'Aborted'}
            body+='<h2>Primary evidence disposition</h2>'
            if result['dispositions']:
                body+=table(['Evidence','Recorded state','Recorded outcome','Attempt created (UTC)'],[
                    ('<a href="'+base+'/evidence/'+e(r['evidence_id'])+'">Inspect evidence metadata and custody</a>',
                     e(states[r['state']]),e((r['outcome'] or 'Unconfirmed').replace('_',' ')),e(r['created_at']))
                    for r in result['dispositions']])
            else:body+='<p>No primary disposition attempts recorded for this case.</p>'
            if result['dispositions_truncated']:body+='<p>Showing the latest 20 disposition attempts.</p>'
            body+='<h2>Purge requests</h2><p>Requests expire quickly and bind the exact evidence context, retention revision, hold generation, custody prefix and store identity. Open a request for its controlled approval and execution steps.</p>'
            if result['purge_requests']:
                body+=table(['Request','Evidence','Recorded state','Created (UTC)','Expires (UTC)'],[
                    ('<a href="'+base+'/evidence/'+e(row['evidence_id'])+'/purge/'+e(row['id'])+'">'+e(row['id'])+'</a>',
                     '<a href="'+base+'/evidence/'+e(row['evidence_id'])+'">'+e(row['evidence_id'])+'</a>',
                     e(row['state'].replace('_',' ')),e(row['created_at']),e(row['expires_at']))
                    for row in result['purge_requests']])
            else:body+='<p>No purge requests recorded for this case.</p>'
            if result['purge_requests_truncated']:body+='<p>Showing the latest 20 purge requests.</p>'
            export_states={'prepared':'Prepared; export outcome not confirmed',
                'completed':'Completed; external copy may exist',
                'file_write_failed':'File write failed'}
            body+='<h2>Evidence exports</h2><p>A completed export may have created a copy outside Gabriel. Owners/admins can record an operator-reported status, but Gabriel cannot locate, delete or independently verify those copies. “Reported disposed” is a self-report, not proof of deletion.</p>'
            if result['exports']:
                rows=[]
                for export in result['exports']:
                    disposition=export['disposition']
                    disposition_label={'reported_disposed':'Reported disposed (not verified)',
                        'retained':'Reported retained','unknown':'Unknown / not checked',None:'No status recorded'}.get(disposition,'Unrecognized status')
                    status=e(disposition_label)
                    if disposition:
                        status+=' · revision '+e(export['disposition_revision'])+' · by '+e(export['recorded_by'])+' · '+e(export['disposition_created_at'])+' · '+e(export['rationale'])
                    form=''
                    if export['state'] in {'completed','file_write_failed'}:
                        form=self._form(base+'/governance/export-disposition','Record self-reported status',
                            '<input type="hidden" name="export_id" value="'+e(export['id'])+'"><input type="hidden" name="expected_revision" value="'+e(export['disposition_revision'] or 0)+'"><label>Status <select name="disposition"><option value="unknown">Unknown / not checked</option><option value="retained">Reported retained</option><option value="reported_disposed">Reported disposed</option></select></label><label>Reason or reference <input name="rationale" maxlength="400" required></label><label><input type="checkbox" name="confirm" value="yes" required>I am recording an operator report; Gabriel has not verified an external copy.</label>')
                    rows.append(('<a href="'+base+'/evidence/'+e(export['evidence_id'])+'">Inspect evidence metadata and custody</a>',
                        e(export_states.get(export['state'],'Unrecognized state')),e(export['prepared_by']),e(export['created_at']),status+('<br>'+form if form else '')))
                body+=table(['Evidence','Export state','Prepared by (member ID)','Export prepared (UTC)','External-copy report'],rows)
            else:body+='<p>No evidence exports recorded for this case.</p>'
            if result['exports_truncated']:body+='<p>Showing the latest 20 export records.</p>'
            body+='<h3>External-copy report history</h3>'
            history=result['export_disposition_history']
            if history:
                labels={'reported_disposed':'Reported disposed (not verified)',
                    'retained':'Reported retained','unknown':'Unknown / not checked'}
                body+=table(['Export','Evidence','Revision','Reported status','Recorded by','Recorded (UTC)','Rationale'],[
                    (e(row['export_id']),
                     '<a href="'+base+'/evidence/'+e(row['evidence_id'])+'">Review evidence</a>',
                     e(row['revision']),e(labels.get(row['disposition'],'Unrecognized status')),
                     e(row['recorded_by']),e(row['created_at']),e(row['rationale']))
                    for row in history])
                if result['export_disposition_history_truncated']:
                    body+='<p>Showing the latest 100 status reports. Older reports remain in the audit record.</p>'
            else:body+='<p>No external-copy status reports have been recorded.</p>'
            return '200 OK',self._page('Case data governance',body,principal),[]
        association=re.fullmatch('/cases/('+ID+')/case-associations',path)
        if association:
            from gabriel.identity.case_workflow import CASE_ASSOCIATION_CONFIDENCE,case_associations,exact_evidence_overlap_candidates,record_case_association
            case_id=association[1]
            if method=='POST':
                if (set(fields)!={'csrf','other_case','local_evidence','other_evidence','revision','state','rationale','review_confidence'}
                        or not re.fullmatch('[0-9]{1,2}',fields['revision'])):
                    raise AccessDenied('invalid_case_association_form')
                record_case_association(self.service,self._token,case_id,fields['other_case'],fields['local_evidence'],
                    fields['other_evidence'],int(fields['revision']),fields['state'],fields['rationale'],fields['review_confidence'])
                return '303 See Other',b'',[('Location',path)]
            if method!='GET':raise AccessDenied('workbench_route_denied')
            overlaps,overlaps_truncated=exact_evidence_overlap_candidates(self.service,self._token,case_id)
            rows,truncated=case_associations(self.service,self._token,case_id)
            body='<p><a href="/cases/'+case_id+'">Return to case</a> · <a href="/cases/'+case_id+'/compare-evidence">Compare stored evidence</a></p>'
            body+='<p class="notice">These are human-recorded candidate links. They do not establish an entity match, shared incident, cause or independent corroboration. Confidence is the reviewer’s judgment about the possible association, not a probability, confirmed relationship or signal to act. Gabriel neither scans other cases nor acts on these links.</p>'
            body+='<h2>Verified same-byte evidence in other cases</h2><p>Gabriel found identical stored evidence bytes across cases and checked the current evidence records. This is a duplicate-content lead only; it does not identify the same entity, person, event or incident, and creates no association.</p>'
            if overlaps:
                body+=table(['Evidence in this case','Other investigation','Matching evidence','Bytes'],[
                    ('<a href="/cases/'+case_id+'/evidence/'+e(row['local_evidence'])+'">Review local evidence</a>',
                     '<a href="/cases/'+e(row['other_case'])+'">'+e(row['other_title'])+'</a>',
                     '<a href="/cases/'+e(row['other_case'])+'/evidence/'+e(row['other_evidence'])+'">Review matching evidence</a>',
                     e(row['byte_length'])) for row in overlaps])
            else:
                body+='<p>No current exact-byte overlap was found in the checked records. This does not rule out a relationship between cases.</p>'
            if overlaps_truncated:body+='<p>Additional overlaps may exist; only the first 20 checked candidates are shown.</p>'
            def controls(revision,case='',local='',remote='',allow_withdraw=False):
                values=[('other_case','Other case ID',case),('local_evidence','Evidence ID in this case',local),('other_evidence','Evidence ID in the other case',remote)]
                form='<input type="hidden" name="revision" value="'+e(revision)+'">'
                for key,label,value in values:
                    form+='<label>'+label+'<input name="'+key+'" value="'+e(value)+'" '+('readonly ' if key=='other_case' and case else '')+'maxlength="36" required></label>'
                form+='<label>Disposition<select name="state"><option value="candidate">Record candidate</option>'+('<option value="withdrawn">Withdraw the current candidate</option>' if allow_withdraw else '')+'</select></label>'
                options=''.join('<option value="'+value+'">'+value.title()+'</option>' for value in CASE_ASSOCIATION_CONFIDENCE)
                form+='<label>Reviewer confidence in this candidate<select name="review_confidence">'+options+'</select></label><p>Leave confidence Unassessed when withdrawing a candidate.</p><label>Rationale<textarea name="rationale" maxlength="400" required></textarea></label>'
                return self._form(path,'Save candidate link' if revision==0 else 'Record correction',form)
            for row in rows:
                first=str(row['case_a'])==case_id
                other=str(row['case_b'] if first else row['case_a'])
                local=str(row['evidence_a'] if first else row['evidence_b'])
                remote=str(row['evidence_b'] if first else row['evidence_a'])
                label='Candidate link; unverified' if row['state']=='candidate' else 'Withdrawn; no active candidate link'
                body+='<section><h2>'+e(label)+'</h2><p>Revision '+e(row['revision'])+' · Recorded '+e(row['created_at'])+' · Reviewer '+e(row['reviewer_id'])+'</p>'
                if row['state']=='candidate':body+='<p>Reviewer confidence: '+e(row['review_confidence'].title())+'</p>'
                body+='<p>'+e(row['rationale'])+'</p><p><a href="/cases/'+case_id+'/evidence/'+local+'">This case’s evidence</a> · <a href="/cases/'+other+'/evidence/'+remote+'">Other case’s evidence</a></p>'
                if row['revision']<64:body+=controls(row['revision'],other,local,remote,row['state']=='candidate')
                body+='</section>'
            if truncated:body+='<p>Showing the 20 most recently reviewed case pairs; older pairs are omitted.</p>'
            body+='<h2>Record a new candidate link</h2>'+controls(0)
            return '200 OK',self._page('Case association review',body,principal),[]
        comparison=re.fullmatch('/cases/('+ID+')/compare-evidence',path)
        if comparison:
            if principal.role not in {'owner','admin','analyst'}:
                raise AccessDenied('operation_not_permitted')
            case_id=comparison[1]
            base='/cases/'+case_id
            compared_case=self.service.get_case(self._token,case_id)['case']
            body='<p><a href="'+base+'">Return to this case</a> · <a href="'+base+'/evidence-inventory">Find this case’s evidence IDs</a></p>'
            if principal.role in {'owner','admin'}:
                if compared_case['purpose']=='investigation':
                    body+='<p><a href="'+base+'/case-associations">Review or record candidate case links</a></p>'
                body+='<p><a href="'+base+'/compare-indicators">Compare reported artifact indicators</a> · <a href="'+base+'/compare-entities">Compare supplied entity keys</a></p>'
            body+='<p>Compare two records you selected. A verified byte match identifies duplicate stored content, not the same person, event or incident. It is not independent corroboration. A difference does not rule out a relationship.</p>'
            if method=='POST':
                if set(fields)!={'csrf','local_evidence','other_case','other_evidence','confirm'} or fields['confirm']!='yes':
                    raise AccessDenied('explicit_cross_case_comparison_required')
                local,other_case,remote=(str(identifier(fields[key])) for key in ('local_evidence','other_case','other_evidence'))
                status=self.service.compare_case_artifacts(self._token,case_id,local,other_case,remote)
                labels={'same_bytes':'Verified match of stored bytes; incident relationship unverified',
                    'different_bytes':'No byte match; incident relationship not assessed',
                    'integrity_unavailable':'Could not verify both stored records; no comparison result'}
                body+='<section aria-labelledby="comparison-result"><h2 id="comparison-result">'+e(labels[status])+'</h2>'
                body+='<p><a href="'+base+'/evidence/'+local+'">Review evidence and custody in this case</a> · <a href="/cases/'+other_case+'/evidence/'+remote+'">Review evidence and custody in the other case</a></p>'
                body+='<p>No relationship was saved. If the wrong records were selected, enter the correct IDs below and compare again.</p></section>'
            field_html=''.join('<label>'+label+'<input name="'+name+'" minlength="36" maxlength="36" pattern="[A-Fa-f0-9-]{36}" required autocomplete="off"></label>'
                for name,label in [('local_evidence','Evidence ID in this case'),('other_case','Other case ID'),('other_evidence','Evidence ID in the other case')])
            field_html+='<label><input type="checkbox" name="confirm" value="yes" required> Compare these evidence records locally without sharing their contents.</label>'
            body+=self._form(base+'/compare-evidence','Compare selected evidence',field_html)
            return '200 OK',self._page('Compare case evidence',body,principal),[]
        entity_comparison=re.fullmatch('/cases/('+ID+')/compare-entities',path)
        if entity_comparison:
            from gabriel.identity.case_workflow import compare_supplied_entity_keys
            if principal.role not in {'owner','admin'}:
                raise AccessDenied('operation_not_permitted')
            case_id=entity_comparison[1]
            if method=='GET':self.service.get_case(self._token,case_id)
            base='/cases/'+case_id
            body='<p><a href="'+base+'/compare-evidence">Back to stored evidence comparison</a></p>'
            body+='<p class="notice">Compare two explicitly selected fact reports for exact reuse of the same supplied entity key. Gabriel does not reveal the key. A match is an unverified lead: it does not normalize or verify an identity, establish a shared incident or cause, or imply independent corroboration. Gabriel does not save a case association or take action.</p>'
            if method=='POST':
                if set(fields)!={'csrf','local_evidence','other_case','other_evidence','confirm'} or fields['confirm']!='yes':
                    raise AccessDenied('explicit_cross_case_comparison_required')
                local,other,remote=(str(identifier(fields[k])) for k in ('local_evidence','other_case','other_evidence'))
                state,rows=compare_supplied_entity_keys(self.service,self._token,case_id,local,other,remote)
                result={'unavailable':'Source verification unavailable; no result.',
                    'unsupported':'The reports did not contain enough supported entity keys or source records; no result.',
                    'none':'No matching supplied entity keys in the selected reports.',
                    'candidate':'Candidate supplied-key overlap; identity not verified.'}
                body+='<h2>'+e(result[state])+'</h2>'
                if rows or state=='none':
                    body+='<p><a href="'+base+'/evidence/'+local+'">First fact report</a> · <a href="/cases/'+other+'/evidence/'+remote+'">Second fact report</a></p>'
                if rows:
                    def refs(case_path,ids):
                        return ' · '.join('<a href="'+case_path+'/evidence/'+e(ref)+'">Source '+str(i)+'</a>' for i,ref in enumerate(ids,1))
                    body+=table(['Fact type','Distinct shared keys','First case sources','First case reported times','Second case sources','Second case reported times'],[
                        (e(x['kind'].replace('_',' ').title()),e(x['count']),refs(base,x['local']),
                         e(x['first_local'])+' to '+e(x['last_local']),refs('/cases/'+other,x['other']),
                         e(x['first_other'])+' to '+e(x['last_other'])) for x in rows])
            elif method!='GET':
                raise AccessDenied('workbench_route_denied')
            field_html=''.join('<label>'+label+'<input name="'+name+'" minlength="36" maxlength="36" pattern="[A-Fa-f0-9-]{36}" required autocomplete="off"></label>'
                for name,label in [('local_evidence','Fact report evidence ID in this case'),('other_case','Other case ID'),
                                   ('other_evidence','Fact report evidence ID in the other case')])
            field_html+='<label><input type="checkbox" name="confirm" value="yes" required> Compare only these two reports and verify their cited local source records.</label>'
            body+=self._form(path,'Compare supplied entity keys',field_html)
            return '200 OK',self._page('Compare supplied entity keys',body,principal),[]
        indicators=re.fullmatch('/cases/('+ID+')/compare-indicators',path)
        if indicators:
            from gabriel.identity.case_workflow import compare_reported_artifact_indicators
            if principal.role not in {'owner','admin'}:
                raise AccessDenied('operation_not_permitted')
            case_id=indicators[1]
            if method=='GET':self.service.get_case(self._token,case_id)
            base='/cases/'+case_id
            body='<p><a href="'+base+'/compare-evidence">Back to stored evidence comparison</a></p>'
            body+='<p class="notice">Compare two explicitly selected specialist fact reports. Gabriel compares reported forensic artifact digests of the same kind, then checks the cited local source records. A candidate is not verified artifact identity, independent corroboration, or proof of a shared incident. No relationship is saved.</p>'
            if method=='POST':
                if set(fields)!={'csrf','local_evidence','other_case','other_evidence','confirm'} or fields['confirm']!='yes':
                    raise AccessDenied('explicit_cross_case_comparison_required')
                local,other,remote=(str(identifier(fields[k])) for k in ('local_evidence','other_case','other_evidence'))
                state,rows=compare_reported_artifact_indicators(self.service,self._token,case_id,local,other,remote)
                result={'unavailable':'Source verification unavailable; no result.',
                    'unsupported':'Insufficient supported reports or too many source records; no result.',
                    'none':'No matching reported indicators in the selected reports.',
                    'candidate':'Candidate reported indicator match; identity not verified.'}
                body+='<h2>'+e(result[state])+'</h2>'
                if rows or state=='none':
                    body+='<p><a href="'+base+'/evidence/'+local+'">First fact report</a> · <a href="/cases/'+other+'/evidence/'+remote+'">Second fact report</a></p>'
                if rows:
                    def refs(case_path,ids):
                        return ' · '.join('<a href="'+case_path+'/evidence/'+e(ref)+'">Source '+str(i)+'</a>' for i,ref in enumerate(ids,1))
                    body+=table(['Artifact kind','Distinct reported matches','First case receipts','Second case receipts'],[
                        (e(x['kind'].replace('_',' ').title()),e(x['count']),refs(base,x['local']),refs('/cases/'+other,x['other'])) for x in rows])
            elif method!='GET':
                raise AccessDenied('workbench_route_denied')
            field_html=''.join('<label>'+label+'<input name="'+name+'" minlength="36" maxlength="36" pattern="[A-Fa-f0-9-]{36}" required autocomplete="off"></label>'
                for name,label in [('local_evidence','Fact report evidence ID in this case'),('other_case','Other case ID'),
                                   ('other_evidence','Fact report evidence ID in the other case')])
            field_html+='<label><input type="checkbox" name="confirm" value="yes" required> Compare these two reports and verify their cited local records.</label>'
            body+=self._form(path,'Compare reported indicators',field_html)
            return '200 OK',self._page('Compare reported indicators',body,principal),[]
        projection=re.fullmatch('/cases/('+ID+')/(relationships|graph)',path)
        if projection:
            if method!='GET': raise AccessDenied('workbench_route_denied')
            case_id,view=projection.groups()
            if principal.role=='viewer':raise AccessDenied('detailed_report_role_required')
            result=self.service.case_graph(self._token,case_id)
            if view=='graph':
                return '200 OK',json.dumps(result,ensure_ascii=False,allow_nan=False).encode(),[('Content-Type','application/json'),('Content-Disposition','attachment; filename="gabriel-case-graph-'+case_id+'.json"')]
            graph=result['projection']
            body='<p class="notice">Partial coverage. These are stored provenance links. Attack assessment has not been performed; links do not prove causality.</p><p><a href="/cases/'+case_id+'/graph">Download provenance graph</a></p>'
            body+='<h2>Records</h2>'+table(['Record type','Identifier','Metadata'],[(e(row['kind'].replace('_',' ')),e(row['record_id']),e(json.dumps(row['properties'],ensure_ascii=False))) for row in graph['nodes']])
            body+='<h2>Stored links</h2>'+table(['Relationship','From','To'],[(e(row['kind'].replace('_',' ')),e(row['source']),e(row['target'])) for row in graph['edges']])
            body+='<p>Projection checksum '+e(result['digest'])+'</p>'
            return '200 OK',self._page('Case provenance',body,principal),[]
        portable=re.fullmatch('/cases/('+ID+')/sanitized-report',path)
        if portable:
            if method!='GET': raise AccessDenied('workbench_route_denied')
            from gabriel.identity.reports import sanitized_case_report
            case_id=portable.group(1)
            result=sanitized_case_report(self.service,self._token,case_id)
            return '200 OK',json.dumps(result,ensure_ascii=False,allow_nan=False).encode(),[
                ('Content-Type','application/json'),
                ('Content-Disposition','attachment; filename="gabriel-sanitized-'+case_id+'.json"')]
        reports=re.fullmatch('/cases/('+ID+')/report-history(?:/search/([A-Za-z0-9_-]{1,108}))?(?:/after/('+ID+'))?',path)
        if reports:
            case_id,search_token,after=reports.groups()
            base='/cases/'+case_id
            route=base+'/report-history'
            if method=='POST':
                if search_token or after or set(fields)!={'csrf','search'}:
                    raise AccessDenied('invalid_report_search_form')
                search=fields['search'].strip()
                report_history(self.service,self._token,case_id,search=search)
                token=base64.urlsafe_b64encode(search.encode('utf-8')).decode('ascii').rstrip('=')
                return '303 See Other',b'',[('Location',route+('/search/'+token if token else ''))]
            if method!='GET': raise AccessDenied('workbench_route_denied')
            search=''
            if search_token:
                try:
                    search=base64.urlsafe_b64decode(search_token+'='*((-len(search_token))%4)).decode('utf-8')
                except (ValueError,UnicodeError):
                    raise AccessDenied('invalid_report_search') from None
            result=report_history(self.service,self._token,case_id,after=after,search=search)
            query=('/search/'+search_token) if search_token else ''
            body='<p class="notice">This is a paginated, searchable audit of case report generation. It stores report access metadata, not immutable report copies; downloads regenerate a current snapshot. Search filters by actor ID. No report contents are displayed here.</p>'
            body+='<p><a href="'+base+'">Back to case</a></p>'
            body+=self._form(route,'Search report history','<label>Actor ID contains<input name="search" maxlength="80" value="'+e(search)+'" autocomplete="off"></label>')
            body+=table(['Generated at (UTC)','Actor','Audit record'],[(e(row['created_at']),e(row['actor_id'] or 'System'),e(row['id'])) for row in result['entries']]) if result['entries'] else '<p>No report generation events match this search.</p>'
            if after: body+='<p><a href="'+route+query+'">Back to first page</a></p>'
            if result['next_after']: body+='<p><a href="'+route+query+'/after/'+e(result['next_after'])+'">Next report history page</a></p>'
            return '200 OK',self._page('Report generation history',body,principal),[]
        acquisition=re.fullmatch('/cases/('+ID+')/acquire',path)
        if acquisition:
            required={'csrf','ingestion_id','source_label','source_event_time','redaction_state','parent_id','content','confirm'}
            if (method!='POST' or set(fields)!=required or fields['confirm']!='yes'
                    or principal.role=='viewer'):
                raise AccessDenied('explicit_evidence_acquisition_required')
            artifact=self.service.acquire(self._token,acquisition[1],fields['ingestion_id'],fields['content'],
                fields['source_label'].strip(),approved=True,
                event_time=fields['source_event_time'].strip() or None,
                redaction_state=fields['redaction_state'],parent_id=fields['parent_id'] or None)
            return '303 See Other',b'',[('Location','/cases/'+acquisition[1]+'/evidence/'+str(artifact['id']))]
        inventory=re.fullmatch('/cases/('+ID+')/evidence-inventory(?:/(all|ready|pending|quarantined)(?:/search/([A-Za-z0-9_-]{1,108}))?(?:/after/('+ID+'))?)?',path)
        if inventory:
            case_id,state,search_token,after=inventory.groups()
            state=state or 'all'
            base='/cases/'+case_id
            catalog=base+'/evidence-inventory'
            if method=='POST':
                if set(fields)!={'csrf','search'}: raise AccessDenied('invalid_inventory_search_form')
                search=fields['search'].strip()
                self.service.evidence_inventory(self._token,case_id,state=state,search=search)
                if search:
                    search_token=base64.urlsafe_b64encode(search.encode('utf-8')).decode('ascii').rstrip('=')
                    return '303 See Other',b'',[('Location',catalog+'/'+state+'/search/'+search_token)]
                return '303 See Other',b'',[('Location',catalog+'/'+state)]
            if method!='GET': raise AccessDenied('workbench_route_denied')
            search=''
            if search_token:
                try:
                    search=base64.urlsafe_b64decode(search_token+'='*((-len(search_token))%4)).decode('utf-8')
                except (ValueError,UnicodeError):
                    raise AccessDenied('invalid_inventory_search') from None
            result=self.service.evidence_inventory(self._token,case_id,state=state,after=after,search=search)
            search_path='/search/'+search_token if search_token else ''
            body='<p class="notice">Metadata only. Searches cover evidence ID, stored source type, and source label. No evidence text or source labels are displayed. Recorded times and storage status do not verify source authenticity or file integrity.</p>'
            body+='<p><a href="'+base+'">Back to case</a></p><nav aria-label="Evidence status filters">'+ ' · '.join(
                '<a href="'+catalog+'/'+item+search_path+'"'+(' aria-current="page"' if item==state else '')+'>'+item.title()+'</a>'
                for item in ('all','ready','pending','quarantined'))+'</nav>'
            body+=self._form(catalog+'/'+state,'Search evidence metadata','<label>Evidence ID, source type or source label<input name="search" maxlength="80" value="'+e(search)+'" autocomplete="off"></label>')
            if result['entries']:
                body+=table(['Evidence ID','Stored source type','Record status','Storage status','Recorded at (UTC)'],[
                    ('<a href="'+base+'/evidence/'+e(row['id'])+'">'+e(row['id'])+'</a>',e(row['source_kind'].replace('_',' ')),
                     e(row['state'].replace('_',' ')),e(row['storage'].replace('_',' ')),e(row['recorded_at']))
                    for row in result['entries']])
            else:
                body+='<p>No evidence records match this search and status on this page.</p>'
            if after:
                body+='<p><a href="'+catalog+'/'+state+search_path+'">Back to first page</a></p>'
            if result['next_after']:
                body+='<p><a href="'+catalog+'/'+state+search_path+'/after/'+e(result['next_after'])+'">Next evidence page</a></p>'
            return '200 OK',self._page('Evidence inventory',body,principal),[]
        match=re.fullmatch('/cases/('+ID+')(?:/(report)|/evidence/('+ID+')(?:/(content))?)?',path)
        if not match: raise AccessDenied('workbench_route_denied')
        case_id,report,evidence_id,content=match.groups()
        case=self.service.get_case(self._token,case_id)
        if evidence_id:
            artifact=next((row for row in case['evidence'] if str(row['id'])==evidence_id),None)
            if not artifact: raise AccessDenied('case_evidence_not_accessible')
            if content:
                if method!='POST' or set(fields)!={'csrf'}: raise AccessDenied('explicit_content_view_required')
                try:
                    bundle=self.service.read_evidence(self._token,evidence_id)
                except EvidenceError as exc:
                    messages={
                        'evidence_disposition_pending':('409 Conflict','The primary store has a pending disposition; content is blocked while it is unresolved.'),
                        'evidence_purged':('410 Gone','The primary store has a recorded disposition; this workbench cannot show the content. This does not establish the status of backups or other copies.'),
                    }
                    if str(exc) not in messages:raise
                    status,notice=messages[str(exc)]
                    body='<p class="notice">'+e(notice)+'</p><p><a href="'+path.removesuffix('/content')+'">Return to evidence metadata and custody</a></p>'
                    return status,self._page('Evidence content unavailable',body,principal),[]
                body='<p class="notice">Stored content integrity verified on this read. Source authenticity remains unverified.</p><pre id="evidence-content">'+e(bundle.reveal().decode('utf-8'))+'</pre>'
            else:
                if method!='GET': raise AccessDenied('workbench_route_denied')
                chain=self.service.custody(self._token,evidence_id)
                body='<p>Source: '+e(artifact['source_label'])+' · Storage: '+e(artifact['storage_state'])+'</p>'
                body+=table(['Sequence','Custody event','Server time','Event hash'],[(e(row['sequence']),e(row['event']),e(row['created_at']),e(row['event_hash'])) for row in chain])
                if principal.role!='viewer' and artifact['storage_state']=='active': body+=self._form(path+'/content','View evidence content')
                if principal.role in {'owner','admin'} and artifact['storage_state']=='active':
                    body+='<h2>Primary evidence disposition</h2><p>Deletion is unavailable while the case is open, any hold is active, the retention floor has not elapsed, an export is unresolved, or the store/context changed. Removal affects only the encrypted primary object and never erases metadata or custody.</p>'
                    body+='<p><a href="/cases/'+case_id+'/governance">Review holds, requests and disposition state</a></p>'
                    if case['case']['state']=='closed':
                        purge_fields=('<input type="hidden" name="request_id" value="'+str(uuid4())+'">'
                            '<label>Deletion rationale<textarea name="reason" maxlength="400" required></textarea></label>'
                            '<label><input type="checkbox" name="confirm" value="yes" required> Create an exact purge proposal for separate approval. This does not delete content.</label>')
                        body+=self._form(path+'/purge/propose','Propose primary-object purge',purge_fields)
                    else:
                        body+='<p>The case must be closed before a purge proposal can be admitted.</p>'
            return '200 OK',self._page('Evidence and custody',body,principal),[]
        if method!='GET': raise AccessDenied('workbench_route_denied')
        if report and principal.role=='viewer':raise AccessDenied('detailed_report_role_required')
        result=self.service.case_report(self._token,case_id,audit_generation=bool(report))
        if report:
            return '200 OK',json.dumps(result,ensure_ascii=False,allow_nan=False).encode(),[('Content-Type','application/json'),('Content-Disposition','attachment; filename="gabriel-case-'+case_id+'.json"')]
        snapshot=result['snapshot']
        cases=operations_overview(self.service,self._token,case_id)['cases'] if principal.role!='viewer' else []
        body=guardian_ui.ART+guardian_ui.desk.overview(snapshot,cases[0] if cases else None)
        # Each direct child is a card. Separator text would create anonymous grid items.
        body+='<nav class="case-links" aria-label="Case workspace">'
        if self._browser_pairing.enabled and principal.role!='viewer':
            body+='<a href="'+path+'/connect-tab"><strong>Connect a browser tab</strong><span>Preview one tab or start a local investigation across up to eight approved tabs.</span></a>'
        body+='<a href="'+path+'/gabriel"><strong>Chat with Gabriel</strong><span>Ask about this case and receive an evidence-linked response.</span></a>'
        body+=guardian_ui.strip(path)+'</nav>'
        if self._browser_pairing.enabled and principal.role!='viewer':
            body+='<p><a href="'+path+'/browser-reviews">Review past browser investigations</a> · <a href="'+path+'/hunt-reviews">Saved hunt reviews</a></p>'
        body+=guardian_ui.case_tools(path,principal.role)
        body+='<details class="case-management" id="management"><summary>Assignment and case closure</summary>'
        workflow=self.service.case_workflow(self._token,case_id)
        current=workflow['assignment']
        body+='<h2>Assignment</h2><p id="case-assignment">'+(e(current['assigned_to'])+(' · Active member' if current.get('assignee_active') else ' · Inactive or unassigned') if current and current['assigned_to'] else 'Unassigned')+'</p>'
        writable=principal.role!='viewer' and snapshot['case']['state']=='open'
        if writable and principal.role in {'owner','admin'}:
            members=self.service.list_members(self._token)
            options='<option value="">Unassigned</option>'+''.join('<option value="'+e(row['id'])+'">'+e(row['username'])+'</option>' for row in members if row['active'] and row['role']!='viewer')
            body+=self._form(path+'/assign','Update assignment','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Assign to<select name="assigned_to">'+options+'</select></label>')
        elif writable and (not current or current['assigned_to'] in {None,str(principal.user_id)}):
            body+=self._form(path+'/assign','Assign to me','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><input type="hidden" name="assigned_to" value="'+e(principal.user_id)+'">')
        if writable:
            from gabriel.identity.actions import ActionService
            body+='<h2>Case closure</h2><p>Closure is a separate reviewed local workflow. It does not erase evidence, declare an incident outcome or authorize response.</p>'
            try:
                ActionService(self.service._dsn,self.service.store).get_policy(self._token)
                closure_policy=True
            except AccessDenied as exc:
                if str(exc)!='action_policy_required':raise
                closure_policy=False
            if not closure_policy:
                body+='<p>No local approval policy is configured. An owner or administrator must configure one in <a href="/data-governance">organization data governance</a> before closure can be proposed.</p>'
            elif snapshot['evidence']:
                closure_fields=('<input type="hidden" name="request_id" value="'+str(uuid4())+'">'
                    '<label>Closure rationale<textarea name="rationale" maxlength="400" required></textarea></label>'
                    '<label><input type="checkbox" name="confirm" value="yes" required> Create an exact local closure proposal for separate human review.</label>')
                body+=self._form(path+'/close/propose','Propose case closure',closure_fields)
            else:
                body+='<p>At least one verified evidence record is required before closure can be proposed.</p>'
        body+='</details><h2 id="questions">Investigation questions</h2><p>Answers are evidence-linked analyst comments. They do not validate source truth or enter learned memory. The metadata report covers evidence/custody; workflow comments are available here and through the workflow CLI.</p>'
        if workflow['questions_restricted']: body+='<p>Analyst comments require an analyst, admin or owner role.</p>'
        if writable:
            body+=self._form(path+'/question','Add question','<input type="hidden" name="request_id" value="'+str(uuid4())+'"><label>Question<input name="question" maxlength="512" required></label>')
        for question in workflow['questions']:
            body+='<section><h3>'+e(question['question'])+'</h3><p>'+e(question['state'])+'</p>'
            if question['answer'] is not None:
                body+='<p>'+e(question['answer'])+'</p><p>Evidence <a href="'+path+'/evidence/'+e(question['evidence_id'])+'">'+e(question['evidence_id'])+'</a> · Source unverified</p>'
            elif writable:
                options=''.join('<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>' for row in snapshot['evidence'] if row['state']=='ready' and row['storage_state']=='active')
                if options:
                    body+=self._form(path+'/answer','Record analyst answer','<input type="hidden" name="question_id" value="'+e(question['id'])+'"><label>Supporting evidence<select name="evidence_id" required>'+options+'</select></label><label>Analyst answer<input name="answer" maxlength="1024" required></label>')
            body+='</section>'
        body+='<h2 id="records">Evidence</h2><p><a href="'+path+'/evidence-inventory">Browse and filter evidence records</a></p>'
        if writable:
            parent_options='<option value="">No parent evidence</option>'+''.join(
                '<option value="'+e(row['id'])+'">'+e(row['id'])+'</option>'
                for row in snapshot['evidence'] if row['state']=='ready' and row['storage_state']=='active')
            acquisition_fields=('<input type="hidden" name="ingestion_id" value="'+str(uuid4())+'">'
                '<label>Source label<input name="source_label" maxlength="128" pattern="[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,127}" required autocomplete="off"></label>'
                '<label>Source event time (ISO 8601 with timezone, optional)<input name="source_event_time" maxlength="64" placeholder="2026-01-01T00:00:00+00:00" autocomplete="off"></label>'
                '<label>Redaction state<select name="redaction_state" required><option value="not_redacted">Not redacted</option><option value="user_declared_redacted">User-declared redacted</option></select></label>'
                '<label>Parent evidence (optional)<select name="parent_id">'+parent_options+'</select></label>'
                '<label>Evidence text<textarea name="content" maxlength="'+e(MAX_BYTES)+'" required></textarea></label>'
                '<label><input type="checkbox" name="confirm" value="yes" required> I approve storing this exact pasted text as unverified case evidence. I have removed credentials, secrets and unnecessary personal data.</label>')
            body+='<details class="setup"'+('' if snapshot['evidence'] else ' open')+'><summary>Add pasted evidence</summary>'+self._form(path+'/acquire','Acquire evidence',acquisition_fields)
            body+='<p>Manual acquisition accepts pasted UTF-8 text up to '+e(MAX_BYTES)+' bytes. Use the audited case CLI for approved file intake. The stored artifact remains unverified source evidence.</p></details>'
        body+=table(['Artifact','Source','Storage'],[(f'<a href="{path}/evidence/{e(row["id"])}">{e(row["id"])}</a>',e(row['source_label']),e(row['storage_state'])) for row in snapshot['evidence']]) if snapshot['evidence'] else '<p>No evidence saved yet.</p>'
        text_reviews=[row for row in snapshot['evidence'] if row['source_label']=='Browser text candidate passages - unqualified']
        if text_reviews:
            body+='<h2>Browser candidate reviews</h2><p>These source-linked local reviews identify candidate passages, not confirmed incidents. Open a review to inspect its quoted evidence and limitations.</p>'+table(['Review evidence','Source','Storage'],[('<a href="'+path+'/evidence/'+e(row['id'])+'">'+e(row['id'])+'</a>',e(row['source_label']),e(row['storage_state'])) for row in text_reviews])
            body+='<p><a href="'+path+'/memory">Review learning proposals and approved references</a>. Later browser reviews attach approved reference context as separate historical evidence. Forgotten or expired references are excluded from new context.</p>'
        body+='<h2 id="timeline">Timeline</h2><p>Source and client clocks are unverified. Times do not establish causal ordering.</p>'+guardian_ui.desk.timeline(path,snapshot)
        body+='<h2>Browser observations</h2>'+table(['Observation','State','Visibility'],[(e(row['id']),e(row['state']),e(row['coverage'])) for row in snapshot['browser_observations']]) if snapshot['browser_observations'] else '<p>No browser observations recorded.</p>'
        return '200 OK',self._page(snapshot['case']['title'],body,principal),[]

    def __call__(self,environ,start_response):
        # Extension requests never receive a workbench session or bypass the existing gateway checks.
        if environ.get('PATH_INFO','').startswith('/v1/browser/'):
            path=environ['PATH_INFO']
            origin=environ.get('HTTP_ORIGIN','')
            claim_ticket=None
            claim_body_valid=False
            if path in {OFFER,'/v1/browser/claim'} and environ.get('REQUEST_METHOD')=='POST':
                length=environ.get('CONTENT_LENGTH','')
                if (environ.get('CONTENT_TYPE')=='application/json' and re.fullmatch(r'[0-9]{1,4}',length)
                        and 2<=int(length)<=4096):
                    raw=environ['wsgi.input'].read(int(length))
                    environ=dict(environ)
                    environ['wsgi.input']=BytesIO(raw)
                    if len(raw)==int(length):
                        try:
                            payload=json.loads(raw,object_pairs_hook=_unique,parse_constant=_invalid_number)
                            if isinstance(payload,dict) and set(payload)=={'ticket','context'}:
                                claim_ticket=payload['ticket']
                                claim_body_valid=True
                        except (ValueError,TypeError,UnicodeError,RecursionError):
                            pass
            with self._lock:
                pairings=[item for root in self._browser_pairings.values() for item in [root,*root.previous]]
                if path==OFFER and environ.get('REQUEST_METHOD')=='POST':
                    matching=[pairing for pairing in pairings if claim_body_valid and pairing.matches_offer(claim_ticket,origin)]
                elif environ.get('REQUEST_METHOD')=='OPTIONS':
                    if path==OFFER:
                        matching=[pairing for pairing in pairings if pairing.origin==origin and pairing.pending()]
                    else:
                        matching=[pairing for pairing in pairings if pairing.origin==origin and pairing.gateway]
                elif path=='/v1/browser/claim':
                    matching=[pairing for pairing in pairings if claim_body_valid and pairing.matches_claim(claim_ticket,origin)]
                elif path==OFFER:
                    matching=[pairing for pairing in pairings if pairing.pending() and pairing.origin==origin]
                else:
                    authorization=environ.get('HTTP_AUTHORIZATION','')
                    matching=[pairing for pairing in pairings if pairing.gateway and pairing.origin==origin
                        and hmac.compare_digest(authorization,'Bearer '+pairing.gateway._peer)]
            if len(matching)==1 or (environ.get('REQUEST_METHOD')=='OPTIONS' and matching):
                # Capture must not hold the workbench lock needed by operator Stop.
                # The durable lease is checked at admission, acquisition and receipt time.
                return matching[0].handle(environ,start_response)
            denied=json.dumps({'status':'denied','outcome':'denied'}).encode()
            start_response('403 Forbidden',[('Content-Type','application/json'),('Cache-Control','no-store'),
                ('X-Content-Type-Options','nosniff'),('Content-Length',str(len(denied)))])
            return [denied]
        # Preserve the same-origin form Origin; suppress referrers to external destinations.
        live_page=bool(re.fullmatch('/cases/'+ID+'/gabriel/activity(?:/run/'+ID+'|(?:/search/[A-Za-z0-9_-]{1,108})?(?:/after/'+ID+')?)',environ.get('PATH_INFO','')))
        extra_csp=(" 'sha256-"+ACTIVITY_SCRIPT_HASH+"' 'sha256-"+guardian_ui.SCRIPT_HASH+"'; media-src data:; connect-src 'self'" if live_page else '')
        if re.fullmatch('/cases/'+ID+'/connect-tab',environ.get('PATH_INFO','')):
            extra_csp="; connect-src 'self'"
        if environ.get('PATH_INFO') in {'/','/cases'}:
            extra_csp=" 'sha256-"+guardian_ui.FILTER_HASH+"'"
        if re.fullmatch('/(?:operations(?:/reminders)?|reviews(?:/model-evaluation-follow-ups|/'+ID+'(?:/assign)?)?|escalations(?:/'+ID+')?)',environ.get('PATH_INFO','')):
            extra_csp=" 'sha256-"+ALERT_SCRIPT_HASH+"'; connect-src 'self'"
        if environ.get('PATH_INFO')=='/personal-providers/free' and self._free_e2:
            from free_dashboard import SCRIPT_HASH
            extra_csp=" 'sha256-"+SCRIPT_HASH+"'; connect-src 'self'"
        headers=[('Content-Type','text/html; charset=utf-8'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','same-origin'),('X-Frame-Options','DENY'),('Content-Security-Policy',"default-src 'none'; style-src 'sha256-"+STYLE_HASH+"'; script-src 'sha256-"+CLAIM_SCRIPT_HASH+"'"+extra_csp+"; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),('Cross-Origin-Resource-Policy','same-origin')]
        status='403 Forbidden'
        body=self._page('Access unavailable','<p>Check your access, scope and ticket expiry with your Gabriel operator.</p>')
        try:
            slow=environ.get('REQUEST_METHOD')=='POST' and (re.fullmatch('/cases/'+ID+'/agents(?:/'+ID+'/(?:resume|stop))?',environ.get('PATH_INFO','')) or re.fullmatch('/cases/'+ID+'/(?:hermes|gabriel)(?:/'+ID+'/(?:resume|stop))?',environ.get('PATH_INFO','')) or re.fullmatch('/cases/'+ID+'/tools',environ.get('PATH_INFO','')) or environ.get('PATH_INFO') in {'/personal-providers/save','/providers/save','/personal-providers/free'})
            with self._lock:
                now=time.monotonic()
                if now-self._window>=60: self._window,self._calls=now,0
                self._calls+=1
                if self._calls>120: raise AccessDenied('workbench_request_budget')
                if not slow:candidate_status,candidate_body,extra=self._route(environ)
            # AI and provider I/O must leave Stop/logout and other tabs responsive.
            if slow:candidate_status,candidate_body,extra=self._route(environ)
            if len(candidate_body)>2*1024*1024: raise AccessDenied('workbench_response_limit')
            status,body=candidate_status,candidate_body
            for key,value in extra:
                if key.lower()=='set-cookie':
                    headers.append((key,value))
                else:
                    headers=[(k,v) for k,v in headers if k.lower()!=key.lower()]
                    headers.append((key,value))
        except (AccessDenied,AuthenticationDenied,InvalidIdentityInput) as exc:
            if os.environ.get('GABRIEL_WORKBENCH_TEST_DIAGNOSTICS')=='1':headers.append(('X-Gabriel-Test-Denial',str(exc)))
            if str(exc)=='workbench_session_required':
                body=self._page('Sign in to Gabriel','<section class="session-help"><h2>This Gabriel session is no longer active.</h2><p>It may have expired, been disconnected, or been disabled by an administrator. Sign in again with a local team account. Your case data remains in this installation.</p><p><a href="/login">Open sign in</a></p></section>')
            else:
                body=self._page('Access unavailable','<p>Gabriel could not confirm access to this page. Review the recovery steps for this screen before continuing.</p>'+recovery_guidance(environ.get('PATH_INFO',''),access_denied=True,method=environ.get('REQUEST_METHOD','GET')))
        except IdentityUnavailable:
            status='503 Service Unavailable'
            body=self._page('Temporarily unavailable','<p>The request could not be confirmed.</p>'+recovery_guidance(environ.get('PATH_INFO',''),method=environ.get('REQUEST_METHOD','GET')))
        except (IdentityError,ValueError,TypeError,KeyError,UnicodeError,OSError,RecursionError) as exc:
            status='500 Internal Server Error'
            if os.environ.get('GABRIEL_WORKBENCH_TEST_DIAGNOSTICS')=='1':
                import traceback
                frame=traceback.extract_tb(exc.__traceback__)[-1]
                headers.append(('X-Gabriel-Test-Error',type(exc).__name__))
                headers.append(('X-Gabriel-Test-Location',frame.filename.rsplit('/',1)[-1]+':'+str(frame.lineno)+':'+frame.name))
            body=self._page('Gabriel could not complete this request','<p>This request failed while Gabriel was handling the page. The error details were withheld.</p>'+recovery_guidance(environ.get('PATH_INFO',''),method=environ.get('REQUEST_METHOD','GET')))
        except Exception as exc:
            status='500 Internal Server Error'
            if os.environ.get('GABRIEL_WORKBENCH_TEST_DIAGNOSTICS')=='1':
                import traceback
                frame=traceback.extract_tb(exc.__traceback__)[-1]
                headers.append(('X-Gabriel-Test-Error',type(exc).__name__))
                headers.append(('X-Gabriel-Test-Location',frame.filename.rsplit('/',1)[-1]+':'+str(frame.lineno)+':'+frame.name))
            body=self._page('Gabriel could not complete this request','<p>This request failed while Gabriel was handling the page. The error details were withheld.</p>'+recovery_guidance(environ.get('PATH_INFO',''),method=environ.get('REQUEST_METHOD','GET')))
        self._screen_path.set('')
        self._request_token.set(None)
        self._request_csrf.set(None)
        start_response(status,headers+[('Content-Length',str(len(body)))])
        return [body]


def load_workbench(path):
    from gabriel.identity.routing_model import require_production
    require_production()
    path=Path(path)
    if not path.is_absolute() or '..' in path.parts: raise ValueError('absolute_private_configuration_required')
    config=read_document(path,private=True)
    if (not isinstance(config,dict) or set(config)!={'schema_version','purpose','endpoint','ticket_digest'}
            or type(config['schema_version']) is not int or config['schema_version']!=1 or config['purpose']!='gabriel-workbench-v1'):
        raise ValueError('invalid_workbench_configuration')
    token=read_document(path.parent/'human.json',private=True)['token']
    store=LocalEvidenceStore(os.environ['GABRIEL_EVIDENCE_ROOT'],EvidenceKeys.from_file(os.environ['GABRIEL_EVIDENCE_KEYRING_FILE']))
    dsn=read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE'])
    provider_vault=None
    if os.environ.get('GABRIEL_PROVIDER_KEYRING_FILE'):
        from gabriel.identity.vault import ProviderKeyRing,ProviderVault
        provider_vault=ProviderVault(dsn,ProviderKeyRing.from_file(os.environ['GABRIEL_PROVIDER_KEYRING_FILE']))
    identity_mode=os.environ.get('GABRIEL_IDENTITY_MODE','local')
    if identity_mode not in {'local','oidc'}:raise ValueError('invalid_identity_mode')
    oidc_flow=None
    oidc_path=os.environ.get('GABRIEL_OIDC_SETTINGS_FILE')
    if oidc_path:
        settings_path=Path(oidc_path)
        if not settings_path.is_absolute() or '..' in settings_path.parts:raise ValueError('absolute_private_oidc_settings_required')
        settings=read_document(settings_path,private=True)
        if settings.get('redirect_uri')!=endpoint(config['endpoint'])+'/oidc/callback':raise ValueError('oidc_callback_uri_mismatch')
        from gabriel.identity.oidc_flow import OIDCFlow
        oidc_flow=OIDCFlow(settings)
    if identity_mode=='oidc' and oidc_flow is None:raise ValueError('oidc_settings_required')
    app=Workbench(CaseService(dsn,store),token,config,provider_vault=provider_vault,
        oidc_flow=oidc_flow,identity_mode=identity_mode)
    app.service.whoami(token)
    parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        if os.fstat(parent).st_mode & 0o077: raise ValueError('private_workbench_directory_required')
        fd=os.open('workbench.started',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        try: os.fsync(fd)
        finally: os.close(fd)
        os.fsync(parent)
    finally: os.close(parent)
    return app


def serve_workbench(configuration,certificate,key,bind='127.0.0.1:8444'):
    from gunicorn.app.base import BaseApplication
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate,key)
    class Application(BaseApplication):
        def load_config(self):
            for name,value in dict(bind=bind,workers=1,threads=4,certfile=certificate,keyfile=key,accesslog=None,errorlog='-',
                    forwarded_allow_ips='',secure_scheme_headers={},timeout=120,limit_request_line=2048,limit_request_fields=32,limit_request_field_size=4096).items():
                self.cfg.set(name,value)
        def load(self): return load_workbench(configuration)
    Application().run()
