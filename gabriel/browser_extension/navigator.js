// Operator-reviewed routes grant bounded reading, not vendor authenticity or threat-detection qualification.
export function validatePlan(plan, context) {
  if (!plan || !["generated-console-v1","operator-reviewed-pages-v1","operator-discovered-readonly-v1"].includes(plan.contract_version) || typeof plan.id !== "string" ||
      !Array.isArray(plan.destinations) || !plan.destinations.length || plan.destinations.length > 20 ||
      new Set(plan.destinations).size !== plan.destinations.length || !Number.isInteger(plan.max_moves) ||
      plan.max_moves < plan.destinations.length || plan.max_moves > (plan.monitoring_approved === true ? 1000 : 20) ||
      !Number.isFinite(Date.parse(plan.expires_at)) || Date.parse(plan.expires_at) <= Date.now() ||
      plan.sharing_approved !== true) throw new Error("No supported navigation and sharing plan is available.");
  const source = new URL(context.page_url);
  if (plan.contract_version === "generated-console-v1" && source.hostname !== "localhost") throw new Error("This adapter supports the generated local console only.");
  for (const value of plan.destinations) {
    const url = new URL(value);
    if (plan.contract_version !== "generated-console-v1") readOnlyURL(value);
    if (url.protocol !== "https:" || url.origin !== source.origin || url.username || url.password || (plan.contract_version === "generated-console-v1" && (url.search || url.hash)) ||
        (plan.contract_version === "generated-console-v1" && !["/security", "/traffic", "/threats"].includes(url.pathname)) || url.href !== value)
      throw new Error("A section is outside the supported console contract.");
  }
  return JSON.stringify([plan.id, plan.contract_version, plan.destinations, plan.max_moves, plan.expires_at, plan.sharing_approved]);
}

export function inspectNavigationIdentity(account, version = "generated-console-v1") {
  if (["operator-reviewed-pages-v1","operator-discovered-readonly-v1"].includes(version)) {
    const nodes = document.querySelectorAll("body *");
    if (nodes.length > 10000) throw new Error("Console identity view is too complex.");
    const labels = Array.from(nodes).filter(node=>!node.children.length && !node.closest('form,input,textarea,select,[contenteditable],script,style,[hidden],[aria-hidden="true"]') && node.textContent.trim() === account);
    const visibleLabels = labels.filter(node=>{
      for (let p=node;p;p=p.parentElement) {
        const style=getComputedStyle(p);
        if (style.display==="none" || style.visibility!=="visible" || Number(style.opacity)===0) return false;
      }
      const box=node.getBoundingClientRect();
      const hit=document.elementFromPoint(box.left+box.width/2,box.top+box.height/2);
      return box.width>0 && box.height>0 && box.top>=0 && box.left>=0 && box.bottom<=innerHeight && box.right<=innerWidth && hit && node.contains(hit);
    });
    if (document.readyState!=="complete" || visibleLabels.length!==1) throw new Error("Declared console account is missing or ambiguous. Pair again after checking access.");
    return {page_url:location.href,account_label:account};
  }

  const marker = document.querySelector('meta[name="gabriel-generated-console"]');
  const label = document.querySelector('[data-gabriel-account]');
  if (document.readyState !== "complete" || marker?.content !== "generated-console-v1" ||
      label?.getAttribute("data-gabriel-account") !== account || label.hidden || label.closest('[hidden],[aria-hidden="true"]'))
    throw new Error("Console identity or account is unconfirmed.");
  for (let element = label; element; element = element.parentElement) {
    const style = getComputedStyle(element);
    if (style.display === "none" || style.visibility !== "visible" || Number(style.opacity) === 0)
      throw new Error("Console account is not visible.");
  }
  const box = label.getBoundingClientRect();
  const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
  if (box.width <= 0 || box.height <= 0 || box.top < 0 || box.left < 0 || box.bottom > innerHeight || box.right > innerWidth || !hit || !label.contains(hit))
    throw new Error("Console account is covered or outside the visible page.");
  return {page_url: location.href, account_label: account};
}

export function approvedURL(value) {
  const url=new URL(value);
  let decoded=value;
  for (let i=0;i<4;i++) decoded=decodeURIComponent(decoded);
  const parameters=[...url.searchParams,...new URLSearchParams(url.hash.includes("?") ? url.hash.split("?").slice(1).join("?") : "")];
  if (decodeURIComponent(decoded)!==decoded || url.protocol!=="https:" || url.username || url.password ||
      /[\\\x00-\x1f\x7f]/.test(decoded) || /[\\\x00-\x20\x7f]/.test(value) || url.href!==value || parameters.length>16 ||
      parameters.some(([key,val])=>/token|password|passwd|secret|auth|session|cookie|signature|api.?key|otp|^code$|^key$|^action$|^method$|^operation$/i.test(decodeURIComponent(key)) || val.length>256) ||
      /(?:^|[?&#])(?:token|password|access_token|refresh_token|session|api_key|code|key|auth|secret|otp)[^=&]*=/i.test(decoded) ||
      /\/(login|signin|sign-in|oauth|sso|mfa|password|authorize)/i.test(decoded)) throw new Error("Unsupported or sensitive page. Restore access manually and select an approved page.");
  return value;
}

const READ_ONLY_ACTIONS=new Set("logout signout delete remove disable enable execute apply save create reset reboot shutdown terminate block unblock approve revoke edit settings configuration".split(" "));
const CONTROL_KEY_WORDS=new Set([...READ_ONLY_ACTIONS,..."action method operation command cmd confirm submit do exec run".split(" ")]);
const COMPACT_CONTROL_WORDS="logout signout delete remove disable enable execute apply save create reset reboot shutdown terminate block unblock approve revoke action method operation command cmd confirm submit".split(" ");

function decodedRepeated(value) {
  let decoded=value;
  for (let i=0;i<4;i++) {
    const following=decodeURIComponent(decoded);
    if (following===decoded) break;
    decoded=following;
  }
  return decoded;
}

function routeWords(value) {
  return new Set(value.replace(/(?<=[a-z0-9])(?=[A-Z])/g," ").replace(/(?<=[A-Z])(?=[A-Z][a-z])/g," ").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
}

function dangerousRouteText(value) {
  for (const word of routeWords(decodedRepeated(value))) if (READ_ONLY_ACTIONS.has(word)) return true;
  return false;
}

function dangerousControlKey(value) {
  const decoded=decodedRepeated(value);
  for (const word of routeWords(decoded)) if (CONTROL_KEY_WORDS.has(word)) return true;
  const compact=decoded.toLowerCase().replace(/[^a-z0-9]+/g,"");
  return COMPACT_CONTROL_WORDS.some(word=>compact.includes(word));
}

export function readOnlyURL(value) {
  approvedURL(value);
  const url=new URL(value);
  const fragmentQuery=url.hash.includes("?") ? url.hash.split("?").slice(1).join("?") : "";
  const parameters=[...url.searchParams,...new URLSearchParams(fragmentQuery)];
  if (dangerousRouteText(url.pathname) || dangerousRouteText(url.search) || dangerousRouteText(url.hash) || parameters.some(([key])=>dangerousControlKey(key)))
    throw new Error("This page is outside read-only navigation scope.");
  return value;
}

export function inspectConsole(localReview=false) {
  // Runs in an isolated document. Return closed role names only. Labels are
  // untrusted routing clues, never evidence or navigation permissions.
  const vocabulary = [
    // Whole, visible list labels only. Never infer a URL or transmit the text.
    ["telemetry_health", /^(?:monitoring|service health|collector gaps)$/],
    ["alert_triage", /^(?:alerts|alert queue|alarm list)$/],
    ["detection_engineering", /^(?:detections|detection rules|rule library)$/],
    ["incident_scoping", /^(?:(?:dispatch|outbound|transfer|shipment|incident|case) (?:log|ledger|history|register|journal|records|queue)|incidents|cases)$/],
    ["identity_access", /^(?:access|permission|identity|authentication|grant|approval|consent|authorization) (?:ledger|checks|journal|archive|register|rulings)$/],
    ["dfir_evidence", /^(?:(?:delivery|inbound|receipt|evidence|intake) (?:log|records|receipts|slips|ledger|archive|register|journal)|evidence)$/],
    ["threat_hunting", /^(?:(?:host|session|activity|link|connection|traffic|network|event) (?:chronology|trail|index|ledger|journal|records|register)|events|logs|hunting)$/],
    ["malware_memory_exploit", /^(?:endpoint|process|execution) (?:trail|chronology|ledger|journal|records|events)$/],
    ["threat_intelligence", /^(?:threats|indicator feed)$/],
    ["exposure_vulnerability", /^(?:assets|vulnerabilities|exposure)$/],
    ["cloud_supply_chain", /^(?:policies|cloud|dependencies inventory)$/],
    ["response_remediation", /^(?:dependencies|readiness)$/],
    ["recovery_learning", /^(?:backups|backup status|recovery status)$/],
    ["telemetry_health", /^(?:sensor|collector|ingestion|pipeline|telemetry) (?:health|status|coverage|availability|gaps)$/],
    ["alert_triage", /^(?:active|open|recent|security|critical) alerts?$/],
    ["incident_scoping", /^(?:incident|case|investigation) (?:timeline|overview|scope|history|queue)$/],
    ["threat_intelligence", /^(?:indicator|threat|reputation) (?:intelligence|matches|feeds|reports)$/],
    ["threat_hunting", /^(?:event|network|activity|connection|traffic|security) (?:logs|records|events|history|flows)$/],
    ["dfir_evidence", /^(?:evidence|artifact|custody) (?:integrity|records|history|inventory|chain)$/],
    ["detection_engineering", /^(?:detection|rule|analytic) (?:coverage|tests|quality|performance|validation)$/],
    ["exposure_vulnerability", /^(?:asset|exposure|vulnerability|patch) (?:inventory|findings|status|overview|coverage)$/],
    ["identity_access", /^(?:permission|access|identity|authentication|authorization|privilege|entitlement|grant|sign in) (?:history|audit|decisions|events|records|log|logs|trail|reviews)$/],
    ["cloud_supply_chain", /^(?:cloud|workload|build|dependency) (?:provenance|posture|inventory|compliance|policies)$/],
    ["response_remediation", /^(?:response|containment|remediation) (?:readiness|dependencies|plans|history)$/],
    ["recovery_learning", /^(?:recovery|backup|restore) (?:checks|tests|history|health|status|readiness)$/],
    ["malware_memory_exploit", /^(?:endpoint|process|memory|malware) (?:artifacts|analysis|tree|history|inventory|findings)$/]
  ];
  const words=node=>(node.innerText || "").trim().toLowerCase().replace(/[\s-]+/g," ");
  function visibleGroup(node) {
    // Only an enclosing menu group can qualify a short link. Do not search
    // adjacent panels, hidden labels, arbitrary ancestors or page instructions.
    const group=node.closest("section,nav,[role=group],[role=navigation]");
    if (!group || !group.closest("nav,[role=navigation]")) return "";
    const titles=group.querySelectorAll(":scope > :is(h1,h2,h3,h4,h5,h6,[role=heading])");
    if (titles.length!==1) return "";
    const title=titles[0];
    if (title.contains(node) || !(title.compareDocumentPosition(node)&Node.DOCUMENT_POSITION_FOLLOWING)
        || title.closest('[hidden],[inert],[aria-hidden=true],[contenteditable],[onclick],a,button,form')
        || !title.checkVisibility({checkOpacity:true,checkVisibilityCSS:true})) return "";
    const box=title.getBoundingClientRect();
    if (box.width<=0 || box.height<=0 || box.top<0 || box.left<0 || box.bottom>innerHeight || box.right>innerWidth) return "";
    let target=title;
    while (target) {
      const root=target.getRootNode();
      if (!target.contains(root.elementFromPoint(box.left+box.width/2,box.top+box.height/2))) return "";
      target=root.host;
    }
    return words(title);
  }
  const roles=new Map();
  const headings=[];
  for (const node of Array.from(document.querySelectorAll("h1,h2,[role=heading]")).slice(0,12)) {
    if (node.closest('form,[contenteditable],[hidden],[aria-hidden="true"]') ||
        !node.checkVisibility({checkOpacity:true,checkVisibilityCSS:true})) continue;
    const box=node.getBoundingClientRect();
    if (box.width<=0 || box.height<=0 || box.top<0 || box.left<0 || box.bottom>innerHeight || box.right>innerWidth) continue;
    const hit=document.elementFromPoint(box.left+box.width/2,box.top+box.height/2);
    if (hit && node.contains(hit)) headings.push(node.innerText.trim().slice(0,160));
  }
  // Walk open component roots within this document only. Never dispatch a
  // component event. Every URL still requires gateway admission.
  const nodes=Array.from(document.querySelectorAll("a[href]"));
  const roots=[document];
  let remaining=5000;
  for (const root of roots) {
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_ELEMENT);
    while (remaining>0 && roots.length<65 && walker.nextNode()) {
      remaining--;
      const shadow=walker.currentNode.shadowRoot;
      if (!shadow) continue;
      roots.push(shadow);
      for (const link of shadow.querySelectorAll("a[href]")) {
        if (nodes.length>=2000) throw new Error("Too many navigation links. Narrow this view.");
        nodes.push(link);
      }
    }
  }
  if (nodes.length>2000) throw new Error("Too many navigation links. Narrow this view.");
  const links=[];
  for (const node of nodes) {
    if (node.closest('form,[contenteditable],[hidden],[aria-hidden="true"]') || node.hasAttribute("download")) continue;
    let visible=true;
    for (let p=node;p;p=p.parentElement) {
      const style=getComputedStyle(p);
      if (style.display==="none" || style.visibility!=="visible" || Number(style.opacity)===0) visible=false;
    }
    const box=node.getBoundingClientRect();
    if (visible && box.width>0 && box.height>0 && box.top>=0 && box.left>=0 && box.bottom<=innerHeight && box.right<=innerWidth) {
      const x=box.left+box.width/2,y=box.top+box.height/2;
      let target=node;
      while (target) {
        const root=target.getRootNode();
        if (target.closest('form,[contenteditable],[hidden],[aria-hidden=true],[inert],[onclick],[download],[aria-disabled=true],[role=dialog]') ||
            !target.contains(root.elementFromPoint(x,y))) { visible=false; break; }
        target=root.host;
      }
      if (visible && typeof node.href==="string") {
        links.push(node.href);
        if (localReview===true) {
          let label=words(node);
          if (/^[a-z]{2,24}$/.test(label)) {
            const context=visibleGroup(node);
            if (context) label=context+" "+label;
          }
          const role=vocabulary.find(([,pattern])=>pattern.test(label))?.[0] || null;
          roles.set(node.href,roles.has(node.href)&&roles.get(node.href)!==role ? null : role);
        }
      }
    }
  }
  const unique=Array.from(new Set(links)).slice(0,100);
  const hints=unique.map(link=>roles.get(link) || null);
  return {title:document.title.slice(0,160),headings,links:unique,
    ...(hints.some(Boolean)?{link_roles:hints}:{}),
    identification:"page-reported, unverified",coverage:"partial; visible top-frame links only"};
}

// Only the explicitly approved local case workflow may expose native navigation
// disclosures. Never click a custom button, follow a link or submit a form here.
export function expandNavigationSection(url, expires) {
  if (location.href!==url || document.readyState!=="complete" || !Number.isFinite(expires) || Date.now()>=expires ||
      document.querySelector('input[type=password],dialog[open],[aria-modal=true]')) return false;
  for (const section of Array.from(document.querySelectorAll('nav details:not([open]),[role=navigation] details:not([open])')).slice(0,24)) {
    if (section.closest('form,[contenteditable],[hidden],[inert],[aria-hidden=true],[onclick],[ontoggle],[onbeforetoggle]') ||
        section.hasAttribute("name") || section.querySelector("form,button,input,textarea,select,iframe,object,embed,script,img,video,audio,[role=button],[contenteditable],[onclick],[download]")) continue;
    const label=section.firstElementChild;
    if (!label?.matches("summary") || label.querySelector('a,button,[role=button]') ||
        !label.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) ||
        !/^(?:navigation|modules|monitoring|security|investigations|incidents|alerts|dashboards|reports|analytics|assets|devices|events|logs|markets|research|overview)$/i.test(label.innerText.trim())) continue;
    const box=label.getBoundingClientRect();
    if (box.width<=0 || box.height<=0 || box.top<0 || box.left<0 || box.bottom>innerHeight || box.right>innerWidth ||
        !label.contains(document.elementFromPoint(box.left+box.width/2,box.top+box.height/2))) continue;
    if (!section.querySelector('a[href]')) continue;
    section.open=true;
    return true;
  }
  return false;
}
