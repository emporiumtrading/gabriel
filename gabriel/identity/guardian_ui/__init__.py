"""Presentation of existing case records. Never schedules work or grants access."""
from base64 import b64encode
from hashlib import sha256
from html import escape
from pathlib import Path
from . import desk

ROOT = Path(__file__).parent
STYLE = (ROOT / 'workbench.css').read_text(encoding='utf-8')
SCRIPT = (ROOT / 'room.js').read_text(encoding='utf-8')
SCRIPT_HASH = b64encode(sha256(SCRIPT.encode()).digest()).decode()
ART = (ROOT / 'portraits.svg').read_text(encoding='utf-8')

# Stable identities are bound to role IDs, independent of registry order.
TEAM = {
    'alert_triage': ('Amara', 'Triage', 'Which alerts need immediate review?'),
    'identity_access': ('Elias', 'Identity', 'What does the authentication evidence establish?'),
    'threat_hunting': ('Mei', 'Hunting', 'Which related events support this finding?'),
    'incident_scoping': ('Omar', 'Scope', 'Which systems are affected and what remains unknown?'),
    'cloud_supply_chain': ('Aria', 'Cloud', 'Which cloud or supply chain assets are implicated?'),
    'detection_engineering': ('Jules', 'Detection', 'What detection gaps remain?'),
    'dfir_evidence': ('Imani', 'DFIR', 'Which artifacts should we preserve for review?'),
    'exposure_vulnerability': ('Luca', 'Exposure', 'Which exposures are supported by the evidence?'),
    'malware_memory_exploit': ('Zara', 'Malware', 'What evidence of malicious activity is available?'),
    'recovery_learning': ('Noah', 'Recovery', 'What recovery checks remain outstanding?'),
    'response_remediation': ('Sofia', 'Response', 'Which response options require analyst approval?'),
    'telemetry_health': ('Dev', 'Telemetry', 'Where is our visibility incomplete?'),
    'threat_intelligence': ('Athena', 'Intel', 'Which indicators need corroboration?'),
}


def portrait(name):
    return f'<svg class="guardian-face" aria-hidden="true"><use href="#guard-{name}"/></svg>'


def label(role):
    return role.replace('_', ' ').replace('dfir', 'DFIR').replace('identity access', 'identity and access')


FILTER = (ROOT / 'filter.js').read_text(encoding='utf-8')
FILTER_HASH = b64encode(sha256(FILTER.encode()).digest()).decode()


def strip(base):
    faces = ''.join(portrait(name) for name, _, _ in TEAM.values())
    return (f'<a href="{base}/gabriel/activity"><strong>Live specialist activity</strong>'
            f'<span class="guardian-line">{faces}</span></a>')


def case_tools(base,role):
    investigate = [('environment','Browser and environment'),('agents','Specialist team'),
                   ('coordinator','Local investigation plan'),('attack-reviews','Attack pattern review'),
                   ('situation','Situation picture'),('triggers','Self-starting triggers'),
                   ('injection','Injection warnings')]
    review = [('specialists','Specialist assessments'),('search-drafts','Search drafts'),
              ('detection-proposals','Detection change proposals'),('responses','Response proposals')]
    reports = [('relationships','Explore provenance'),('memory','Memory review'),
               ('sanitized-report','Download sanitized case report')]
    if role!='viewer':
        investigate.append(('compare-evidence','Compare evidence across cases'))
        review.insert(0,('triage','Review case triage'))
        reports.extend([('report-history','Report generation history'),
                        ('report','Download detailed metadata (includes labels)')])
    if role in {'owner','admin'}:
        reports.append(('governance','Review case data governance'))
    html='<nav class="case-index" aria-label="Jump to case records"><a href="#investigate">Investigate</a><a href="#respond">Respond</a><a href="#reports">Reports</a><a href="#questions">Questions</a><a href="#records">Evidence</a><a href="#timeline">Timeline</a><a href="#management">Assignment &amp; closure</a></nav>'
    html+='<div class="case-tools">'
    for key_id,heading,items in [('investigate','Investigate',investigate),('respond','Review and respond',review),('reports','Reports and evidence',reports)]:
        html+=f'<nav id="{key_id}" aria-label="{heading}"><h2>{heading}</h2>'
        html+=''.join(f'<a href="{base}/{key}">{title}</a>' for key,title in items)
        html+='</nav>'
    return html+'</div>'


def deck(sources, base):
    cards = []
    for source in sources['sources'][:8]:
        name = escape(source['browser'].title())
        ref = escape(str(source['id'])[:8])
        health = escape(source['health'].replace('_',' '))
        count = int(source['captured_observations'])
        seen = desk.stamp(source['last_capture'], 'None')
        cards.append(f'<details class="guardian-source"><summary>{name} · {ref}<small>{health} · {count} saved</small></summary>'
                     f'<p>Latest capture<br>{seen}</p><p>Page visibility · {escape(source["page_visibility"])}</p></details>')
    text = ''.join(cards) or '<p>No browser sessions recorded for this case.</p>'
    return (f'<aside class="guardian-sources"><details open><summary>Handoff transcript</summary><ol id="guardian-transcript"></ol></details><b>Browser sessions</b>{text}'
            f'<a href="{base}/environment">Review all sources →</a>'
            '<small>Case snapshot · Up to eight recent sessions. A heartbeat alone cannot confirm page visibility.</small></aside>')


def room(base, records, states, sources, form, opened, pairing):
    state = states[0] if states else {}
    record = records[0] if records else {}
    run = escape(str(state.get('id', '')))
    stage = escape(state.get('state', 'No run selected'))
    summary = escape(record.get('question') or ('Saved investigation' if run else 'Select a specialist to inspect their role.'))
    agents = []
    selector = '<option value="">Gabriel · Supervisor</option>'
    for role,(name,short,question) in TEAM.items():
        status = escape(state.get('specialists',{}).get(role, 'No recorded assignment'))
        selector += f'<option value="{role}">{name} · {label(role)}</option>'
        agents.append(f'<button type="button" class="guardian" data-role="{role}" data-state="{status}" '
                      f'data-prompt="{escape(question)}" aria-label="{name} · {label(role)} · {status}" aria-pressed="false">'
                      f'{portrait(name)}<span>{short}</span></button>')
    links = ''.join(f'<a data-answer="{escape(answer["role"])}" href="{base}/evidence/{escape(str(answer["evidence_id"]))}">'
                    f'{escape(label(answer["role"]))} · Round {int(answer["round"])} ↗</a>'
                    for answer in record.get('specialist_answers',[]))
    report = state.get('report_evidence_id')
    report_link = f'href="{base}/evidence/{escape(str(report))}"' if report else 'hidden'
    evidence = f'<a href="{base}/evidence/{escape(str(record["input_evidence_id"]))}">Review run input →</a>' if run else ''
    connect = f'<a href="{base}/connect-tab">Connect a tab</a>' if pairing and opened else ''
    fields = ('<input type="hidden" name="operation" value="draft">'
              f'<label>Ask Gabriel about<select name="focus_role" id="guardian-role">{selector}</select></label>'
              '<label>Question<textarea name="question" maxlength="900" rows="4" required placeholder="What should I check next?"></textarea></label>'
              '<button type="button" id="guardian-suggest" class="guardian-secondary" hidden>Suggest a question</button>'
              '<button type="button" id="guardian-mic" class="guardian-secondary" hidden>Dictate</button>'
              '<small id="guardian-note" role="status">Review scope and sharing before dispatch. Gabriel decides which specialists to assign.</small>')
    composer = form(base+'/gabriel','Review in chat →',fields) if opened else '<p>Case closed · Read only</p>'
    return (ART + f'<div id="guardian-room" data-run-id="{run}">'
            f'<div class="guardian-toolbar"><b>Case activity · 13 specialists</b>{connect}'
            f'<a href="{base}/agents">Team readiness</a><a href="#run-history">Run history ↓</a></div>'
            '<div class="guardian-audio"><button type="button" id="guardian-listen" aria-pressed="false">Listen to handoffs</button>'
            '<button type="button" class="guardian-secondary" id="guardian-preview">Preview voice</button>'
            '<small id="guardian-speech" role="status">Select a portrait to preview its recorded voice. Live updates announce new assignments.</small>'
            +voice_pack()+
            '</div>'
            '<div class="guardian-layout">' +deck(sources,base)+
            '<div class="guardian-center">'
            f'<div class="guardian-caption"><small id="guardian-stage">Supervisor · {stage}</small>'
            f'<b id="guardian-current" aria-live="polite">{summary}</b><div id="guardian-answers">{links}</div>'
            f'<a id="guardian-report" {report_link}>Review saved report ↗</a></div>'
            '<div class="guardian-map">'
            '<svg class="guardian-rays" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"></svg>'
            +''.join(agents)+'<button type="button" class="guardian lead" data-role="" aria-label="Gabriel · Supervisor" '
            'data-prompt="Summarize the evidence, contradictions and remaining visibility gaps." aria-pressed="true">'
            +portrait('Gabriel')+'<span>Gabriel</span></button></div></div>'
            f'<aside class="guardian-chat"><b>Analyst chat</b>{composer}{evidence}'
            f'<a href="{base}/gabriel">Full conversation →</a></aside></div></div>')


def team_label(role):
    name=TEAM[role][0]
    return (f'<div class="guardian-id">{portrait(name)}<span>{name}'
            f'<small>{escape(role.replace("_"," "))}</small></span></div>')


def navigation(path,role,free):
    work=[('/cases','Cases')]
    if role!='viewer':
        work.extend([('/cases/new','New case'),('/reviews','Review inbox'),('/operations','Operations')])
    work.append(('/sources','Browser health'))
    work.append(('/knowledge','Knowledge'))
    settings=[]
    if role!='viewer':
        settings.append(('/personal-providers','My AI key'))
        if free and role=='owner':
            settings.append(('/personal-providers/free','Free AI Only'))
    settings.append(('/spending','AI spending'))
    if role!='viewer':
        settings.append(('/mcp','MCP connections'))
    admin=[]
    if role in {'owner','admin'}:
        admin.extend([('/members','Team members'),('/providers','Organization AI keys'),
                      ('/data-governance','Data governance')])
    if role!='viewer':
        admin.append(('/audit','Audit'))
    parent={'/escalations':'/reviews','/console-compatibility':'/sources',
            '/environment':'/operations','/hunt-playbooks':'/operations'}
    active=parent.get('/'+path.split('/')[1] if path.startswith('/') else '',
                      max((k for k,_ in work+settings+admin if path==k or path.startswith(k+'/')),key=len,default=''))
    html='<nav aria-label="Main navigation">'
    for heading,items in [('Investigate',work),('Connections and AI',settings),('Organization',admin)]:
        if items:
            html+='<span class="nav-label">'+heading+'</span>'
            for key,label_text in items:
                current=' aria-current="page"' if key==active else ''
                html+=f'<a href="{key}"{current}>{label_text}</a>'
    return html+'</nav>'


def trail(path):
    import re
    case=re.fullmatch(r'(/cases/[a-f0-9-]{36})(/.*)?',path)
    if not case:
        return ''
    links='<a href="/cases">Cases</a>'
    if case[2]:
        links+=f' <span aria-hidden="true">/</span> <a href="{case[1]}">Case overview</a>'
        links+=f'<a href="{case[1]}#records">Evidence</a><a href="{case[1]}#timeline">Timeline</a><a href="{case[1]}#respond">Response</a><a href="{case[1]}#reports">Reports</a>'
    return '<nav class="case-trail" aria-label="Case navigation">'+links+'</nav>'


def introduction(path):
    return {
        'agents':'Check model readiness and expand a specialist’s tools to inspect their scope.',
        'coordinator':'Plan local checks and review which steps have finished.',
        'environment':'Check which systems are visible and where evidence is missing.',
        'triage':'Record priority, exposure and confidence against a piece of evidence.',
        'evidence-inventory':'Filter case records and open an item to inspect its custody history.',
        'responses':'Review proposed actions and their supporting evidence before approval.',
        'report-history':'Check when reports were generated and who requested them.',
        'detection-proposals':'Draft a detection change for review. This page cannot deploy rules.',
        'search-drafts':'Prepare a search for review. Queries stay local.',
        'attack-reviews':'Check pattern assessments against their source records.',
        'compare-evidence':'Check whether two stored records have identical contents.',
        'governance':'Review retention, exports and access to case evidence.',
    }.get(path.rsplit('/',1)[-1],'')


def tool_list(tools):
    return (f'<details class="agent-tools"><summary>{len(tools)} local tools</summary><ul>'+
            ''.join('<li>'+escape(item.replace('_',' '))+'</li>' for item in tools)+'</ul></details>')


def voice_pack():
    import json
    captions=json.loads((ROOT/'voices/captions.json').read_text(encoding='utf-8'))
    clips=[]
    for key in ('supervisor',*TEAM,'report'):
        name=TEAM[key][0] if key in TEAM else 'Gabriel'
        caption=escape(name+' · '+captions[key])
        data=b64encode((ROOT/'voices'/(key+'.mp3')).read_bytes()).decode('ascii')
        clips.append(f'<audio hidden preload="none" data-voice="{key}" data-caption="{caption}" src="data:audio/mpeg;base64,{data}"></audio>')
    return ''.join(clips)
