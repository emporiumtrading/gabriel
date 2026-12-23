"""Presentation of existing case records. Never schedules work or grants access."""
from base64 import b64encode
from hashlib import sha256
from html import escape
from pathlib import Path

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


def strip(base):
    faces = ''.join(portrait(name) for name, _, _ in TEAM.values())
    return (ART + f'<a class="guardian-strip" href="{base}/gabriel/activity">'
            '<span><b>Gabriel &amp; the specialist team</b><small>Open the case activity room →</small></span>'
            f'<span class="guardian-line">{faces}</span></a>')


def deck(sources, base):
    cards = []
    for source in sources['sources'][:8]:
        name = escape(source['browser'].title())
        ref = escape(str(source['id'])[:8])
        health = escape(source['health'].replace('_',' '))
        count = int(source['captured_observations'])
        seen = escape(source['last_capture'] or 'None')
        cards.append(f'<details class="guardian-source"><summary>{name} · {ref}<small>{health} · {count} saved</small></summary>'
                     f'<p>Latest capture<br>{seen}</p><p>Page visibility · {escape(source["page_visibility"])}</p></details>')
    text = ''.join(cards) or '<p>No browser sessions recorded for this case.</p>'
    return (f'<aside class="guardian-sources"><b>Browser sessions</b>{text}'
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
            '<div class="guardian-layout">'+deck(sources,base)+
            '<div class="guardian-center"><div class="guardian-map">'
            '<svg class="guardian-rays" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"></svg>'
            +''.join(agents)+'<button type="button" class="guardian lead" data-role="" aria-label="Gabriel · Supervisor" '
            'data-prompt="Summarize the evidence, contradictions and remaining visibility gaps." aria-pressed="true">'
            +portrait('Gabriel')+'<span>Gabriel</span></button></div>'
            f'<div class="guardian-caption"><small id="guardian-stage">Supervisor · {stage}</small>'
            f'<b id="guardian-current" aria-live="polite">{summary}</b><div id="guardian-answers">{links}</div>'
            f'<a id="guardian-report" {report_link}>Review saved report ↗</a></div></div>'
            f'<aside class="guardian-chat"><b>Analyst chat</b>{composer}{evidence}'
            f'<a href="{base}/gabriel">Full conversation →</a></aside></div></div>')


def team_label(role):
    name=TEAM[role][0]
    return (f'<div class="guardian-id">{portrait(name)}<span>{name}'
            f'<small>{escape(role.replace("_"," "))}</small></span></div>')
