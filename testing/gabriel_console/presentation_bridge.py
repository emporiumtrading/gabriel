"""Generated lab evidence to all thirteen existing local rule kernels; no model or action dispatch."""
from hashlib import sha256
import sys
import html
import json
import re
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from gabriel.identity.specialist_analysis import analyze, validate_document
from gabriel.identity.attack_patterns import investigate
from gabriel.identity.browser_specialists import project
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.console_orientation import orient
from gabriel.identity.source_events import AUTH_ADAPTER, normalize_auth_failure, project_attack_pattern_document


def native_source(root, raw, browser):
    from gabriel.identity.wazuh_events import normalize, VERSION as NORMALIZER_VERSION
    reconciliation=json.loads((root/'native-reconciliation.json').read_text())
    assert reconciliation['status']=='PASS' and reconciliation['native_event_identity_verified']
    assert reconciliation['browser_sha256']==sha256(raw).hexdigest()
    check=browser['replay_event_query'];events=check['native_details']
    assert reconciliation['observed_event_count']==12 and reconciliation['emitted_record_coverage_verified']
    assert set(reconciliation['event_ids'])=={event['event_id'] for event in events}
    assert browser['status']=='PASS' and check['empty_control_verified'] and check['marker_filtered_rows_rendered']
    def uid(key): return str(uuid5(NAMESPACE_URL,check['marker']+'/'+key))
    eid=uid('browser-evidence');digest=sha256(raw).hexdigest();typed=[];normalization=[]
    for event in events:
        actor=re.search(r'Failed password for invalid user (gabriel-lab-[a-f0-9]{12}) from (192\.0\.2\.10) port ([0-9]{5}) ssh2$',event['full_log'])
        assert actor and actor[1]==check['marker'] and event['rule_id'] in {'5710','5712'}
        row,manifest=normalize(event,uid('manager'),eid,digest)
        typed.append(row);normalization.append(manifest)
    when=max(row['event_time'] for row in typed)
    security=dict(version='security-events-v1',case_id=uid('case'),as_of=when,
        missing_sources=['process','network','file','kernel','boot'],events=typed)
    return security, normalization, NORMALIZER_VERSION, uid('observation')


def generic_source(raw, browser):
    assert browser['fixture']=='generated-auth-table-v1' and browser['status']=='PASS'
    digest=sha256(raw).hexdigest()
    def uid(key): return str(uuid5(NAMESPACE_URL,digest+'/'+key))
    context=dict(case_id=uid('case'),source_id=uid('source'),evidence_id=uid('browser-evidence'),
                 evidence_digest=digest,observed_at='2026-10-24T12:01:00Z')
    review=orient(browser['snapshot'],case_id=context['case_id'],evidence_id=context['evidence_id'],
                  evidence_digest=digest,source_url='https://lab.example.invalid/overview')
    assert review['reported_page_candidates']==['event_view'] and review['console_vendor']=='unknown'
    assert review['read_only_candidates']==['https://lab.example.invalid/events']
    assert not review['navigation_granted'] and not review['external_actions_authorized']
    rows=[normalize_auth_failure(row,**context) for row in browser['rows']]
    security=project_attack_pattern_document(rows,as_of=context['observed_at'],
        missing_sources=['process','network','file','kernel','boot'])
    return security, [review], AUTH_ADAPTER, uid('observation')


def main():
    root=Path('/output')
    raw=(root/'browser.json').read_bytes();browser=json.loads(raw)
    assert sys.argv[1:] in ([],['--generic'])
    generic=sys.argv[1:]==['--generic']
    security,normalization,version,observation=(generic_source(raw,browser) if generic
        else native_source(root,raw,browser))
    typed=security['events']
    digest=sha256(raw).hexdigest()
    eid=typed[0]['evidence_id']
    assert all(row['evidence_id']==eid and row['evidence_digest']==digest for row in typed)
    attack=investigate(security,security['case_id'])
    assert len(typed)==12 and attack['unique_event_count']==12
    assert [r['family'] for r in attack['findings']]==['brute_force']
    assert attack['findings'][0]['observed_event_count']==12
    # Duplicating a captured record must never supply the tenth distinct event.
    negative=dict(security,events=typed[:9]+[typed[0]]*3)
    assert not investigate(negative,security['case_id'])['findings']
    document,_=project(security,observation)
    validate_document(document,document['case_id'])
    results={role:analyze(role,document,'evidence/'+eid) for role in ROLES}
    assert len(results)==13 and all(r['confidence']=='unqualified' and not r['external_actions_authorized'] for r in results.values())
    report=dict(version='generated-console-specialist-demo-v1',production_ready=False,model_enabled=False,
        source_browser_sha256=digest,observed_event_count=12,synthetic_replay=True,attack_review=attack,security_events=security,
        duplicate_inflation_control_verified=True,
        database_persisted=False,gabriel_scoped_browser_capture=False,native_event_reconciled=not generic,
        normalizer_scope='generated de-identified authentication failures' if generic else 'bounded native Wazuh SSH invalid-user format; entity assertions remain unverified',
        normalizer_version=version,normalization=normalization,facts=document,specialists=results)
    (root/'specialist-demo.json').write_text(json.dumps(report,sort_keys=True)+'\n')
    def label(value): return html.escape(value.replace('_',' ').capitalize())
    rows=''.join('<tr><td>'+html.escape(role.replace('_',' ').title())+'</td><td>'+label(r['incident_assessment'])+'</td><td>'+label(r['urgency'])+'</td></tr>' for role,r in results.items())
    intro=('Generated browser table' if generic else 'Real Wazuh browser event')
    replay=('Offline authentication fixture' if generic else 'Synthetic SSH log replay')
    page='<!doctype html><meta charset="utf-8"><title>Gabriel verified lab demonstration</title><style>body{font:18px system-ui;max-width:1100px;margin:48px auto;padding:24px;background:#111827;color:#e5e7eb}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #374151}aside{padding:20px;background:#273449;border-radius:12px}h1{color:#67e8f9}</style><h1>Gabriel: defensive investigation lab</h1><p>'+intro+' → typed evidence → thirteen local specialist reviews.</p><aside>Engineering demonstration. '+replay+'. Local rules; AI models are disabled and quality remains unqualified. Twelve observed authentication failures; other telemetry remains incomplete. No autonomous response or production-readiness claim.</aside><h2>Specialist results</h2><table><tr><th>Specialist</th><th>Assessment</th><th>Urgency</th></tr>'+rows+'</table><p>Security effectiveness: unassessed. Compliance coverage: unassessed.</p><p>Browser evidence SHA-256: <code>'+digest+'</code></p><p>These results are generated in an isolated test container. Database persistence and Gabriel’s scoped browser integration remain separate acceptance gates.</p>'
    if generic:
        page+='<h2>Observed event</h2><p>Twelve rendered rows matched the generated authentication table. No source authentication or live monitoring was tested.</p><h2>Specialist findings and follow-up</h2>'
    else:
        events=browser['replay_event_query']['native_details']
        when=security['as_of']
        page+='<h2>Observed event</h2><p>Native event IDs: <code>'+html.escape(', '.join(row['event_id'] for row in events))+'</code>. Rule: '+html.escape(', '.join(sorted({row['rule_id'] for row in events})))+'. Source time: '+html.escape(when)+'.</p><p>The browser-visible event exactly matched the generated Wazuh manager alert projection. All twelve synthetic authentication failures were normalized. The existing local rule flagged a repeated-failure candidate for analyst review, with benign alternatives retained. This does not establish a live brute-force attack, compromise, attacker absence, or source authenticity.</p><h2>Specialist findings and follow-up</h2>'
    for role,result in results.items():
        page+='<details><summary>'+html.escape(role.replace('_',' ').title())+' — '+label(result['incident_assessment'])+'</summary><h3>Reported observations</h3><ul>'
        page+=''.join('<li>'+html.escape(item['statement'])+'</li>' for item in result['observations'])+'</ul><h3>Suggested review steps</h3><ul>'
        page+=''.join('<li>'+label(item)+'</li>' for item in result['next_steps'])+'</ul><p>Attack status: unknown. Confidence: unqualified. These suggestions do not authorize external actions.</p></details>'
    page+='<h2>Repeated-failure candidate</h2><p>Twelve distinct '+('generated' if generic else 'native')+' events matched the local threshold of ten failures within five minutes. Status: suspected, requires review. '+html.escape(attack['findings'][0]['alternative'])+'</p><p>A separate nine-event control with duplicate copies remained below threshold.</p>'
    walkthrough=('Review the generated offline table and the rejected links.' if generic else
        'Explain the generated SSH log replay in a real Wazuh container.</li><li>Show the positive event search and the separate empty-search control.')
    page+='<h2>Presentation walkthrough</h2><ol><li>'+walkthrough+'</li><li>Show how the event becomes source-linked typed facts.</li><li>Expand a specialist review and an abstention; explain the missing evidence.</li><li>Use the persistence section only when it reports a successful database restart check.</li></ol><h2>Remaining release gates</h2><p>Qualified AI models and customer-key inference; scoped production browser adapters; labeled attack effectiveness and compliance acceptance; operational release hardening and user acceptance remain open.</p>'
    (root/'presentation.html').write_text(page)
    print('PASS: generated browser evidence reviewed by thirteen local specialist kernels; production and AI qualification remain open')


if __name__=='__main__': main()
