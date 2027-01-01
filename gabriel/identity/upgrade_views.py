"""Workbench views for the upgrade capabilities. Presentation only."""
from html import escape

from gabriel.identity.analyst_views import source_health
from gabriel.identity.attack_mapper import map_techniques
from gabriel.identity.cases import iso
from gabriel.identity.d3fend_mapper import recommend
from gabriel.identity.knowledge_base import readiness
from gabriel.identity.qualification_harness import run as qualify
from gabriel.identity.service import connection, identifier
from gabriel.identity.situation_picture import build
from gabriel.identity.trigger_engine import empty_snapshot


def knowledge_page():
    ready = readiness()
    mapped = map_techniques('Generated review cites T1490.')
    recs = recommend(['T1490'])
    rows = ''.join(
        '<tr><td>' + escape(item['id']) + '</td><td>' + escape(item['name']) + '</td><td>'
        + escape(', '.join(item['tactics'])) + '</td></tr>'
        for item in mapped['matches'])
    defenses = ''.join(
        '<li><strong>' + escape(item['id'] + ' · ' + item['name']) + '</strong> · recommendation only</li>'
        for item in recs['recommendations'][:8])
    return (
        '<p class="notice" role="status">Pinned knowledge is offline. A technique label is a vocabulary match, not proof.</p>'
        '<dl class="brief"><div><dt>ATT&amp;CK</dt><dd>' + escape(str(ready['attack_version'])) + '</dd></div>'
        '<div><dt>D3FEND</dt><dd>' + escape(str(ready['d3fend_version'])) + '</dd></div>'
        '<div><dt>OCSF metadata</dt><dd>' + escape(str(ready['ocsf_version'])) + '</dd></div>'
        '<div><dt>Sigma rules</dt><dd>' + escape(str(ready['sigma_rules'])) + '</dd></div></dl>'
        '<h2>Vocabulary matches</h2><div class="table-scroll"><table><thead><tr><th>Technique</th><th>Name</th><th>Tactics</th></tr></thead><tbody>'
        + (rows or '<tr><td colspan="3">No vocabulary match in this generated example.</td></tr>')
        + '</tbody></table></div><h2>D3FEND recommendations</h2><ul>' + (defenses or '<li>No recommendation for this example.</li>')
        + '</ul><p>Gabriel does not deploy detections or controls from this page.</p>'
    )


def load_situation_records(service, token, case_id):
    records = []
    seen_evidence = set()
    gaps = []
    with connection(service._dsn) as conn:
        principal = service._human(conn, token)
        case = service._case(conn, principal, identifier(case_id))
        observations = conn.execute(
            '''SELECT o.id, o.lease_id, o.observed_at, o.state, o.evidence_id,
                      e.state AS evidence_state, p.state AS disposition
               FROM gabriel_identity.browser_observations o
               JOIN gabriel_identity.browser_leases l
                 ON (l.organization_id, l.id) = (o.organization_id, o.lease_id)
               LEFT JOIN gabriel_identity.evidence_objects e
                 ON (e.organization_id, e.id) = (o.organization_id, o.evidence_id)
               LEFT JOIN gabriel_identity.purge_attempts p
                 ON (p.organization_id, p.evidence_id) = (e.organization_id, e.id)
                AND p.state IN ('prepared','completed')
               WHERE l.organization_id=%s AND l.case_id=%s
               ORDER BY o.observed_at DESC, o.id DESC LIMIT 65''',
            (principal.organization_id, case['id'])).fetchall()
        evidence = conn.execute(
            '''SELECT e.id, e.source_label, e.observed_at, e.state, p.state AS disposition
               FROM gabriel_identity.evidence_objects e
               LEFT JOIN gabriel_identity.purge_attempts p
                 ON (p.organization_id, p.evidence_id) = (e.organization_id, e.id)
                AND p.state IN ('prepared','completed')
               WHERE e.organization_id=%s AND e.case_id=%s
               ORDER BY e.observed_at DESC, e.id DESC LIMIT 65''',
            (principal.organization_id, case['id'])).fetchall()
        current_leases = conn.execute(
            '''SELECT id, state, created_at, expires_at<=clock_timestamp() AS expired
               FROM (
                 SELECT DISTINCT ON (installation_id, tab_id)
                        id, state, expires_at, created_at
                   FROM gabriel_identity.browser_leases
                  WHERE organization_id=%s AND case_id=%s
                  ORDER BY installation_id, tab_id, created_at DESC, id DESC
               ) current
               ORDER BY created_at DESC, id DESC LIMIT 33''',
            (principal.organization_id, case['id'])).fetchall()
    current_ids = {str(row['id']) for row in current_leases}
    gap_leases = [row for row in current_leases if row['state'] == 'disconnected' or row['expired']]
    partial = len(observations) > 64 or len(evidence) > 64 or len(current_leases) > 32
    observations = observations[:64]
    evidence = evidence[:64]
    health = source_health(service, token, case_id)
    partial = partial or health['truncated']
    seen_gaps = set()
    for source in health['sources']:
        if source['id'] not in current_ids:
            continue
        if source['health'] in {'coverage_gap', 'disconnected', 'authority_unavailable'}:
            seen_gaps.add(source['id'])
            gaps.append(dict(
                kind='coverage_gap', case_id=str(case['id']), record_id=source['id'],
                tab_id=source['id'], observed_at=source.get('sampled_at'),
                summary='Browser source health is ' + source['health'].replace('_', ' ')))
    for lease in gap_leases[:32]:
        lease_id = str(lease['id'])
        if lease_id in seen_gaps:
            continue
        seen_gaps.add(lease_id)
        gaps.append(dict(
            kind='coverage_gap', case_id=str(case['id']), record_id=lease_id,
            tab_id=lease_id, observed_at=None,
            summary='Browser source health is disconnected' if lease['state'] == 'disconnected'
            else 'Browser source health is coverage gap'))
    room = max(0, 128 - len(gaps))
    for row in observations:
        if len(records) >= room:
            partial = True
            break
        evidence_id = str(row['evidence_id']) if row['evidence_id'] else None
        summary = 'Browser observation ' + row['state']
        if evidence_id:
            seen_evidence.add(evidence_id)
            if row['disposition'] == 'completed':
                summary += ' · evidence purged'
            elif row['disposition'] == 'prepared':
                summary += ' · evidence disposition pending'
            elif row['evidence_state'] and row['evidence_state'] != 'ready':
                summary += ' · evidence ' + row['evidence_state']
            elif row['evidence_state'] is None:
                summary += ' · evidence unavailable'
        records.append(dict(
            kind='observation', case_id=str(case['id']), record_id=str(row['id']),
            tab_id=str(row['lease_id']), observed_at=iso(row['observed_at']),
            summary=summary))
    for row in evidence:
        if len(records) >= room:
            partial = True
            break
        evidence_id = str(row['id'])
        if evidence_id in seen_evidence:
            continue
        if row['disposition'] == 'completed':
            summary = row['source_label'] + ' · evidence purged'
        elif row['disposition'] == 'prepared':
            summary = row['source_label'] + ' · evidence disposition pending'
        elif row['state'] != 'ready':
            summary = row['source_label'] + ' · evidence ' + row['state']
        else:
            summary = row['source_label']
        records.append(dict(
            kind='observation', case_id=str(case['id']), record_id=evidence_id,
            tab_id=None, observed_at=iso(row['observed_at']),
            summary=summary))
    if len(gaps) > 128:
        partial = True
        gaps = gaps[:128]
    return dict(records=gaps + records, partial=partial)


def situation_page(case_id, records=None, partial=False):
    picture = build(case_id, records or [])
    rows = ''.join(
        '<tr><td>' + escape(node['kind'].replace('_', ' ')) + '</td><td>'
        + escape(node.get('tab_id') or 'unbound') + '</td><td>'
        + escape(node['summary']) + '</td></tr>'
        for node in picture['nodes'])
    table = (
        '<div class="table-scroll"><table><thead><tr><th>Kind</th><th>Tab</th><th>Summary</th></tr></thead><tbody>'
        + rows + '</tbody></table></div>'
        if rows else '<p>No case observations or coverage gaps are recorded yet.</p>')
    return (
        '<p class="notice">This picture is rebuilt from this case\'s records. It is not a second source of truth, and hypotheses stay separate from observations.</p>'
        + ('<p class="notice" role="status">This picture is partial. Coverage gaps are kept, and the newest observations are shown first.</p>' if partial else '')
        + table
        + '<p>Contradictions: ' + escape(str(picture['contradiction_count']))
        + '. Hypotheses: ' + escape(str(picture['hypothesis_count'])) + '.</p>'
    )


def load_trigger_state(service, token, case_id):
    with connection(service._dsn) as conn:
        principal = service._human(conn, token)
        case = service._case(conn, principal, identifier(case_id))
        control = conn.execute(
            '''SELECT paused, stopped, budget_remaining FROM gabriel_identity.trigger_controls
               WHERE organization_id=%s AND case_id=%s''',
            (principal.organization_id, case['id'])).fetchone()
        starts = conn.execute(
            '''SELECT kind, reason, created_at FROM gabriel_identity.trigger_starts
               WHERE organization_id=%s AND case_id=%s
               ORDER BY created_at DESC, id DESC LIMIT 32''',
            (principal.organization_id, case['id'])).fetchall()
    if control is None:
        control = dict(paused=False, stopped=False, budget_remaining=empty_snapshot()['budget_remaining'])
    return control, [dict(kind=row['kind'], reason=row['reason'], created_at=iso(row['created_at'])) for row in starts]


def triggers_page(case_id, control=None, starts=None):
    control = control or dict(paused=False, stopped=False, budget_remaining=empty_snapshot()['budget_remaining'])
    starts = starts or []
    status = 'stopped' if control['stopped'] else 'paused' if control['paused'] else 'active'
    items = ''.join(
        '<li><strong>' + escape(start['kind'].replace('_', ' ')) + '</strong> · '
        + escape(start['reason']) + ' · read-only · ' + escape(start.get('created_at') or '') + '</li>'
        for start in starts)
    return (
        '<p class="notice">Self-starting means Gabriel may begin read-only analysis of observations it is already allowed to see. An approved capture can record a changed-capture start. Stop and Pause end automatic starts.</p>'
        '<p>Case control: ' + escape(status) + '. Budget remaining: '
        + escape(str(control['budget_remaining'])) + '.</p>'
        '<ol class="upgrade-list">' + (items or '<li>No automatic start is recorded for this case.</li>') + '</ol>'
        '<p>Page text cannot add triggers, URLs, tools or leases. Opening this page does not record a new start.</p>'
    )


def load_injection_findings(service, token, case_id):
    findings = []
    with connection(service._dsn) as conn:
        principal = service._human(conn, token)
        case = service._case(conn, principal, identifier(case_id))
        rows = conn.execute(
            '''SELECT o.id, o.evidence_id, o.injection_reviewed, o.injection_suspected, o.injection_signals
               FROM gabriel_identity.browser_observations o
               JOIN gabriel_identity.browser_leases l
                 ON (l.organization_id, l.id) = (o.organization_id, o.lease_id)
               WHERE l.organization_id=%s AND l.case_id=%s AND o.state='captured'
               ORDER BY o.injection_suspected DESC, o.observed_at DESC, o.id DESC LIMIT 65''',
            (principal.organization_id, case['id'])).fetchall()
    partial = len(rows) > 64
    for row in rows[:64]:
        reviewed = bool(row['injection_reviewed'])
        findings.append(dict(
            observation_id=str(row['id']),
            evidence_id=str(row['evidence_id']) if row['evidence_id'] else None,
            suspected=bool(row['injection_suspected']),
            signals=list(row['injection_signals'] or []),
            content_available=reviewed))
    return dict(findings=findings, partial=partial)


def injection_page(findings=None, partial=False):
    findings = findings or []
    rows = ''.join(
        '<tr><td>' + escape(item['observation_id']) + '</td><td>'
        + ('yes' if item['suspected'] else 'no' if item['content_available'] else 'review record unavailable')
        + '</td><td>' + escape(', '.join(signal.replace('_', ' ') for signal in item['signals']) or 'none')
        + '</td></tr>'
        for item in findings)
    table = (
        '<div class="table-scroll"><table><thead><tr><th>Observation</th><th>Suspected</th><th>Signals</th></tr></thead><tbody>'
        + rows + '</tbody></table></div>'
        if rows else '<p>No captured browser observations are recorded for this case.</p>')
    return (
        '<p class="notice" role="alert">Suspected instructions in this case\'s captured page text are flagged for review. They never grant tools, URLs or scope.</p>'
        '<p>This page uses the review recorded when the capture was stored. Opening it does not read capture content.</p>'
        + ('<p class="notice" role="status">This list is partial. Suspected captures are kept first when the case has more rows than this page shows.</p>' if partial else '')
        + table
        + '<p>The existing fail-closed secret filter remains the last check before storage.</p>'
    )


def qualification_page():
    report = qualify()
    return (
        '<p class="notice">Qualification uses generated local cases. Passing this page is not production admission.</p>'
        '<p>Harness: ' + escape(report['harness']) + '. Failures: '
        + escape(', '.join(report['failures']) or 'none') + '.</p>'
        '<p>Learned memory used: no. Datasets stay on this install.</p>'
    )
