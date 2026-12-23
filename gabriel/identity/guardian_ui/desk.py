"""Read-only summaries for the investigation desk."""
from datetime import datetime, timezone
from html import escape


def stamp(value, missing='Never recorded'):
    if not value:
        return missing
    raw = escape(str(value))
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if dt.tzinfo is None:
            return raw
        label = dt.astimezone(timezone.utc).strftime('%d %b %Y, %H:%M UTC')
    except (ValueError, OverflowError):
        return raw
    return f'<time datetime="{raw}" title="{raw}">{label}</time>'


def priority(row):
    value = row['priority'] or 'Untriaged'
    return f'<b data-priority="{escape(value)}">{escape(value.title())}</b>'


def queue(rows, cases, table):
    lookup = {item['id']: item for item in cases}
    lines = []
    for row in rows:
        key = str(row['id'])
        item = lookup.get(key)
        line = [f'<a href="/cases/{escape(key)}">{escape(row["title"])}</a>', escape(row['state'].title())]
        if cases:
            line.extend([priority(item), escape(item['owner']), stamp(item['tracked_at'])] if item else ['—'] * 3)
        line.append(stamp(row['created_at']))
        lines.append(line)
    columns = ['Case', 'State'] + (['Priority', 'Assigned to', 'Last tracked change'] if cases else []) + ['Created']
    return ('<div id="case-queue"><div class="queue-controls" hidden>'
            '<label>Find a case<input type="search" placeholder="Search this list" autocomplete="off"></label>'
            '<label>State<select><option value="">All states</option><option>Open</option><option>Closed</option></select></label>'
            '<output aria-live="polite"></output></div>' + table(columns, lines) +
            ('<small>Tracked changes include creation, assignment, runs, captures and triage. '
             'Dashes indicate cases outside the open operations list.</small>' if cases else '') + '</div>')


def overview(snapshot, item):
    case = snapshot['case']
    records = snapshot['evidence']
    ready = [r for r in records if r['state']=='ready' and r['storage_state']=='active']
    base = '/cases/' + escape(str(case['id']))
    facts = [('Case', escape(case['state'].title()))]
    if item:
        facts.extend([('Priority', priority(item)), ('Assigned to', escape(item['owner'])),
                      ('Gabriel', escape(item['run_state'])),
                      ('Last capture', stamp(item['last_capture'], 'None recorded'))])
    facts.append(('Evidence', f'{len(ready)} ready of {len(records)}'))
    if case['state'] != 'open' or not item:
        action = ('#timeline', 'Review the case timeline')
    elif item['run_state'].startswith('Needs review') or item['run_state'] in {'Queued','Planning','Delegating','Reporting'}:
        action = (base+'/gabriel/activity/run/'+escape(item['run_id']), 'Inspect the latest run')
    elif not ready:
        action = ('#records', 'Add evidence' if not records else 'Check evidence availability')
    elif not item['priority']:
        action = (base+'/triage', 'Set the case priority')
    elif item['run_id']:
        action = (base+'/gabriel/activity/run/'+escape(item['run_id']), 'Review the latest run')
    else:
        action = (base+'/gabriel', 'Check investigation readiness')
    note = ' · Performance test: learning disabled · Evaluation only' if case['purpose']=='performance_test' else ''
    return ('<section class="brief" aria-label="Case overview"><dl>' +
            ''.join(f'<div><dt>{k}</dt><dd>{v}</dd></div>' for k,v in facts) +
            '</dl><div class="brief-line"><small>Coverage: '+escape(snapshot['coverage'])+
            ' · Metadata assessment: '+escape(snapshot['assessment'].replace('_',' '))+note+'</small>'
            f'<a href="{action[0]}">{action[1]} →</a></div></section>')


def timeline(path, snapshot):
    labels = {r['id']: r['source_label'] for r in snapshot['evidence']}
    lines = []
    for row in snapshot['timeline']:
        key = row['evidence_id']
        source = ''
        if key in labels:
            source = f'<a href="{path}/evidence/{escape(key)}">{escape(labels[key])} · {escape(key[:8])}</a>'
        elif key:
            source = escape(key)
        lines.append('<li>'+stamp(row['time'])+'<div><b>'+escape(row['kind'].replace('_',' '))+
                     '</b><small data-time-basis="'+escape(row['time_basis'])+'">'+escape(row['time_basis'].replace('_',' '))+'</small></div>'+source+'</li>')
    return '<ol class="event-log">'+''.join(lines)+'</ol>' if lines else '<p>No events recorded yet.</p>'
