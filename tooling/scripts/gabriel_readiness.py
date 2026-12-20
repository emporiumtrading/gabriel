"""Build a self-contained, offline development review from a Git revision and optional test reports."""
import argparse
from collections import Counter
from html import escape
import json
from pathlib import Path

from gabriel_release_review import review


def read_tests(path):
    report = json.loads(path.read_text())
    if report['schema_version'] != 1 or report['strict'] is not True or not report['files']:
        raise ValueError('Expected a nonempty strict isolated-test report')
    totals = Counter()
    seen = set()
    for row in report['files']:
        name = row['path']
        if name in seen:
            raise ValueError('Duplicate test file')
        seen.add(name)
        counts = row['counts']
        keys = {'collected', 'passed', 'failed', 'skipped', 'errors'}
        if (set(counts) != keys or any(type(n) is not int or n < 0 for n in counts.values())
                or counts['collected'] != sum(counts[k] for k in keys - {'collected'})):
            raise ValueError('Inconsistent case counts')
        totals.update(counts)
        if report['status'] == 'PASS' and (row['exit_code'] != 0 or row['evidence_error']
                or not counts['passed'] or counts['passed'] != counts['collected']):
            raise ValueError('Unsupported pass claim')
    if dict(totals) != report['counts']:
        raise ValueError('Totals disagree with per-file results')
    return report


def render(audit, reports):
    esc = escape
    counts = audit['scope_counts']
    cards = ''.join(f'<div><b>{counts.get(key, 0)}</b> {key}</div>'
                    for key in ('Local', 'Limited', 'Deferred'))
    rows = []
    for code, item in sorted(audit['requirements'].items()):
        links = ' · '.join(f'<a href="https://github.com/emporiumtrading/gabriel/blob/'
            f'{audit["source_commit"]}/{esc(ref)}">{esc(Path(ref).name)}</a>' for ref in item['references'])
        rows.append(f'<tr data-scope="{esc(item["scope"])}"><td>{esc(code)}</td>'
                    f'<td><strong>{esc(item["workflow"])}</strong><small>{links}</small></td>'
                    f'<td>{esc(item["scope"])}</td><td>{esc(item["remaining_checks"])}</td></tr>')
    suites = []
    for name, report in reports:
        lines = ''.join(f'<li>{esc(row["path"])} · {row["counts"]["passed"]} / '
                        f'{row["counts"]["collected"]} passed</li>' for row in report['files'])
        totals = report['counts']
        suites.append(f'<details><summary>{esc(name)} · {esc(report["status"])} · '
                      f'{totals["passed"]} / {totals["collected"]} passed</summary><ul>{lines}</ul></details>')
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Gabriel development review</title>
<style>
body{font:16px/1.5 system-ui;background:#f1f5f7;color:#172f42;margin:0 auto;padding:4vw;max-width:1320px}
h1{font-size:clamp(28px,4vw,50px);letter-spacing:-.04em;margin:0}h2{margin-bottom:8px}
aside{display:flex;gap:12px;flex-wrap:wrap}aside div,details,table{background:white;border:1px solid #cfdae0;border-radius:8px}
aside div{flex:1;padding:16px}b{font-size:30px;display:block;color:#046155}
details{padding:14px;margin:8px 0;overflow-wrap:anywhere}summary{cursor:pointer;font-weight:600}
input,select{padding:10px;font:inherit;max-width:100%;border:1px solid #678;background:white;border-radius:6px}
table{border-collapse:collapse;width:100%;min-width:760px}th,td{text-align:left;vertical-align:top;padding:14px;border-bottom:1px solid #d9e3ea}
th{background:#16354a;color:white}small{display:block;margin-top:6px;overflow-wrap:anywhere}
a{color:#005f75}td:first-child{white-space:nowrap;font-weight:600}td:nth-child(2){width:32%}
tr[data-scope=Limited] td:nth-child(3){color:#904216}tr[data-scope=Deferred] td:nth-child(3){color:#8a2451}
:focus-visible{outline:3px solid #147dab;outline-offset:3px}section{overflow:auto}code{overflow-wrap:anywhere}
</style><main><h1>Gabriel development review</h1>
<p>Source <code>""" + esc(audit['source_commit']) + """</code></p>
<p>Local means implemented for the pilot. Limited means partial coverage. Deferred requires separate authorization.
These are overlapping requirement references. Production admission remains closed.</p>
<aside>""" + cards + """</aside><h2>Test evidence</h2>
<p>These reports are supplied separately. They do not attest a source revision or establish production approval.</p>
""" + (''.join(suites) or '<p>No test evidence supplied.</p>') + """
<h2>Requirements</h2><label>Search <input id="query" type="search"></label>
<label>Scope <select id="scope"><option>All</option><option>Local</option><option>Limited</option><option>Deferred</option></select></label>
<p role="status" id="count"></p><section tabindex="0" aria-label="Requirement list">
<table><thead><tr><th>ID</th><th>Workflow and source</th><th>Scope</th><th>Coverage and limits</th></tr></thead>
<tbody>""" + ''.join(rows) + """</tbody></table></section></main>
<script>
const query=document.querySelector('#query'),scope=document.querySelector('#scope');
function filterRows(){
  let n=0;
  for(const row of document.querySelectorAll('tbody tr')){
    row.hidden=(scope.value!=='All' && scope.value!==row.dataset.scope) ||
      !row.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
    if(!row.hidden)n++;
  }
  document.querySelector('#count').textContent=n+' matching requirements';
}
query.addEventListener('input',filterRows);scope.addEventListener('change',filterRows);filterRows();
</script></html>"""


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--report', type=Path, action='append', default=[])
    args = parser.parse_args()
    audit = review(Path(__file__).resolve().parents[2], args.ref)
    evidence = [(p.name, read_tests(p)) for p in args.report]
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(render(audit, evidence))
