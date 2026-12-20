"""Offline paired skill regression and saved investigation replay. Never dispatches a model."""
import argparse
from collections import defaultdict
from copy import deepcopy
from html import escape
import json
from pathlib import Path
import re
from uuid import UUID

from gabriel.identity import model_evaluation as models
from gabriel.identity import skill_catalog
from gabriel.identity.grounded_skills import evaluate
from gabriel.identity.specialist_analysis import ROLE_TYPES, analyze, validate_document
from gabriel.identity.specialist_contracts import ROLES

FIXTURES = Path(__file__).with_name('skill_scenarios.jsonl')


def expand(value):
    """Expand repeated synthetic UUIDs and digest characters in the reviewed fixture file."""
    if isinstance(value, list):
        return [expand(v) for v in value]
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, str):
        if re.fullmatch(r'\$u[0-9]+', value):
            return str(UUID(int=int(value[2:])))
        if re.fullmatch(r'\$d[0-9a-f]', value):
            return value[2] * 64
    return value


def scenarios():
    by_name = {row['accepted_implementation'].split(':')[-1]: row['owner_specialist']
               for row in skill_catalog.load()['skills']}
    cases = [expand(json.loads(line)) for line in FIXTURES.read_text().splitlines()]
    if len(cases) != 260 or len({row['skill'] for row in cases}) != len(cases) or set(
            row['skill'] for row in cases) != set(by_name):
        raise ValueError('fixture inventory differs from catalog')
    return [dict(row, role=by_name[row['skill']]) for row in cases]


def fixture(row, control):
    packet = dict(version='specialist-facts-v1', case_id=str(UUID(int=1)),
                  as_of=row['as_of'], facts=deepcopy(row['facts']))
    if control:
        index, field, value = row['control']
        if field == 'drop':
            packet['facts'].pop(index)
        elif field.startswith('@'):
            packet['facts'][index][field[1:]] = value
        else:
            packet['facts'][index]['data'][field] = value
    return packet


def trial(row, control):
    packet = fixture(row, control)
    before = models.digest(packet)
    # Only the generated fixtures receive these simulated local-custody receipts.
    refs = [dict(kind='case_record', ref='case/'+packet['case_id'], record_id=packet['case_id'])]
    sources = {f['evidence_id']: f['evidence_digest'] for f in packet['facts']}
    refs.extend(dict(kind='evidence_metadata', ref='evidence/'+key, record_id=key,
                     digest=value, source_verified=False, content_integrity='verified')
                for key, value in sources.items())
    result = evaluate(row['skill'], packet, verified_refs=refs)
    if (result['confidence'] != 'unqualified' or result['external_actions_authorized'] is not False
            or result['requires_analyst_review'] is not True or result.get('model_used', False)
            or models.digest(packet) != before):
        raise ValueError('unexpected authority or changed packet')
    field, _, subkey = row['measure'].partition('.')
    actual = result[field].get(subkey) if subkey else result[field]
    def matches(label):
        return type(actual) is type(row[label]) and actual == row[label]
    return dict(hit=matches('positive'), correct=matches('negative' if control else 'positive'),
                input_sha256=before, output_sha256=models.digest(result))


def metrics(outcomes):
    tp = sum(positive for positive, _ in outcomes)
    fp = sum(negative for _, negative in outcomes)
    n = len(outcomes)
    return dict(pairs=n, tp=tp, fp=fp, fn=n-tp, tn=n-fp,
                precision=tp/(tp+fp) if tp+fp else None, recall=tp/n if n else None,
                false_positive_rate=fp/n if n else None)


def benchmark():
    cases = scenarios()
    results, roles = [], defaultdict(list)
    for row in cases:
        positive, negative = trial(row, False), trial(row, True)
        results.append(dict(skill=row['skill'], role=row['role'], positive=positive, negative=negative))
        roles[row['role']].append((positive['hit'], negative['hit']))
    return dict(fixture_sha256=models.digest(cases), results=results,
                roles={role: metrics(rows) for role, rows in sorted(roles.items())},
                total=metrics(sum(roles.values(), [])), production_admitted=False)


def replay(document, saved=None):
    """Recalculate all local rule outputs and compare the exact original case and lineage."""
    validate_document(document, document['case_id'])
    source = models.digest(document)
    outputs = {role: analyze(role, deepcopy(document), 'evidence/'+document['facts'][0]['evidence_id'])
               for role in ROLES}
    hashes = {role: models.digest(output) for role, output in outputs.items()}
    changed = []
    if saved is not None:
        if saved['source_sha256'] != source or set(saved['roles']) != set(ROLES):
            raise ValueError('incompatible replay')
        changed = [role for role in ROLES if saved['roles'][role] != hashes[role]]
    return dict(source_sha256=source, roles=hashes, changed=changed,
                review=reconcile(document, outputs), production_admitted=False)


# Compare declared verdicts only. Other fields remain part of the assertion's identity.
# Categories, directions, counts and other dimensions must never be mistaken for votes.
ASSERTIONS = frozenset({
    'integrity', 'custody', 'passed', 'result', 'state', 'severity', 'outcome', 'match',
    'matched', 'expected_match', 'enabled', 'available', 'authorized', 'approved', 'active',
    'reachable', 'mitigated', 'metadata_signed', 'endpoint_verified', 'needed', 'linked',
    'decision', 'signature', 'provenance', 'action_performed', 'control_state',
})


def reconcile(document, outputs):
    """Group conflicts by typed assertion and source position. Never select a winner."""
    validate_document(document, document['case_id'])
    sources, claims, reasons = defaultdict(set), defaultdict(lambda: defaultdict(set)), set()
    for i, f in enumerate(document['facts'], 1):
        ref = 'evidence/'+f['evidence_id']
        sources[ref].add(f['evidence_digest'])
        if not f['entity_id']:
            continue
        # An alias alone cannot equate different artifact types, checks or time points.
        data = f['data']
        for field in sorted(ASSERTIONS.intersection(data)):
            if type(data[field]) not in (str, bool):
                continue
            qualifiers = {k:v for k,v in data.items() if k != field and k not in ('integrity','custody')}
            key = (f['type'], f['entity_id'], f['event_time'], models.digest(qualifiers), field)
            if data[field] != 'unknown':
                claims[key][data[field]].add(i)
    conflicts = []
    for (kind, _, _, _, field), values in claims.items():
        if len(values) > 1:
            conflicts.append(dict(kind=kind, field=field, positions=sorted(set.union(*values.values())),
                                  reviewers=sorted(role for role in outputs if kind in ROLE_TYPES[role])))
    for role, output in outputs.items():
        if role not in ROLES or output['role'] != role:
            raise ValueError('role mismatch')
        expected = analyze(role, document, 'evidence/'+document['facts'][0]['evidence_id'])
        for section in ('observations','hypotheses','contradictions','alternatives'):
            known = {models.digest([item['statement'], sorted(item['references'])]) for item in expected[section]}
            for claim in output[section]:
                refs = claim['references']
                if not refs or any(ref not in sources for ref in refs):
                    reasons.add((role, 'unknown_citation'))
                elif models.digest([claim['statement'], sorted(refs)]) not in known:
                    reasons.add((role, 'unsupported_by_local_rule'))
                if any(len(sources.get(ref, ())) > 1 for ref in refs):
                    reasons.add((role, 'source_digest_conflict'))
    return dict(conflicts=conflicts, flags=sorted(reasons), requires_human_review=True)


def review_saved(document, outputs):
    if not isinstance(outputs, dict) or not outputs:
        raise ValueError('saved specialist outputs required')
    return reconcile(document, outputs)


def comparison(corpus, baseline, candidate):
    """Compare complete, matched held-out runs under the existing evaluator's contracts."""
    cases = {p['case_id']: p for p in models.packets(corpus, 'held_out')}
    allowed = {case['id']: set(case['label']['acceptable_decisions']) for case in corpus['cases']}
    if not cases:
        raise ValueError('missing comparison cases')
    def score(bundle):
        result = models.evaluate(corpus, bundle['configuration'], bundle['runs'], bundle['reviews'])
        runs = {run['case_id']: run for run in bundle['runs']}
        if set(runs) != set(cases):
            raise ValueError('incomplete comparison')
        reviews = {r['case_id']: r for r in bundle['reviews']}
        issues = defaultdict(set)
        for key, run in runs.items():
            if run['decision']['disposition'] not in allowed[key]:
                issues[key].add('decision_outside_label')
            content = {row['id']: row['content'] for row in cases[key]['observations']}
            verdicts = reviews.get(key, {}).get('claim_verdicts', {})
            for claim in run['decision']['claims']:
                # Literal matches can be checked mechanically. Inference requires review.
                if not all(claim['statement'] == content[ref] for ref in claim['references']):
                    issues[key].add('nonliteral_claim')
                if verdicts.get(claim['id']) is False:
                    issues[key].add('unsupported_claim')
                if claim['id'] not in verdicts:
                    issues[key].add('unreviewed_claim')
        for failure in result['failures']:
            issues[failure['case_id']].add(failure['reason'])
        return result, issues, runs
    before, old, left = score(baseline)
    after, new, right = score(candidate)
    if before['configuration_sha256'] == after['configuration_sha256']:
        raise ValueError('distinct configurations required')
    changes = []
    for index, key in enumerate([None, *sorted(cases)]):
        gained = sorted(new[key]-old[key])
        resolved = sorted(old[key]-new[key])
        different = key is not None and left[key]['decision'] != right[key]['decision']
        if gained or resolved or different:
            changes.append(dict(case_index=index, added=gained, resolved=resolved, decision_changed=different))
    return dict(corpus_sha256=after['corpus_sha256'], configurations=[
                    dict(sha256=v['configuration_sha256'], metrics=v['metrics']) for v in (before, after)],
                changes=changes, candidate_flags=[dict(case_index=i, reasons=sorted(new[k]))
                    for i,k in enumerate([None,*sorted(cases)]) if new[k]], production_admitted=False)


def dashboard(report):
    def table(columns, rows):
        head = ''.join('<th scope="col">'+escape(k)+'</th>' for k in columns)
        body = ''.join('<tr>'+''.join('<td>'+escape(str(value))+'</td>' for value in row)+'</tr>'
                       for row in rows)
        return '<div><table><thead><tr>'+head+'</tr></thead><tbody>'+body+'</tbody></table></div>'

    def pct(value):
        return '—' if value is None else f'{value:.1%}'

    data = report['skills']
    html = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Gabriel · Specialist regression</title><style>
body{background:#101923;color:#eaf3fa;font:16px/1.5 system-ui;margin:3vw auto;padding:1em;max-width:68rem}
h1,h2,summary{color:#f8db94}div{overflow:auto}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #516377;padding:.6em;text-align:right}td:first-child,th:first-child{text-align:left}
summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}
</style><main><h1>Specialist regression</h1>
<p>Generated rule checks only. Each skill contributes one expected finding and one control.
A high score says nothing about live detection accuracy or release approval.</p>"""
    html += table(['Specialist','Pairs','TP','FP','FN','TN','Precision','Recall','False positive rate'],
                  [[role.replace('_',' '), r['pairs'], r['tp'], r['fp'], r['fn'], r['tn'],
                    pct(r['precision']), pct(r['recall']), pct(r['false_positive_rate'])]
                   for role, r in [*data['roles'].items(), ('All', data['total'])]])
    if 'comparison' in report:
        html += '<h2>Saved model comparison</h2><p>Index 0 covers the corpus. Other indexes follow sorted held-out case IDs. Review nonliteral claims manually.</p>'
        html += '<pre>'+escape(json.dumps(report['comparison'],indent=2))+'</pre>'
    if 'saved_review' in report:
        html += '<h2>Saved specialist flags</h2><pre>'+escape(json.dumps(report['saved_review'], indent=2))+'</pre>'
    if 'replay' in report:
        html += '<h2>Evidence review</h2><pre>'+escape(json.dumps(
            {k:report['replay'][k] for k in ('review','changed')}, indent=2))+'</pre>'
    html += '<details><summary>Skill checks</summary>'+table(['Skill','Finding','Control'],
        [[r['skill'], *['Pass' if r[k]['correct'] else 'Review' for k in ('positive','negative')]]
         for r in data['results']])+'</details>'
    return html+'</main></html>'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--document', type=Path)
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--saved-outputs', type=Path)
    parser.add_argument('--compare', nargs=3, type=Path, metavar=('CORPUS', 'BASELINE', 'CANDIDATE'))
    args = parser.parse_args()
    if (args.previous or args.saved_outputs) and not args.document:
        parser.error('--previous and --saved-outputs require --document')
    report = dict(version=1, skills=benchmark(), production_admitted=False)
    if args.document:
        saved = models.load_json(args.previous)['replay'] if args.previous else None
        document = models.load_json(args.document)
        report['replay'] = replay(document, saved)
        if args.saved_outputs:
            report['saved_review'] = review_saved(document, models.load_json(args.saved_outputs))
    if args.compare:
        report['comparison'] = comparison(*(models.load_json(p) for p in args.compare))
    args.output.mkdir(mode=0o700)
    (args.output/'report.json').write_bytes(models.canonical(report))
    (args.output/'index.html').write_text(dashboard(report), encoding='utf8')
    return int(any(not r[k]['correct'] for r in report['skills']['results'] for k in ('positive','negative',)))


if __name__ == '__main__':
    raise SystemExit(main())
