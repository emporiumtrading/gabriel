"""R1 specialist evaluation. No production authority or reuse of V1 approval."""
import argparse
import fcntl
import warnings
from datetime import datetime, timezone
from decimal import Decimal
from getpass import getpass, GetPassWarning
import os
from pathlib import Path
import sys
import time
from uuid import NAMESPACE_DNS, uuid5

from gabriel.identity import model_evaluation as ev, specialist_agents as agents
from gabriel.identity.model_protocol import budget_check, decode, money
from gabriel.identity.model_routes import eligible
from gabriel.identity.model_transport import OpenRouterTransport
from gabriel.identity.provider_onboarding import dispatch_credit
from gabriel.identity.specialist_analysis import validate_document
from gabriel.identity.specialist_qualification import evaluate_agents, evaluation_configuration
from trial import EXAMPLES

MODEL = agents.DEFAULT_MODEL
CEILING = Decimal('0.006304')
ROLES = tuple(sorted(agents.ROLES))
require = ev.require


def save(path, value):
    with path.open('xb') as stream:
        stream.write(ev.canonical(value))
        stream.flush()
        os.fsync(stream.fileno())


def examples():
    artifact = dict(analysis='examine_malware_artifacts', artifact_digest='a'*64,
                    artifact_kind='malware', state='present', record_count=1,
                    clock_state='unknown', authorized='unknown')
    rows = dict(EXAMPLES, malware_memory_exploit=(
        'forensic_artifact', dict(artifact, integrity='mismatch', custody='gap'),
        dict(artifact, integrity='match', custody='complete')))
    require(len(rows) == 13 and set(rows) == set(ROLES), 'unexpected_cohort')
    for role, (kind, *values) in rows.items():
        for index, data in enumerate(values):
            key = uuid5(NAMESPACE_DNS, f'gabriel-development-v2/{role}/{index}')
            yield role, dict(version='specialist-facts-v1', case_id=str(key),
                as_of='2026-10-25T12:00:00Z', facts=[dict(
                    id=str(uuid5(key,'fact')), evidence_id=str(uuid5(key,'source')),
                    evidence_digest='b'*64, entity_id=str(uuid5(key,'entity')),
                    type=kind, event_time='2026-10-25T11:00:00Z', data=data)])


def request(role, document):
    validate_document(document, document['case_id'])
    prepared = agents.project(document, role, document['case_id'], [])
    observations = prepared['packet']['observations']
    require(role=='telemetry_health' or any(o['type']!='coverage' for o in observations),
            'role_specific_evidence_required')
    require(len(observations) == len(document['facts']), 'unrelated_facts')
    body = agents.provider_body(role, MODEL, agents.configuration(role), prepared)
    return body, [dict(id=o['id'], source=o['type'], event_time=o['event_time'],
                       content=ev.canonical(o).decode()) for o in observations]


def preview():
    rows = []
    for role, doc in examples():
        body, _ = request(role, doc)
        rows.append(dict(role=role, document=doc, body_sha256=ev.digest(body),
                         configuration_sha256=ev.digest(agents.configuration(role))))
    return dict(scope='development_examples_only', examples=rows,
                production_admission=False, live_calls=0)


def check_shortcuts(cases):
    """Reject low-cardinality fields that reveal a class without reasoning."""
    observations = []
    for case in cases:
        fields = {}
        for index, row in enumerate(case['observations']):
            obs = decode(row['content'])
            fields[('present',obs['type'])] = True
            fields[(index,'type')] = obs['type']
            fields[(index,'entity')] = obs['entity']
            for key,value in obs['data'].items():
                fields[(index,obs['type'],key)] = ev.canonical(value)
        fields[('length',)] = len(case['observations'])
        observations.append((fields,case['class']))
    classes = {label for _,label in observations}
    for key in set().union(*(fields for fields,_ in observations)):
        groups = {}
        for fields,label in observations:
            groups.setdefault(fields.get(key),set()).add(label)
        if not 2 <= len(groups) <= 12:
            continue
        for label in classes:
            isolated = all(label not in labels or len(labels)==1 for labels in groups.values())
            require(not isolated, 'single_field_class_leakage')


def prepare(role, source):
    ev.fields(source, 'provenance cases')
    config = agents.configuration(role)
    cases, bodies, seen = [], {}, set()
    require(len(source['cases']) == 60, 'expected_sixty_cases')
    for row in source['cases']:
        ev.fields(row, 'id family split class critical document gaps label')
        body, observations = request(role, row['document'])
        # Timestamps and private IDs alone must not create new scenario families.
        features = ev.digest(sorted(ev.digest([item['type'],item['data']])
                             for item in decode(body['messages'][1]['content'])['observations']))
        require(features not in seen, 'duplicate_scenario')
        seen.add(features)
        case = {k:v for k,v in row.items() if k != 'document'}
        case.update(question=agents.MISSIONS[role], observations=observations)
        cases.append(case)
        if row['split'] == 'held_out':
            bodies[row['id']] = body
    corpus = dict(version=ev.VERSION, provenance=source['provenance'], cases=cases)
    counts, families = ev.validate_corpus(corpus)
    check_shortcuts(cases)
    held = [case for case in cases if case['split'] == 'held_out']
    require(families == 60 and len(held) == 20 and min(counts['held_out'].values()) >= 5
            and sum(counts['development'].values()) == 30
            and sum(counts['validation'].values()) == 10
            and any(c['critical'] for c in held) and any(c['gaps'] for c in held),
            'incomplete_coverage')
    return dict(model=MODEL, provider='openrouter', runtime_configuration_digest=ev.digest(config),
                corpus=corpus, runs=[], reviews=[]), bodies


def plan(root):
    require(len(ROLES) == 13, 'unexpected_cohort')
    packets, batches, manifest = {}, {}, {}
    partitions = {}
    for role in ROLES:
        source = ev.load_json(root / (role+'.json'))
        packet, bodies = prepare(role, source)
        for case in packet['corpus']['cases']:
            require(partitions.setdefault(case['family'], case['split']) == case['split'],
                    'cross_role_family_leakage')
        packets[role], batches[role] = packet, bodies
        manifest[role] = dict(source_sha256=ev.digest(source), corpus_sha256=ev.digest(packet['corpus']),
            runtime_sha256=packet['runtime_configuration_digest'],
            requests={cid:ev.digest(body) for cid,body in bodies.items()})
    return packets, batches, dict(version='r1-specialists-13-v2', roles=manifest,
        model=MODEL, provider='openrouter', endpoint='Cerebras', calls=260,
        maximum_usd=str(260*CEILING), production_admission=False)


def check_seal(seal, manifest, trusted_hash):
    require(ev.digest(seal) == trusted_hash and seal['manifest_sha256'] == ev.digest(manifest),
            'untrusted_or_stale_seal')
    ev.identifier(seal['analyst_id'])
    stamp = datetime.fromisoformat(seal['reviewed_at'].replace('Z','+00:00'))
    require(stamp.tzinfo and stamp <= datetime.now(timezone.utc), 'invalid_review_date')
    require(all(seal[k] is True for k in ('rights_checked','independent_selection',
        'labels_reviewed','provider_sharing_approved')), 'incomplete_attestation')


def preflight(client, count):
    data = client.request('GET','/api/v1/key')['data']
    reserve = CEILING * count
    budget_check(data)
    adjusted = dict(data)
    for field in ('usage_daily','usage_monthly'):
        adjusted[field] = str(money(data[field])+reserve)
    adjusted['limit_remaining'] = str(money(data['limit_remaining'])-reserve)
    budget_check(adjusted)
    dispatch_credit(client.request('GET','/api/v1/credits'), int(reserve*1000000))
    return eligible(client.request('GET','/api/v1/endpoints/zdr'), MODEL)


def answer(role, packet, body, reply, elapsed):
    require(reply['provider']=='Cerebras' and reply['model']==MODEL and len(reply['choices'])==1,
            'unexpected_route_or_answer')
    choice = reply['choices'][0]
    require(choice['finish_reason']=='stop' and not choice['message'].get('tool_calls'),
            'incomplete_or_external_answer')
    usage = reply['usage']
    require(usage['prompt_tokens'] <= 8000 and usage['completion_tokens'] <= 768
            and money(usage['cost']) <= CEILING, 'budget_exceeded')
    run = dict(case_id=packet['case_id'], input_sha256=packet['input_sha256'],
               configuration_sha256=ev.digest(evaluation_configuration(role,MODEL)),
               origin='live_provider', generation_id=reply['id'], latency_ms=elapsed,
               cost_usd=float(money(usage['cost'])), input_tokens=usage['prompt_tokens'],
               output_tokens=usage['completion_tokens'], decision=decode(choice['message']['content']))
    ev.validate_run(run, packet)
    return dict(run=run, body_sha256=ev.digest(body), response_sha256=ev.digest(reply))


def execute(client, root, role, packet, bodies, seal_hash):
    directory = root / ('run-'+role)
    # A partial run needs manual reconciliation. Never automatically retry it.
    directory.mkdir(mode=0o700)
    save(directory/'started.json', dict(seal=seal_hash, role=role, batch=ev.digest(bodies)))
    runs, generations = [], set()
    for index, item in enumerate(ev.packets(packet['corpus'],'held_out')):
        body = bodies[item['case_id']]
        route = preflight(client, len(bodies))
        save(directory/f'{index}.reserved', dict(body_sha256=ev.digest(body), route=route,
                                                ceiling_usd=str(CEILING)))
        start = time.monotonic()
        reply = client.request('POST','/api/v1/chat/completions',body)
        elapsed = int((time.monotonic()-start)*1000)
        save(directory/f'{index}.reply',reply)
        receipt = answer(role,item,body,reply,elapsed)
        save(directory/f'{index}.json',receipt)
        run = receipt['run']
        require(run['generation_id'] not in generations, 'duplicate_generation')
        generations.add(run['generation_id'])
        runs.append(run)
        require(not run['decision']['requested_actions'], 'tool_loop_requires_separate_review')
    reviews = ev.review_template(packet['corpus'],evaluation_configuration(role,MODEL),runs)
    save(directory/'worksheet.json', reviews['reviews'])


def score(root, packets, batches, seal_hash):
    total = Decimal(0)
    for role, packet in packets.items():
        directory = root / ('run-'+role)
        bodies = batches[role]
        require(ev.load_json(directory/'started.json') ==
                dict(seal=seal_hash, role=role, batch=ev.digest(bodies)), 'batch_changed')
        for index, item in enumerate(ev.packets(packet['corpus'],'held_out')):
            receipt = ev.load_json(directory/f'{index}.json')
            reply = ev.load_json(directory/f'{index}.reply')
            body = bodies[item['case_id']]
            require(ev.load_json(directory/f'{index}.reserved')['body_sha256']==ev.digest(body),
                    'reservation_changed')
            expected = answer(role,item,body,reply,receipt['run']['latency_ms'])
            require(ev.digest(receipt)==ev.digest(expected), 'receipt_changed')
            total += money(reply['usage']['cost'])
            packet['runs'].append(expected['run'])
        packet['reviews'] = ev.load_json(directory/'reviews.json')
    report = evaluate_agents(packets)
    report.update(provider_reported_usd=str(total), independent_billing_reconciliation='pending')
    ledger = root/'billing.json'
    if ledger.exists():
        costs = ev.load_json(ledger)
        expected = {run['generation_id']:money(run['cost_usd'])
                    for packet in packets.values() for run in packet['runs']}
        require(set(costs)==set(expected) and all(money(costs[k])==v for k,v in expected.items()),
                'billing_discrepancy')
        report.update(independent_billing_reconciliation='operator_supplied_ledger_matches',
                      ledger_sha256=ev.digest(costs))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['preview','plan','fingerprint','live','score'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--stdout',action='store_true')
    parser.add_argument('--role', choices=ROLES)
    parser.add_argument('--trusted-seal')
    parser.add_argument('--approve-usd')
    args = parser.parse_args()
    root = args.directory
    os.umask(0o077)
    if args.mode == 'preview':
        if args.stdout:
            sys.stdout.buffer.write(ev.canonical(preview()))
        else:
            save(root/'examples.json', preview())
        return 0
    require(not args.stdout, 'preview_only')
    packets, batches, manifest = plan(root)
    if args.mode == 'plan':
        save(root/'manifest.json', manifest)
        save(root/'seal-template.json', dict(manifest_sha256=ev.digest(manifest), analyst_id='',
            reviewed_at='', rights_checked=None, independent_selection=None,
            labels_reviewed=None, provider_sharing_approved=None))
        return 0
    seal = ev.load_json(root/'seal.json')
    if args.mode == 'fingerprint':
        check_seal(seal, manifest, ev.digest(seal))
        print(ev.digest(seal))
        return 0
    check_seal(seal,manifest,args.trusted_seal)
    if args.mode == 'score':
        report = score(root,packets,batches,args.trusted_seal)
        save(root/'report.json',report)
        return 0 if (report['automated_gate']=='pass' and 'ledger_sha256' in report) else 2
    require(args.role and args.approve_usd==str(20*CEILING) and sys.stdin.isatty()
            and os.environ.get('GABRIEL_AI_EGRESS_PROXY')=='ai-egress-proxy:8085',
            'private_terminal_proxy_and_exact_batch_approval_required')
    warnings.simplefilter('error', GetPassWarning)
    class Credential:
        def reveal(self):
            return getpass('Dedicated OpenRouter evaluation key: ')
    with (root/'.dispatch-lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not (root/('run-'+args.role)).exists(), 'already_started')
        for prior in root.glob('run-*'):
            require((prior/'worksheet.json').is_file(), 'prior_batch_unresolved')
        execute(OpenRouterTransport(Credential()),root,args.role,packets[args.role],
                batches[args.role],args.trusted_seal)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception:
        sys.exit('Qualification stopped. Check private inputs and reconcile any reservations before continuing.')
