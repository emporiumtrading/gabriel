"""Offline regression coverage. All examples are synthetic and unqualified."""
from copy import deepcopy

import pytest

from testing.gabriel_identity import specialist_benchmark as bench
from testing.gabriel_identity.test_model_evaluation import artifacts, configuration, corpus
from testing.gabriel_identity.test_specialist_analysis import document


@pytest.mark.parametrize('row', bench.scenarios(), ids=lambda row:row['skill'])
def test_paired_catalog_regression(row):
    positive = bench.trial(row, False)
    negative = bench.trial(row, True)
    assert positive['input_sha256'] != negative['input_sha256']
    assert positive['correct'] and positive['hit']
    assert negative['correct'] and not negative['hit']


def test_error_rates_and_dashboard():
    stats = bench.metrics([(True,False), (True,True), (False,True)])
    assert stats['precision'] == 0.5
    assert stats['recall'] == stats['false_positive_rate'] == 2/3
    assert bench.metrics([(False,False)])['precision'] is None
    data = dict(skills=dict(roles={}, results=[], total=stats), comparison={'value':'<script>'})
    html = bench.dashboard(data)
    assert '<script>' not in html and '50.0%' in html


def test_cross_role_conflict_and_replay():
    packet = document('forensic_artifact', dict(analysis='coordinate_memory_dump_analysis',
        artifact_kind='memory_dump', artifact_digest='d'*64, state='present', integrity='mismatch',
        custody='gap', record_count=1, clock_state='unverified', authorized='unknown'))
    opposite = document()['facts'][0]
    first = packet['facts'][0]
    opposite.update(type=first['type'],entity_id=first['entity_id'],data=dict(first['data'], integrity='match'))
    packet['facts'].append(opposite)
    saved = bench.replay(packet)
    assert bench.replay(packet, saved) == saved
    issue, = saved['review']['conflicts']
    assert issue['positions'] == [1,2]
    assert set(issue['reviewers']) == {'dfir_evidence','malware_memory_exploit'}
    assert issue['field'] == 'integrity' and not saved['review']['flags']
    saved['roles']['dfir_evidence'] = 'a'*64
    assert bench.replay(packet, saved)['changed'] == ['dfir_evidence']
    opposite['data']['integrity'] = 'unknown'
    with pytest.raises(ValueError, match='incompatible'):
        bench.replay(packet, saved)


def test_unknown_citation_and_inconsistent_digest():
    packet = document()
    other = document()['facts'][0]
    other.update(evidence_id=packet['facts'][0]['evidence_id'], evidence_digest='b'*64)
    packet['facts'].append(other)
    role = 'telemetry_health'
    result = bench.analyze(role, packet, 'evidence/unrelated')
    assert set(bench.reconcile(packet, {role:result})['flags']) == {
        (role, 'unknown_citation'), (role, 'source_digest_conflict')}


def test_matched_model_versions_and_false_supported_claim():
    data = corpus()
    base = configuration()
    revised = dict(base, adapter_version='v2', model='fixture/model-v2')
    def bundle(config):
        runs, reviews = artifacts(data,config)
        return dict(configuration=config, runs=runs, reviews=reviews)
    a,b = bundle(base), bundle(revised)
    assert not bench.comparison(data,a,b)['changes']
    key = b['runs'][0]['case_id']
    labels = next(c['label'] for c in data['cases'] if c['id'] == key)
    b['runs'][0]['decision']['disposition'] = sorted(bench.models.DECISIONS-set(labels['acceptable_decisions']))[0]
    b['reviews'][0]['run_sha256'] = bench.models.digest(b['runs'][0])
    b['reviews'][0]['claim_verdicts']['claim-1'] = False
    result = bench.comparison(data,a,b)
    assert not result['production_admitted']
    changed = next(row for row in result['changes'] if row['decision_changed'])
    assert {'unsupported_claim','decision_outside_label'} <= set(changed['added'])
    assert any('nonliteral_claim' in row['reasons'] for row in result['candidate_flags'])
    with pytest.raises(ValueError):
        bench.comparison(data,a,a)
    invalid = deepcopy(b)
    invalid['runs'][0]['decision']['claims'][0]['references'] = ['unknown']
    with pytest.raises(bench.models.EvaluationError):
        bench.comparison(data,a,invalid)
    incomplete = deepcopy(b)
    incomplete['runs'].pop()
    incomplete['reviews'].pop()
    with pytest.raises(ValueError, match='incomplete'):
        bench.comparison(data,a,incomplete)


def test_real_reference_is_not_enough_to_support_an_invented_rule_statement():
    packet = document()
    role = 'telemetry_health'
    output = bench.analyze(role, packet, 'evidence/'+packet['facts'][0]['evidence_id'])
    assert not bench.review_saved(packet, {role: output})['flags']
    output['observations'][0]['statement'] = 'Invented unsupported conclusion'
    assert bench.review_saved(packet, {role: output})['flags'] == [(role, 'unsupported_by_local_rule')]
