"""Replay software fixtures only. Neither signatures nor passed tests qualify any provider."""
from copy import deepcopy

import pytest

from testing.gabriel_identity import model_history as history, specialist_history as keys
from testing.gabriel_identity.test_model_evaluation import artifacts, configuration, corpus

digest = history.models.digest


def bundle_for(data, version):
    config = dict(configuration(), adapter_version=version)
    runs, reviews = artifacts(data, config)
    return dict(configuration=config, runs=runs, reviews=reviews)


@pytest.fixture
def fixture():
    recorder, public = keys.keypair()
    reviewer, witness = keys.keypair()
    policy = dict(purpose=keys.POLICY, recorder=public, reviewers=[witness])
    data = corpus()
    return data, policy, digest(policy), recorder, reviewer


def signed(fixture, bundle, parent=None):
    data, policy, pin, recorder, reviewer = fixture
    unsigned = history.record(data, bundle, policy, pin, recorder, parent)
    log = history.attest(data, bundle, policy, pin, unsigned, digest(unsigned[-1]), reviewer)
    return bundle, log, digest(log[-1])


def test_comparison_replays_matched_provider_decisions_and_changed_reviews(fixture):
    data, policy, pin, _, _ = fixture
    old = signed(fixture, bundle_for(data, 'v1'))
    candidate = bundle_for(data, 'v2')
    candidate['reviews'][0]['claim_verdicts']['claim-1'] = False
    new = signed(fixture, candidate, old[2])
    report = history.compare(data, policy, pin, old, new)
    assert report == history.compare(data, policy, pin, old, new)
    assert 'unsupported_claim' in report['comparison']['changes'][0]['added']
    assert 'Fixture claim' not in str(report) and not report['production_admitted']
    other = signed(fixture, candidate)
    with pytest.raises(ValueError, match='unlinked'):
        history.compare(data, policy, pin, old, other)


@pytest.mark.parametrize('field', ['configuration', 'provider', 'decision', 'verdict', 'reviewer', 'corpus',
                                   'missing_output', 'missing_review', 'tamper', 'head', 'policy'])
def test_bound_replay_fails_closed_on_substitution(fixture, field):
    data, policy, pin, _, _ = fixture
    bundle, log, head = signed(fixture, bundle_for(data, 'v1'))
    if field == 'configuration':
        bundle['configuration']['parameters']['temperature'] = 1
    elif field == 'provider':
        bundle['configuration']['provider'] = 'fabricated'
    elif field == 'decision':
        bundle['runs'][0]['decision']['claims'][0]['statement'] = 'replacement'
        bundle['reviews'][0]['run_sha256'] = digest(bundle['runs'][0])
    elif field == 'verdict':
        bundle['reviews'][0]['decision_justified'] = False
    elif field == 'reviewer':
        bundle['reviews'][0]['reviewer_id'] = 'replacement'
    elif field == 'corpus':
        data['cases'][0]['question'] = 'replacement'
    elif field == 'missing_output':
        bundle['runs'].pop()
    elif field == 'missing_review':
        bundle['reviews'].pop()
    elif field == 'tamper':
        log[1]['event']['payload']['snapshot_sha256'] = '0'*64
        head = digest(log[-1])
    elif field == 'head':
        head = digest(log[0])
    else:
        policy['reviewers'] = [keys.keypair()[1]]
    with pytest.raises(ValueError):
        history.replay(data, bundle, policy, pin, log, head)


def test_cannot_record_incomplete_runs_or_missing_reviews(fixture):
    data, policy, pin, recorder, _ = fixture
    bundle = bundle_for(data, 'v1')
    bundle['reviews'].pop()
    for remove_output in (False, True):
        if remove_output:
            bundle['runs'].pop()
        with pytest.raises(ValueError, match='incomplete historical'):
            history.record(data, bundle, policy, pin, recorder)


def test_recorder_cannot_self_attest_or_skip_review(fixture):
    data, policy, pin, recorder, _ = fixture
    bundle = bundle_for(data, 'v1')
    log = history.record(data, bundle, policy, pin, recorder)
    head = digest(log[0])
    with pytest.raises(ValueError, match='length'):
        history.replay(data, bundle, policy, pin, log, head)
    with pytest.raises(ValueError, match='signing role'):
        history.attest(data, bundle, policy, pin, log, head, recorder)


def test_evaluator_drift_is_detected_and_blocks_attribution(fixture, monkeypatch):
    data, policy, pin, _, _ = fixture
    old = signed(fixture, bundle_for(data, 'v1'))
    new = signed(fixture, bundle_for(data, 'v2'), old[2])
    original = history.models.evaluate
    def changed(*args):
        result = original(*args)
        result['metrics']['cost_usd'] += 1
        return result
    monkeypatch.setattr(history.models, 'evaluate', changed)
    bundle, log, head = old
    before = deepcopy(log)
    result = history.replay(data, bundle, policy, pin, log, head)
    assert result['changed'] and not result['provider_contacted'] and before == log
    with pytest.raises(ValueError, match='evaluation drift'):
        history.compare(data, policy, pin, old, new)


def test_signed_history_cli(tmp_path, fixture):
    data, policy, pin, recorder, reviewer = fixture
    for name, value in [('corpus',data),('policy',policy),('recorder',recorder),('reviewer',reviewer)]:
        keys.publish(tmp_path/name, value)
    def path(name):
        return str(tmp_path/name)
    previous = []
    for version in ('v1','v2'):
        keys.publish(tmp_path/version, bundle_for(data, version))
        common = [path('corpus'),path(version),path('policy'),'--policy-sha256',pin]
        source = history.main(['record', *common, '--secret', path('recorder'), '--output', path(version+'.source'),
                               *(['--predecessor',head] if previous else [])])
        receipt = history.main(['attest', *common, '--secret', path('reviewer'), '--output', path(version+'.log'),
                                '--history', path(version+'.source'), '--head', source['head']])
        head = receipt['head']
        args = [*common, '--history', path(version+'.log'), '--head', head]
        assert not history.main(['replay', *args])['changed']
        if previous:
            assert not history.main(['compare', *args, *previous])['comparison']['changes']
        previous = ['--previous-bundle',path(version),'--previous-history',path(version+'.log'),'--previous-head',head]
