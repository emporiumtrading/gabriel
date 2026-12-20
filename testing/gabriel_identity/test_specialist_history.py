"""Signed local rule replay with ephemeral synthetic reviewer keys."""
from copy import deepcopy

import pytest

from testing.gabriel_identity import specialist_history as history
from testing.gabriel_identity.test_specialist_analysis import document

digest = history.models.digest


@pytest.fixture
def setup():
    packet = document('forensic_artifact', dict(analysis='coordinate_memory_dump_analysis',
        artifact_kind='memory_dump', artifact_digest='c'*64, state='present', integrity='mismatch',
        custody='complete', record_count=1, clock_state='unverified', authorized='unknown'))
    first = packet['facts'][0]
    second = document()['facts'][0]
    second.update(type=first['type'], entity_id=first['entity_id'], data=dict(first['data'], integrity='match'))
    packet['facts'].append(second)
    recorder, public = history.keypair()
    reviewer, key = history.keypair()
    policy = dict(purpose=history.POLICY, recorder=public, reviewers=[key])
    inputs = [packet, policy, digest(policy)]
    log = history.record(*inputs, recorder)
    issues = log[0]['event']['payload']['issues']
    conflict = next(k for k,v in issues.items() if v['type']=='evidence')
    decision = dict(issue=conflict, decision='prefer_source_2', rationale='Second source reviewed independently')
    return inputs, recorder, reviewer, log, decision


def test_complete_role_history_can_be_reopened_without_rewriting_evidence(setup):
    inputs, _, reviewer, log, decision = setup
    initial = digest(log)
    second = history.append(*inputs, log, digest(log[-1]), reviewer, decision)
    state = history.verify(*inputs, second, digest(second[-1]))
    assert decision['issue'] not in state['open_issues']
    assert state['latest'][decision['issue']]['decision'] == 'prefer_source_2'
    assert not state['changed'] and not state['external_actions_authorized']
    issues = log[0]['event']['payload']['issues']
    role_id = next(k for k,v in issues.items() if v['type']=='role_difference')
    alternative = next(iter(issues[role_id]['groups']))
    third = history.append(*inputs, second, digest(second[-1]), reviewer,
                           dict(decision, issue=role_id, decision='prefer_state_'+alternative))
    fourth = history.append(*inputs, third, digest(third[-1]), reviewer, dict(decision, decision='reopen'))
    now = history.verify(*inputs, fourth, digest(fourth[-1]))
    assert decision['issue'] in now['open_issues'] and role_id not in now['open_issues']
    assert digest(fourth[:1]) == initial and now['events'] == 4
    before_reopen = history.verify(*inputs, fourth, digest(fourth[-1]), through=2)
    assert role_id not in before_reopen['open_issues'] and decision['issue'] not in before_reopen['open_issues']
    assert history.verify(*inputs, fourth, digest(fourth[-1]), through=0)['latest'] == {}
    with pytest.raises(ValueError, match='unknown revision'):
        history.verify(*inputs, fourth, digest(fourth[-1]), through=4)
    broken = deepcopy(fourth)
    broken[-1]['event']['payload']['decision'] = 'defer'
    with pytest.raises(ValueError, match='invalid history signature'):
        history.verify(*inputs, broken, digest(broken[-1]), through=0)
    with pytest.raises(ValueError, match='history head mismatch'):
        history.verify(*inputs, third, digest(fourth[-1]))


@pytest.mark.parametrize('change', ['packet','policy','recorder','reviewer','entry','chain','signature'])
def test_tampering_and_unauthorized_signers_denied(setup, change):
    inputs, recorder, reviewer, log, decision = setup
    signed = history.append(*inputs, log, digest(log[-1]), reviewer, decision)
    with pytest.raises(ValueError):
        if change == 'packet':
            inputs[0]['facts'].reverse()
        elif change == 'policy':
            inputs[1]['reviewers'].append(history.keypair()[1])
        elif change == 'recorder':
            return history.record(*inputs, reviewer)
        elif change == 'reviewer':
            return history.append(*inputs, log, digest(log[-1]), recorder, decision)
        elif change == 'entry':
            signed[1]['event']['payload']['decision'] = 'reopen'
        elif change == 'chain':
            signed.append(signed[1])
        else:
            signed[0]['signature'] = '00'*64
        history.verify(*inputs, signed, digest(signed[-1]))


@pytest.mark.parametrize('change', [dict(decision='prefer_source_3'), dict(issue='unknown'),
                                    dict(decision='execute'), dict(rationale='  ')])
def test_review_must_be_bound_to_available_alternatives(setup, change):
    inputs, _, reviewer, log, decision = setup
    with pytest.raises(ValueError):
        history.append(*inputs, log, digest(log[-1]), reviewer, dict(decision, **change))


def test_historical_snapshot_is_still_verifiable_after_rule_change(setup, monkeypatch):
    inputs, _, reviewer, log, decision = setup
    original = deepcopy(log)
    monkeypatch.setattr(history.rules, 'VERSION', 'new-fixture-rules')
    state = history.verify(*inputs, log, digest(log[-1]))
    assert state['changed_roles'] and state['new_snapshot_required']
    assert state['recorded_rules'] != state['current_rules']
    assert original == log
    with pytest.raises(ValueError, match='new snapshot'):
        history.append(*inputs, log, digest(log[-1]), reviewer, decision)


def test_cli_with_separate_reviewer_and_exclusive_files(tmp_path):
    run = history.main
    recorder = run(['keygen', str(tmp_path/'recorder')])['public_key']
    reviewer = run(['keygen', str(tmp_path/'reviewer')])['public_key']
    history.publish(tmp_path/'policy', dict(purpose=history.POLICY, recorder=recorder, reviewers=[reviewer]))
    pin = run(['pin', str(tmp_path/'policy')])['policy_sha256']
    history.publish(tmp_path/'doc', document('alert', dict(state='open', severity='high')))
    inputs = [str(tmp_path/'doc'), str(tmp_path/'policy')]
    cmd = ['record', *inputs, '--policy-sha256', pin, '--secret', str(tmp_path/'recorder'),
           '--output', str(tmp_path/'first')]
    initial = run(cmd)
    with pytest.raises(SystemExit):
        run(cmd)
    log = history.models.load_json(tmp_path/'first')
    issue = next(iter(log[0]['event']['payload']['issues']))
    history.publish(tmp_path/'choice', dict(issue=issue, decision='retain_uncertainty', rationale='No tie-break evidence'))
    signed = run(['append', *inputs, str(tmp_path/'first'), '--policy-sha256', pin,
                  '--head', initial['head'], '--secret', str(tmp_path/'reviewer'),
                  '--decision', str(tmp_path/'choice'), '--output', str(tmp_path/'second')])
    result = run(['verify', *inputs, str(tmp_path/'second'), '--policy-sha256', pin, '--head', signed['head']])
    assert not result['changed'] and result['events'] == 2 and issue not in result['open_issues']


@pytest.mark.parametrize('kind,data,change', [
    ('alert',dict(severity='high',state='resolved'),dict(state='open')),
    ('identity',dict(event='privilege_grant',authorized='no'),dict(authorized='yes')),
    ('cloud',dict(finding='public_access',state='present',authorized='yes'),dict(state='absent')),
    ('detection',dict(cohort='malicious',matched=True,expected_match=True),dict(matched=False)),
    ('activity',dict(category='network',count=1,outcome='blocked'),dict(outcome='success')),
    ('exposure',dict(severity='critical',reachable='yes',mitigated='no'),dict(mitigated='yes')),
    ('intelligence',dict(match=True,valid_until='2026-10-21T11:00:00Z'),dict(match=False)),
])
def test_verdicts_on_same_alias_require_matching_context(kind, data, change):
    packet = document(kind, data)
    other = document(kind, dict(data, **change))['facts'][0]
    packet['facts'].append(other)
    assert not history.reconcile(packet, {})['conflicts']
    other['entity_id'] = packet['facts'][0]['entity_id']
    issue, = history.reconcile(packet, {})['conflicts']
    assert issue['positions'] == [1,2] and issue['field'] in change
    other['event_time'] = '2026-10-19T10:00:00Z'
    assert not history.reconcile(packet, {})['conflicts']
