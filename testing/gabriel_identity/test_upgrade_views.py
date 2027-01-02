"""Upgrade Workbench fragments stay review-only and escape generated text."""
from gabriel.identity.upgrade_views import (
    injection_page, knowledge_page, qualification_page, situation_page, triggers_page,
)


def test_upgrade_pages_keep_review_limits_visible():
    knowledge = knowledge_page()
    assert 'vocabulary match, not proof' in knowledge
    assert 'does not deploy' in knowledge
    triggers = triggers_page('generated-case')
    assert 'read-only' in triggers
    assert 'cannot add triggers' in triggers
    assert 'does not record a new start' in triggers
    situation = situation_page('generated-case')
    assert 'not a second source of truth' in situation
    injection = injection_page()
    assert 'never grant tools' in injection
    qualification = qualification_page()
    assert 'not production admission' in qualification


def test_case_pages_do_not_invent_findings():
    empty = situation_page('case-empty')
    assert 'No case observations or coverage gaps are recorded yet.' in empty
    assert 'Two approved tabs disagree' not in empty
    assert 'Collector heartbeat missing' not in empty
    observed = situation_page('case-live', [
        dict(kind='observation', case_id='case-live', record_id='obs-1', tab_id='tab-a',
             observed_at='2026-10-24T12:00:00Z', summary='Approved tab capture')])
    assert 'Approved tab capture' in observed
    paused = triggers_page('case-live', dict(paused=True, stopped=False, budget_remaining=4), [])
    assert 'Case control: paused' in paused
    assert 'Budget remaining: 4' in paused
    flagged = injection_page([
        dict(observation_id='obs-1', suspected=True, signals=['ignore_previous'], content_available=True)])
    assert 'ignore previous' in flagged
    assert 'Generated injection example' not in flagged
