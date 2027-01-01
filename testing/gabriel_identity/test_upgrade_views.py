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
    situation = situation_page('generated-case')
    assert 'not a second source of truth' in situation
    injection = injection_page()
    assert 'never grant tools' in injection
    qualification = qualification_page()
    assert 'not production admission' in qualification
