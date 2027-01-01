"""Persist pause/stop controls and audited trigger starts on generated cases."""
import os

import pytest

from gabriel.identity.service import migrate
from gabriel.identity.trigger_engine import empty_snapshot
from gabriel.identity.trigger_service import TriggerService
from testing.gabriel_identity.test_identity_integration import database, tenant
from testing.gabriel_identity.test_cases_integration import cases, case

pytestmark = pytest.mark.integration


@pytest.fixture
def triggers(tenant, cases):
    return TriggerService(cases)


def test_pause_blocks_persisted_starts(tenant, triggers, case):
    snapshot = empty_snapshot(str(case['id']))
    snapshot.update(changed_captures=1, leases=[
        dict(id='lease-1', active=True, intake_enabled=True, scheduled_review_enabled=True)])
    started = triggers.evaluate_case(tenant.token, case['id'], snapshot)
    assert started['starts'] and started['starts'][0]['kind'] == 'changed_capture'
    triggers.set_control(tenant.token, case['id'], paused=True)
    blocked = triggers.evaluate_case(tenant.token, case['id'], snapshot)
    assert blocked['starts'] == [] and blocked['blocked'] == 'paused'


def test_migrate_reaches_trigger_schema(database):
    migrate(database.owner)
    assert os.environ.get('GABRIEL_MIGRATION_DSN_FILE')
