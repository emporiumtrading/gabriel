"""Persist pause/stop controls and audited trigger starts on generated cases."""
import os
from uuid import uuid4

import pytest

from gabriel.identity.actions import ActionService
from gabriel.identity.service import AccessDenied, migrate
from gabriel.identity.trigger_engine import empty_snapshot
from gabriel.identity.trigger_service import TriggerService
from testing.gabriel_identity.test_identity_integration import database, owner_connection, tenant
from testing.gabriel_identity.test_cases_integration import cases, case, evidence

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


def test_persisted_budget_blocks_repeated_starts(tenant, triggers, case):
    snapshot = empty_snapshot(str(case['id']))
    snapshot.update(changed_captures=1, budget_remaining=8, leases=[
        dict(id='lease-1', active=True, intake_enabled=True, scheduled_review_enabled=True)])
    first = triggers.evaluate_case(tenant.token, case['id'], snapshot)
    assert first['starts']
    with owner_connection(tenant.db) as conn:
        conn.execute(
            'UPDATE gabriel_identity.trigger_controls SET budget_remaining=0 WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id']))
    exhausted = triggers.evaluate_case(tenant.token, case['id'], snapshot)
    assert exhausted['starts'] == []


def test_approved_capture_records_changed_capture_start(tenant, cases, case):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    task = browser.create_browser_task(tenant.token, 'Generated observation investigation', 900, 20)
    context = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    grant = browser.issue_browser_lease(
        tenant.token, task['id'], case['id'], context,
        share_observations=True, monitoring_approved=True)
    assert browser.connect_browser(grant.token, context)['sharing_approved']
    payload = dict(
        schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=1,
        context=context, observed_at=datetime.now(timezone.utc).isoformat(),
        visibility='partial', client_minimized=True,
        content='Generated lab event: unusual sign-in.')
    browser.observe_browser(tenant.token, grant.token, payload)
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert [row['kind'] for row in starts] == ['changed_capture']


def test_historical_leases_do_not_hide_the_current_approval(tenant, cases, case):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    task = browser.create_browser_task(tenant.token, 'Generated observation investigation', 900, 20)
    context = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    grant = browser.issue_browser_lease(
        tenant.token, task['id'], case['id'], context,
        share_observations=True, monitoring_approved=True)
    assert browser.connect_browser(grant.token, context)['sharing_approved']
    with owner_connection(tenant.db) as conn:
        live = conn.execute(
            'SELECT * FROM gabriel_identity.browser_leases WHERE organization_id=%s AND id=%s',
            (tenant.org, grant.id)).fetchone()
        columns = [name for name in live.keys() if name not in {'id', 'token_digest', 'state', 'created_at', 'last_seen'}]
        for index in range(32):
            values = [live[name] for name in columns]
            conn.execute(
                'INSERT INTO gabriel_identity.browser_leases (id, token_digest, state, created_at, last_seen, '
                + ', '.join(columns) + ') VALUES (%s,%s,%s,%s,%s,' + ','.join(['%s'] * len(columns)) + ')',
                [uuid4(), f'{index:064x}', 'disconnected', live['created_at'], live['last_seen'], *values])
    payload = dict(
        schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=1,
        context=context, observed_at=datetime.now(timezone.utc).isoformat(),
        visibility='partial', client_minimized=True,
        content='Generated lab event: unusual sign-in.')
    browser.observe_browser(tenant.token, grant.token, payload)
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert [row['kind'] for row in starts] == ['changed_capture']


def test_trigger_failure_does_not_fail_a_durable_capture(tenant, cases, case, monkeypatch):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    from gabriel.identity.trigger_service import TriggerService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    task = browser.create_browser_task(tenant.token, 'Generated observation investigation', 900, 20)
    context = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    grant = browser.issue_browser_lease(
        tenant.token, task['id'], case['id'], context,
        share_observations=True, monitoring_approved=True)
    assert browser.connect_browser(grant.token, context)['sharing_approved']

    def fail(*_args, **_kwargs):
        raise RuntimeError('generated trigger storage failure')

    monkeypatch.setattr(TriggerService, 'evaluate_changed_capture', fail)
    payload = dict(
        schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=1,
        context=context, observed_at=datetime.now(timezone.utc).isoformat(),
        visibility='partial', client_minimized=True,
        content='Generated lab event: unusual sign-in.')
    receipt = browser.observe_browser(tenant.token, grant.token, payload)
    assert receipt['mode'] == 'peer_intake'
    listing = browser.list_browser_observations(tenant.token, grant.id)
    assert listing['observations'][0]['state'] == 'captured'


def test_reconciled_capture_records_changed_capture_start(tenant, cases, case):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    task = browser.create_browser_task(tenant.token, 'Generated observation investigation', 900, 20)
    context = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    grant = browser.issue_browser_lease(
        tenant.token, task['id'], case['id'], context,
        share_observations=True, monitoring_approved=True)
    assert browser.connect_browser(grant.token, context)['sharing_approved']
    payload = dict(
        schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=1,
        context=context, observed_at=datetime.now(timezone.utc).isoformat(),
        visibility='partial', client_minimized=True,
        content='Generated lab event: unusual sign-in.')
    with owner_connection(tenant.db) as conn:
        conn.execute('REVOKE INSERT ON gabriel_identity.browser_observation_receipts FROM gabriel_identity_app')
    try:
        with pytest.raises(Exception):
            browser.observe_browser(tenant.token, grant.token, payload)
    finally:
        with owner_connection(tenant.db) as conn:
            conn.execute('GRANT INSERT ON gabriel_identity.browser_observation_receipts TO gabriel_identity_app')
    observation = browser.list_browser_observations(tenant.token, grant.id)['observations'][0]
    receipt = browser.reconcile_browser_observation(tenant.token, observation['id'])
    assert receipt['mode'] == 'engineer_reconciled'
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert [row['kind'] for row in starts] == ['changed_capture']
    browser.reconcile_browser_observation(tenant.token, observation['id'])
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert [row['kind'] for row in starts] == ['changed_capture']


def test_unchanged_capture_does_not_spend_start_budget(tenant, cases, case):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    task = browser.create_browser_task(tenant.token, 'Generated observation investigation', 900, 20)
    context = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    grant = browser.issue_browser_lease(
        tenant.token, task['id'], case['id'], context,
        share_observations=True, monitoring_approved=True)
    assert browser.connect_browser(grant.token, context)['sharing_approved']
    content = 'Generated lab event: unusual sign-in.'
    for sequence in (1, 2):
        browser.observe_browser(tenant.token, grant.token, dict(
            schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=sequence,
            context=context, observed_at=datetime.now(timezone.utc).isoformat(),
            visibility='partial', client_minimized=True, content=content))
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert [row['kind'] for row in starts] == ['changed_capture']


def test_share_only_capture_does_not_borrow_another_lease(tenant, cases, case):
    from datetime import datetime, timezone
    from gabriel.identity.browser_observations import BrowserObservationService
    browser = BrowserObservationService(tenant.db.app, cases.store)
    scheduled_task = browser.create_browser_task(tenant.token, 'Generated scheduled investigation', 900, 20)
    share_task = browser.create_browser_task(tenant.token, 'Generated share investigation', 900, 20)
    scheduled = dict(
        browser='chrome', extension_version='0.4.1', installation_id=str(uuid4()),
        tab_id=1, document_id=str(uuid4()), page_url='https://console.example.invalid/alerts',
        account_label='generated-lab')
    shared = dict(scheduled, tab_id=2, document_id=str(uuid4()), installation_id=str(uuid4()))
    scheduled_grant = browser.issue_browser_lease(
        tenant.token, scheduled_task['id'], case['id'], scheduled,
        share_observations=True, monitoring_approved=True)
    share_grant = browser.issue_browser_lease(
        tenant.token, share_task['id'], case['id'], shared, share_observations=True)
    assert browser.connect_browser(scheduled_grant.token, scheduled)['sharing_approved']
    assert browser.connect_browser(share_grant.token, shared)['sharing_approved']
    browser.observe_browser(tenant.token, share_grant.token, dict(
        schema_version=1, operation='browser.observe', request_id=str(uuid4()), sequence=1,
        context=shared, observed_at=datetime.now(timezone.utc).isoformat(),
        visibility='partial', client_minimized=True,
        content='Generated lab event: unusual sign-in.'))
    with owner_connection(tenant.db) as conn:
        starts = conn.execute(
            'SELECT kind FROM gabriel_identity.trigger_starts WHERE organization_id=%s AND case_id=%s',
            (tenant.org, case['id'])).fetchall()
    assert starts == []


def test_closed_cases_cannot_record_automatic_starts(tenant, triggers, cases, case, evidence):
    snapshot = empty_snapshot(str(case['id']))
    snapshot.update(changed_captures=1, leases=[
        dict(id='lease-1', active=True, intake_enabled=True, scheduled_review_enabled=True)])
    actions = ActionService(tenant.db.app, cases.store)
    actions.set_policy(tenant.token, distinct_approver=False)
    request = actions.propose_close(tenant.token, case['id'], uuid4(), 'Approved local closure')
    actions.submit(tenant.token, request['id'])
    actions.approve(tenant.token, request['id'], request['digest'])
    cases.close_case(tenant.token, case['id'], approval_id=request['id'])
    with pytest.raises(AccessDenied, match='case_not_open'):
        triggers.evaluate_case(tenant.token, case['id'], snapshot)
