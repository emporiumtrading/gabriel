"""Case-scoped upgrade pages read authorized records and do not invent findings."""
import os

import pytest

from gabriel.identity.upgrade_views import (
    load_injection_findings, load_situation_records, load_trigger_state, situation_page, triggers_page,
)
from testing.gabriel_identity.test_cases_integration import case, cases, evidence
from testing.gabriel_identity.test_identity_integration import database, tenant
from testing.gabriel_identity.test_workbench_integration import boot, call, connect, server

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def workbench_process_dsn(database, tmp_path, monkeypatch):
    path = tmp_path / 'workbench-test.dsn'
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
        stream.write(database.app)
    monkeypatch.setenv('GABRIEL_IDENTITY_DSN_FILE', str(path))


def test_empty_case_pages_stay_empty(tenant, cases, case):
    records = load_situation_records(cases, tenant.token, case['id'])
    page = situation_page(str(case['id']), records)
    assert 'Two approved tabs disagree' not in page
    control, starts = load_trigger_state(cases, tenant.token, case['id'])
    triggers = triggers_page(str(case['id']), control, starts)
    assert starts == []
    assert 'No automatic start is recorded for this case.' in triggers
    assert load_injection_findings(cases, tenant.token, case['id']) == []


def test_situation_picture_includes_case_evidence(tenant, cases, case, evidence):
    records = load_situation_records(cases, tenant.token, case['id'])
    assert any(row['record_id'] == str(evidence['id']) for row in records)
    page = situation_page(str(case['id']), records)
    assert evidence['source_label'] in page


def test_workbench_case_pages_use_live_case_state(tenant, cases, case, evidence, server):
    cookie, _, _ = connect(server)
    case_path = '/cases/' + str(case['id'])
    code, overview, _ = call(server, case_path, cookie=cookie)
    assert code == 200
    assert 'class="brief"' in overview and 'brief-line' in overview
    code, situation, _ = call(server, case_path + '/situation', cookie=cookie)
    assert code == 200
    assert evidence['source_label'] in situation
    assert 'Two approved tabs disagree' not in situation
    code, triggers, _ = call(server, case_path + '/triggers', cookie=cookie)
    assert code == 200
    assert 'No automatic start is recorded for this case.' in triggers
    assert 'does not record a new start' in triggers
    code, injection, _ = call(server, case_path + '/injection', cookie=cookie)
    assert code == 200
    assert 'Generated injection example' not in injection
    assert 'No captured browser observations are recorded for this case.' in injection
