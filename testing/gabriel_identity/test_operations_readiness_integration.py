"""Generated organizations and real disposable database. No directory or third-party calls."""
from concurrent.futures import ThreadPoolExecutor
import os
import secrets
from threading import Barrier
from time import monotonic, sleep
from uuid import uuid4

import pytest

from gabriel.identity.operations import configuration_snapshot, reconcile_records
from gabriel.identity.service import (AccessDenied,AuthenticationDenied,InvalidIdentityInput,
                                      provision_organization)
from testing.gabriel_identity.test_identity_integration import database, tenant
from testing.gabriel_identity.test_cases_integration import cases, case, evidence
from testing.gabriel_identity.test_retention_integration import retention, aged, approved_purge, prepared

from testing.gabriel_identity.test_oidc_validation import (signing_key,jwks,_validate,_claims,_token,OIDCAuthenticationDenied)

pytestmark = pytest.mark.integration


def test_recovered_directory_mapping_isolated_and_revoked(tenant,signing_key,jwks):
    service = tenant.service
    secret = secrets.token_urlsafe(24)
    user = service.create_member(tenant.token,'generated-analyst',secret,'analyst')
    raw = dict(_claims(1_800_000_000),sub=str(uuid4()))
    claims = _validate(_token(signing_key,raw),jwks)
    service.link_oidc_identity(tenant.token,user,claims['issuer'],claims['subject'])
    local = service.login(tenant.org,'generated-analyst',secret)
    grants = [service.login_oidc(claims) for _ in range(3)]
    with pytest.raises(AccessDenied):
        service.unlink_oidc_identity(grants[0].token,user)
    service.unlink_oidc_identity(tenant.token,user)
    reissued = dict(raw,sub=str(uuid4()))
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(_token(signing_key,dict(reissued,amr=['pwd'])),jwks)
    replacement = _validate(_token(signing_key,reissued),jwks)
    for candidate in (claims,replacement):
        with pytest.raises(AuthenticationDenied):
            service.login_oidc(candidate)
    service.link_oidc_identity(tenant.token,user,replacement['issuer'],replacement['subject'])
    with pytest.raises(AuthenticationDenied):
        service.login_oidc(dict(replacement,issuer='https://other.example.test'))
    current = service.login_oidc(replacement)
    assert service.whoami(current.token).role == 'analyst'
    for grant in [*grants, local]:
        with pytest.raises(AuthenticationDenied):
            service.whoami(grant.token)
    for operation in (configuration_snapshot, reconcile_records):
        with pytest.raises(AccessDenied):
            operation(service,current.token)


def test_revision_history_and_reconciliation(tenant, retention, aged):
    before = configuration_snapshot(retention,tenant.token)
    assert before['snapshot']['policies']['retention']['days'] == 1
    assert reconcile_records(retention,tenant.token)['counts']['past_floor_unheld'] == 1
    export = retention.prepare_export(tenant.token,aged.evidence['id'])
    assert reconcile_records(retention,tenant.token)['counts']['outstanding_copies_past_floor'] == 1
    retention.set_retention(tenant.token,10)
    retention.set_retention(tenant.token,2)
    after = configuration_snapshot(retention,tenant.token)
    assert after['sha256'] != before['sha256']
    assert after['snapshot']['policies']['retention']['historical_floor_days'] == 10
    assert configuration_snapshot(retention,tenant.token,before['as_of']) == before
    with pytest.raises(InvalidIdentityInput):
        configuration_snapshot(retention,tenant.token,'2099-12-01T00:00:00+00:00')
    counts = reconcile_records(retention,tenant.token)['counts']
    assert counts['pending_exports'] == 1
    assert counts['outstanding_copies_past_floor'] == counts['past_floor_unheld'] == 0
    retention.finish_export(tenant.token,export.export_id,completed=True,written_digest=aged.evidence['digest'])
    assert reconcile_records(retention,tenant.token)['counts']['unresolved_copies'] == 1
    retention.record_external_copy_disposition(tenant.token,aged.case['id'],export.export_id,
                                                0,'reported_disposed','Generated operator report')
    retention.place_hold(tenant.token,aged.case['id'],'Generated preservation request')
    result = reconcile_records(retention,tenant.token)
    assert result['counts']['disposed_reports_on_held_cases'] == 1
    assert result['review_required'] and not result['deletion_verified'] and not result['changes_applied']
    assert aged.path.exists()


def test_reconcile_does_not_unlink(tenant, retention, aged, prepared):
    retention.place_hold(tenant.token,aged.case['id'],'Preserve pending fixture')
    counts = reconcile_records(retention,tenant.token)['counts']
    assert counts['held_prepared_purges'] == counts['past_floor_held'] == 1
    assert counts['past_floor_unheld'] == 0
    assert aged.path.exists()


def test_sustained_organization_isolation(tenant,retention):
    duration = int(os.environ.get('GABRIEL_GENERATED_LOAD_SECONDS','10'))
    assert 10 <= duration <= 300
    workers = 4
    barrier = Barrier(workers, timeout=30)
    accounts = []
    for i in range(workers):
        secret = secrets.token_urlsafe(24)
        org, _ = provision_organization(tenant.db.owner,'Generated organization','owner',secret)
        token = retention.login(org,'owner',secret).token
        retention.set_retention(token,10+i)
        accounts.append((str(org),token,10+i))

    def run(account):
        org,token,days = account
        barrier.wait()
        start = monotonic()
        count = 0
        while count < 40 or monotonic()-start < duration:
            snapshot = configuration_snapshot(retention,token)['snapshot']
            assert snapshot['organization_id'] == org
            assert snapshot['policies']['retention']['days'] == days
            assert not reconcile_records(retention,token)['review_required']
            count += 1
            sleep(0.15)
        return count

    with ThreadPoolExecutor(max_workers=workers) as pool:
        assert min(pool.map(run,accounts)) >= 40


def test_unconfigured_retention_does_not_imply_age(tenant,retention,evidence):
    result = reconcile_records(retention,tenant.token)
    assert result['review_required'] and result['counts']['missing_policy'] == 1
    assert result['counts']['past_floor_unheld'] == 0


@pytest.mark.parametrize('seconds,expected', [(86340,0), (86400,1), (86460,1)])
def test_reconciliation_utc_retention_boundary(tenant,retention,evidence,seconds,expected):
    from testing.gabriel_identity.test_retention_integration import historical_artifact
    _, path = historical_artifact(tenant,retention.store,evidence,days=seconds/86400)
    retention.set_retention(tenant.token,1)
    before = path.read_bytes()
    result = reconcile_records(retention,tenant.token)
    assert result['counts']['past_floor_unheld'] == expected
    assert result['changes_applied'] is False and path.read_bytes()==before
