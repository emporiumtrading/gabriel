"""Disposable database verification of report-only credentials."""
import secrets
from uuid import uuid4

import pytest

from gabriel.identity import report_grants as grants
from gabriel.identity.operations import organization_report
from gabriel.identity.service import (AccessDenied, AuthenticationDenied, provision_organization, migrate)
from testing.gabriel_identity.db_history import remove_v66
from testing.gabriel_identity.test_identity_integration import database, tenant, owner_connection

pytestmark = pytest.mark.integration


def test_window_bound_service_and_revocation(tenant, tmp_path):
    admin = tenant.service
    path = tmp_path/'service'
    record = grants.issue(admin, tenant.token, path, 7, 30)
    assert path.stat().st_mode & 0o777 == 0o600
    secret = path.read_text().strip()
    assert secret not in str(grants.active(admin, tenant.token))
    with pytest.raises(FileExistsError):
        grants.issue(admin, tenant.token, path, 7, 30)
    assert len(grants.active(admin, tenant.token)) == 1
    admin.logout(tenant.token)
    assert organization_report(admin, secret, 7)['report']['days'] == 7
    with pytest.raises(AccessDenied):
        organization_report(admin, secret, 30)
    with pytest.raises(AuthenticationDenied):
        admin.whoami(secret)
    with pytest.raises(AuthenticationDenied):
        grants.issue(admin, secret, tmp_path/'other', 7, 30)
    org, _ = provision_organization(tenant.db.owner, 'Other', 'owner', tenant.password)
    foreign = admin.login(org, 'owner', tenant.password).token
    with pytest.raises(AccessDenied):
        grants.revoke(admin, foreign, record['id'])
    token = admin.login(tenant.org, 'owner', tenant.password).token
    grants.revoke(admin, token, record['id'])
    assert not grants.active(admin, token)
    with pytest.raises(AccessDenied):
        organization_report(admin, secret, 7)


@pytest.mark.parametrize('change', ['inactive', 'password', 'expired', 'restore'])
def test_grant_invalidations(tenant, tmp_path, change):
    service = tenant.service
    password = secrets.token_urlsafe(24)
    user = service.create_member(tenant.token, 'reporter', password, 'admin')
    token = service.login(tenant.org, 'reporter', password).token
    path = tmp_path/'scheduled'
    grants.issue(service, token, path, 7, 30)
    if change == 'inactive':
        service.set_membership(tenant.token, user, 'admin', False)
        service.set_membership(tenant.token, user, 'admin', True)
    elif change == 'password':
        service.reset_password(tenant.token, user, secrets.token_urlsafe(24))
    elif change == 'expired':
        with owner_connection(tenant.db) as conn:
            conn.execute("""UPDATE gabriel_identity.report_grants SET issued_at=now()-interval '2 days',
                         expires_at=now()-interval '1 day' WHERE organization_id=%s""", (tenant.org,))
    else:
        from gabriel.identity.installation import retire_restored_authority
        with owner_connection(tenant.db) as conn:
            retire_restored_authority(conn)
    with pytest.raises(AccessDenied):
        organization_report(service, path.read_text().strip(), 7)


def test_existing_database_upgrade(tenant):
    with owner_connection(tenant.db) as conn:
        remove_v66(conn)
    migrate(tenant.db.owner)
    assert grants.active(tenant.service, tenant.token) == []
