"""Generated MCP registration and scoped read tests against real PostgreSQL."""
import secrets

import pytest

from gabriel.identity.mcp_gateway import McpGateway, McpTransport
from gabriel.identity.service import AccessDenied, provision_organization
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.vault import ProviderVault
from testing.gabriel_identity.test_identity_integration import database, tenant, owner_connection
from testing.gabriel_identity.test_vault_integration import fresh_ring

pytestmark = pytest.mark.integration


@pytest.fixture
def vault(tenant):
    return ProviderVault(tenant.db.app, fresh_ring())


@pytest.fixture
def gateway(vault):
    return McpGateway(vault)


def test_register_and_list_accept_complete_thirteen_role_scope_without_exposing_secret(tenant, vault, gateway):
    bearer = 'generated-mcp-bearer-' + secrets.token_urlsafe(32)
    row = gateway.register(tenant.token, 'generated_context', 'https://mcp.example.test/mcp', list(ROLES), bearer_token=bearer)
    rows = gateway.list(tenant.token)
    assert [item['id'] for item in rows] == [row['id']]
    assert rows[0]['roles'] == sorted(ROLES)
    assert rows[0]['status'] == 'registered' and rows[0]['tool_count'] == 0
    assert bearer not in repr(rows)
    with owner_connection(tenant.db) as conn:
        stored = conn.execute('''SELECT c.roles,s.nonce,s.ciphertext FROM gabriel_identity.mcp_connections c
            JOIN gabriel_identity.mcp_connection_secrets s ON (s.organization_id,s.connection_id)=(c.organization_id,c.id)
            WHERE c.organization_id=%s AND c.id=%s''', (tenant.org, row['id'])).fetchone()
    assert len(stored['roles']) == 13
    assert bearer.encode() not in bytes(stored['ciphertext']) and len(stored['nonce']) == 12


def test_list_is_tenant_scoped_and_viewer_cannot_read(tenant, vault, gateway):
    row = gateway.register(tenant.token, 'tenant_scope', 'https://mcp.example.test/mcp', ['alert_triage'])
    password = secrets.token_urlsafe(24)
    vault.create_member(tenant.token, 'mcp-viewer', password, 'viewer')
    viewer = vault.login(tenant.org, 'mcp-viewer', password).token
    assert [item['id'] for item in gateway.list(viewer)] == [row['id']]
    with pytest.raises(AccessDenied, match='operation_not_permitted'):
        gateway.read(viewer, row['id'], 'alert_triage', 'search_alerts', {})
    other_password = secrets.token_urlsafe(24)
    other_org, _ = provision_organization(tenant.db.owner, 'Other generated MCP tenant', 'owner', other_password)
    other = vault.login(other_org, 'owner', other_password).token
    assert gateway.list(other) == []


def test_ready_connection_read_is_scoped_and_audited_without_plaintext_export(tenant, vault, gateway, monkeypatch):
    bearer = 'generated-read-bearer-' + secrets.token_urlsafe(32)
    row = gateway.register(tenant.token, 'read_scope', 'https://mcp.example.test/mcp',
        ['alert_triage', 'malware_memory_exploit'], bearer_token=bearer)
    manifest = [{'name': 'search_alerts', 'description': 'Read alerts',
        'annotations': {'readOnlyHint': True, 'destructiveHint': False}}]
    monkeypatch.setattr(McpTransport, 'manifest', lambda transport: manifest)
    refreshed = gateway.refresh(tenant.token, row['id'])
    assert refreshed['status'] == 'ready' and refreshed['tool_count'] == 1
    calls = []

    def call(transport, tool, arguments):
        calls.append((transport.target, transport.credential, tool, arguments))
        return {'status': 'read_only_result', 'result': {'ok': True}, 'result_digest': '0' * 64,
            'raw_result_exported': False}

    monkeypatch.setattr(McpTransport, 'call', call)
    result = gateway.read(tenant.token, row['id'], 'malware_memory_exploit', 'search_alerts', {'limit': 1})
    assert result['status'] == 'read_only_result' and result['role'] == 'malware_memory_exploit'
    assert calls == [('https://mcp.example.test/mcp', bearer, 'search_alerts', {'limit': 1})]
    with pytest.raises(AccessDenied, match='mcp_connection_scope_denied'):
        gateway.read(tenant.token, row['id'], 'threat_hunting', 'search_alerts', {})
    with pytest.raises(AccessDenied, match='mcp_tool_not_admitted'):
        gateway.read(tenant.token, row['id'], 'alert_triage', 'write_alerts', {})
    with owner_connection(tenant.db) as conn:
        events = conn.execute('''SELECT event,target_id FROM gabriel_identity.audit_events
            WHERE organization_id=%s AND event LIKE 'mcp.%%' ORDER BY created_at''', (tenant.org,)).fetchall()
    assert any(event['event'] == 'mcp.read_completed' and str(event['target_id']) == row['id'] for event in events)
    assert bearer not in repr(events)
