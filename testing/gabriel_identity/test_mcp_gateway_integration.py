"""Generated MCP registration and scoped read tests against real PostgreSQL."""
import json
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hashlib import sha256
from uuid import uuid4

import psycopg
import pytest

from gabriel.identity import investigation_tools
from gabriel.identity.mcp_gateway import McpGateway, McpTransport
from gabriel.identity.model_protocol import ProbeError
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, provision_organization
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.vault import ProviderVault
from testing.gabriel_identity.test_identity_integration import database, tenant, owner_connection
from testing.gabriel_identity.test_cases_integration import cases, case, evidence
from testing.gabriel_identity.test_specialist_analysis_integration import intake
from testing.gabriel_identity.test_vault_integration import fresh_ring
from testing.gabriel_identity.tls_lab import certificates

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


def test_list_is_tenant_scoped_and_viewer_cannot_dispatch(tenant, vault, gateway, monkeypatch):
    row = gateway.register(tenant.token, 'tenant_scope', 'https://mcp.example.test/mcp', ['alert_triage'])
    manifest = [{'name': 'search_alerts', 'description': 'Read alerts',
        'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 10}, 'labels': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 4}, 'threshold': {'type': 'number'}, 'window': {'type': 'string', 'maxLength': 64}}, 'additionalProperties': False}}]
    monkeypatch.setattr(McpTransport, 'manifest', lambda transport: manifest)
    assert gateway.refresh(tenant.token, row['id'])['status'] == 'ready'
    template = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', {}, approved=True)
    password = secrets.token_urlsafe(24)
    vault.create_member(tenant.token, 'mcp-viewer', password, 'viewer')
    viewer = vault.login(tenant.org, 'mcp-viewer', password).token
    assert [item['id'] for item in gateway.list(viewer)] == [row['id']]
    with pytest.raises(AccessDenied, match='operation_not_permitted'):
        gateway.read_template(viewer, template['id'], 'alert_triage')
    other_password = secrets.token_urlsafe(24)
    other_org, _ = provision_organization(tenant.db.owner, 'Other generated MCP tenant', 'owner', other_password)
    other = vault.login(other_org, 'owner', other_password).token
    assert gateway.list(other) == []


def ready_connection(gateway, token, monkeypatch, *, roles=('alert_triage',), bearer=None):
    row = gateway.register(token, 'generated_context', 'https://mcp.example.test/mcp', list(roles), bearer_token=bearer)
    manifest = [{'name': 'search_alerts', 'description': 'Read alerts',
        'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 10}, 'labels': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 4}, 'threshold': {'type': 'number'}, 'window': {'type': 'string', 'maxLength': 64}}, 'additionalProperties': False}}]
    monkeypatch.setattr(McpTransport, 'manifest', lambda transport: manifest)
    assert gateway.refresh(token, row['id'])['status'] == 'ready'
    return row


def test_fixed_read_templates_are_exact_replayed_scoped_and_revocable(tenant, vault, gateway, monkeypatch):
    bearer = 'generated-template-bearer-' + secrets.token_urlsafe(32)
    row = ready_connection(gateway, tenant.token, monkeypatch, bearer=bearer)
    arguments = {'limit': 1, 'labels': ['generated'], 'threshold': 1e20}
    with pytest.raises(AccessDenied, match='mcp_read_template_approval_required'):
        gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', arguments)
    with pytest.raises(InvalidIdentityInput, match='invalid_mcp_arguments'):
        gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', {'token': 'abc'}, approved=True)
    with pytest.raises(AccessDenied, match='mcp_tool_not_admitted'):
        gateway.create_template(tenant.token, row['id'], 'write_alerts_template', 'write_alerts', {}, approved=True)
    with pytest.raises(AccessDenied, match='mcp_template_arguments_not_admitted'):
        gateway.create_template(tenant.token, row['id'], 'too_broad', 'search_alerts', {'limit': 11}, approved=True)
    template = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', arguments, approved=True)
    assert template['replayed'] is False and len(template['argument_digest']) == 64
    with psycopg.connect(tenant.db.app) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute('UPDATE gabriel_identity.mcp_read_templates SET arguments=%s WHERE organization_id=%s AND id=%s',
                ('{}', tenant.org, template['id']))
    replay = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', arguments, approved=True)
    assert replay['id'] == template['id'] and replay['replayed'] is True
    with pytest.raises(AccessDenied, match='mcp_read_template_conflict'):
        gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts', {'limit': 2}, approved=True)
    listed = gateway.list_templates(tenant.token, row['id'])
    assert [item['id'] for item in listed] == [template['id']] and listed[0]['arguments'] == arguments
    password = secrets.token_urlsafe(24)
    vault.create_member(tenant.token, 'mcp-analyst', password, 'analyst')
    analyst = vault.login(tenant.org, 'mcp-analyst', password).token
    assert gateway.list_templates(analyst, row['id'])[0]['arguments'] is None
    calls = []

    def call(transport, tool, sent, output_schema=None):
        calls.append((transport.target, transport.credential, tool, sent))
        return {'status': 'read_only_result', 'result': {'ok': True}, 'result_digest': 'f' * 64,
            'raw_result_exported': False}

    monkeypatch.setattr(McpTransport, 'call', call)
    result = gateway.read_template(tenant.token, template['id'], 'alert_triage')
    assert result['status'] == 'read_only_result' and result['template_name'] == 'alert_context'
    assert calls == [('https://mcp.example.test/mcp', bearer, 'search_alerts', arguments)]
    assert type(calls[0][3]['threshold']) is float
    with pytest.raises(AccessDenied, match='mcp_connection_scope_denied'):
        gateway.read_template(tenant.token, template['id'], 'threat_hunting')

    def failed_call(transport, tool, sent, output_schema=None):
        raise ProbeError('mcp_transport_unresolved')

    monkeypatch.setattr(McpTransport, 'call', failed_call)
    with pytest.raises(ProbeError, match='mcp_transport_unresolved'):
        gateway.read_template(tenant.token, template['id'], 'alert_triage')
    with pytest.raises(AccessDenied, match='mcp_read_template_not_accessible'):
        gateway.revoke_template(tenant.token, template['id'], '0' * 64)
    revoked = gateway.revoke_template(tenant.token, template['id'], template['argument_digest'])
    assert revoked == {'id': template['id'], 'revoked': True, 'replayed': False}
    assert gateway.revoke_template(tenant.token, template['id'], template['argument_digest'])['replayed'] is True
    with pytest.raises(AccessDenied, match='mcp_connection_scope_denied'):
        gateway.read_template(tenant.token, template['id'], 'alert_triage')
    with owner_connection(tenant.db) as conn:
        count = conn.execute('SELECT count(*) AS n FROM gabriel_identity.mcp_read_templates WHERE organization_id=%s', (tenant.org,)).fetchone()['n']
        events = conn.execute('''SELECT event FROM gabriel_identity.audit_events
            WHERE organization_id=%s AND event IN ('mcp.read_template_created','mcp.read_template_revoked','mcp.read_completed','mcp.read_template_dispatched','mcp.read_template_failed')''',
            (tenant.org,)).fetchall()
    assert count == 1
    assert sorted(row['event'] for row in events) == [
        'mcp.read_completed', 'mcp.read_template_created', 'mcp.read_template_dispatched',
        'mcp.read_template_dispatched', 'mcp.read_template_failed', 'mcp.read_template_revoked']


def test_template_read_revalidates_the_current_tool_input_schema(tenant, vault, gateway, monkeypatch):
    row = ready_connection(gateway, tenant.token, monkeypatch)
    template = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts',
        {'limit': 1}, approved=True)
    tightened = [{'name': 'search_alerts', 'description': 'Read alerts',
        'annotations': {'readOnlyHint': True, 'destructiveHint': False},
        'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'string'}}, 'additionalProperties': False}}]
    monkeypatch.setattr(McpTransport, 'manifest', lambda transport: tightened)
    assert gateway.refresh(tenant.token, row['id'])['status'] == 'ready'
    with pytest.raises(AccessDenied, match='mcp_template_arguments_not_admitted'):
        gateway.read_template(tenant.token, template['id'], 'alert_triage')


def test_read_mcp_context_specialist_tool_uses_only_fixed_approved_templates(
        tenant, vault, gateway, cases, case, evidence, monkeypatch):
    _, holder = intake(tenant, cases, case, evidence, 'alert', dict(severity='high', state='open'))
    row = ready_connection(gateway, tenant.token, monkeypatch)
    template = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts',
        {'limit': 2, 'window': 'generated'}, approved=True)
    fallback = gateway.create_template(tenant.token, row['id'], 'alert_context_fallback', 'search_alerts',
        {'limit': 1, 'window': 'generated'}, approved=True)
    calls = []

    def mixed_call(transport, tool, sent, output_schema=None):
        calls.append((tool, sent))
        if sent['limit'] == 1:
            raise ProbeError('mcp_transport_unresolved')
        return {'status': 'read_only_result',
            'result': {'summary': 'Generated alert context', 'counts': {'open': 2}},
            'result_digest': 'e' * 64, 'raw_result_exported': False}

    monkeypatch.setattr(McpTransport, 'call', mixed_call)
    partial = investigation_tools.execute(cases, tenant.token, case['id'], holder['id'],
        'alert_triage', 'read_mcp_context', vault=vault)
    assert partial['result']['status'] == 'partially_available'
    assert sorted(read['status'] for read in partial['result']['reads']) == ['read_failed', 'read_only_result']

    real_read_template = McpGateway.read_template
    def no_longer_admitted(gateway, token, template_id, role):
        raise AccessDenied('mcp_connection_scope_denied')
    monkeypatch.setattr(McpGateway, 'read_template', no_longer_admitted)
    unavailable = investigation_tools.execute(cases, tenant.token, case['id'], holder['id'],
        'alert_triage', 'read_mcp_context', vault=vault)
    assert unavailable['result']['status'] == 'reads_unavailable'
    assert {read['status'] for read in unavailable['result']['reads']} == {'read_no_longer_admitted'}
    monkeypatch.setattr(McpGateway, 'read_template', real_read_template)

    def call(transport, tool, sent, output_schema=None):
        calls.append((tool, sent))
        return {'status': 'read_only_result',
            'result': {'summary': 'Generated alert context', 'counts': {'open': 2}},
            'result_digest': 'e' * 64, 'raw_result_exported': False}

    monkeypatch.setattr(McpTransport, 'call', call)
    calls.clear()
    outcome = investigation_tools.execute(cases, tenant.token, case['id'], holder['id'],
        'alert_triage', 'read_mcp_context', vault=vault)
    assert outcome['tool'] == 'read_mcp_context'
    result = outcome['result']
    assert result['status'] == 'completed' and result['raw_result_exported'] is False
    assert len(result['reads']) == 2
    primary = next(read for read in result['reads'] if read['template'] == 'alert_context')
    assert primary['result']['summary'] == 'Generated alert context'
    assert primary['source_result_digest'] == 'e' * 64
    assert primary['exported_result_digest'] == sha256(canonical(
        {'summary': 'Generated alert context', 'counts': {'open': 2}})).hexdigest()
    assert primary['source_authenticity'] == 'unverified'
    assert primary['external_actions_authorized'] is False
    assert primary['output_schema_validated'] is False
    assert sorted(calls, key=lambda item: item[1]['limit']) == [
        ('search_alerts', {'limit': 1, 'window': 'generated'}),
        ('search_alerts', {'limit': 2, 'window': 'generated'})]
    gateway.revoke_template(tenant.token, template['id'], template['argument_digest'])
    gateway.revoke_template(tenant.token, fallback['id'], fallback['argument_digest'])
    calls.clear()
    revoked = investigation_tools.execute(cases, tenant.token, case['id'], holder['id'],
        'alert_triage', 'read_mcp_context', vault=vault)
    assert revoked['result']['status'] == 'no_admitted_templates' and calls == []


def test_live_https_mcp_lab_completes_handshake_session_bearer_and_typed_read(tmp_path, tenant, vault, gateway, monkeypatch):
    paths = certificates(tmp_path)
    bearer = 'generated-live-mcp-' + secrets.token_urlsafe(32)
    records, server_errors = [], []
    input_schema = {'type': 'object', 'additionalProperties': False,
        'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5},
            'window': {'type': 'string', 'maxLength': 16}}}
    output_schema = {'type': 'object', 'additionalProperties': False, 'required': ['count'],
        'properties': {'count': {'type': 'integer', 'minimum': 0},
            'summary': {'type': 'string', 'maxLength': 64}}}
    manifest = [{'name': 'search_alerts', 'description': 'Read alerts',
        'annotations': {'readOnlyHint': True, 'destructiveHint': False},
        'inputSchema': input_schema, 'outputSchema': output_schema}]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def reply(self, status, payload=None, session=False):
            body = b'' if payload is None else json.dumps(payload, separators=(',', ':')).encode()
            self.send_response(status)
            if payload is not None:
                self.send_header('Content-Type', 'application/json')
            if session:
                self.send_header('Mcp-Session-Id', 'generated-mcp-session')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self):
            try:
                length = int(self.headers.get('Content-Length', '0'))
                payload = json.loads(self.rfile.read(length))
                records.append({'path': self.path, 'payload': payload,
                    'authorization': self.headers.get('Authorization'),
                    'session': self.headers.get('Mcp-Session-Id')})
                if self.path != '/mcp':
                    server_errors.append('unexpected_path')
                    self.reply(404, {'jsonrpc': '2.0', 'id': payload.get('id'), 'error': {'code': -32600, 'message': 'generated bad path'}})
                    return
                method = payload.get('method')
                if method == 'initialize':
                    self.reply(200, {'jsonrpc': '2.0', 'id': payload['id'],
                        'result': {'protocolVersion': '2025-06-18', 'capabilities': {'tools': {}},
                            'serverInfo': {'name': 'generated-mcp-lab', 'version': '1'}}}, session=True)
                elif method == 'notifications/initialized':
                    self.reply(202)
                elif method == 'tools/list':
                    if payload.get('id') != 2:
                        server_errors.append('tools_list_uninitialized_or_wrong_id')
                    self.reply(200, {'jsonrpc': '2.0', 'id': payload['id'], 'result': {'tools': manifest}})
                elif method == 'tools/call':
                    params = payload.get('params')
                    if (self.headers.get('Authorization') != 'Bearer ' + bearer
                            or self.headers.get('Mcp-Session-Id') != 'generated-mcp-session'):
                        server_errors.append('tool_call_missing_exact_authority')
                    if params != {'name': 'search_alerts', 'arguments': {'limit': 2, 'window': 'generated'}}:
                        server_errors.append('tool_call_parameters_mismatch')
                        self.reply(200, {'jsonrpc': '2.0', 'id': payload['id'],
                            'error': {'code': -32602, 'message': 'generated invalid params'}})
                        return
                    self.reply(200, {'jsonrpc': '2.0', 'id': payload['id'], 'result': {
                        'structuredContent': {'count': 2, 'summary': 'Generated typed alerts'},
                        'content': [{'type': 'text', 'text': 'generated readable summary'}]}})
                else:
                    server_errors.append('unexpected_method')
                    self.reply(200, {'jsonrpc': '2.0', 'id': payload.get('id'),
                        'error': {'code': -32601, 'message': 'generated missing method'}})
            except (ValueError, KeyError, TypeError) as exc:
                server_errors.append(type(exc).__name__)
                self.reply(400, {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': 'generated parse error'}})

    server = ThreadingHTTPServer(('localhost', 0), Handler)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(str(paths['server.pem']), str(paths['server.key']))
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()
    default_context = ssl.create_default_context
    monkeypatch.setattr(ssl, 'create_default_context', lambda: default_context(cafile=str(paths['ca.pem'])))
    try:
        endpoint = 'https://localhost:' + str(server.server_address[1]) + '/mcp'
        row = gateway.register(tenant.token, 'live_generated_mcp', endpoint, ['alert_triage'], bearer_token=bearer)
        refreshed = gateway.refresh(tenant.token, row['id'])
        assert refreshed['status'] == 'ready' and refreshed['tool_count'] == 1
        template = gateway.create_template(tenant.token, row['id'], 'alert_context', 'search_alerts',
            {'limit': 2, 'window': 'generated'}, approved=True)
        result = gateway.read_template(tenant.token, template['id'], 'alert_triage')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert server_errors == []
    methods = [record['payload']['method'] for record in records]
    assert methods == ['initialize', 'notifications/initialized', 'tools/list',
        'initialize', 'notifications/initialized', 'tools/call']
    assert records[-1]['authorization'] == 'Bearer ' + bearer
    assert records[-1]['session'] == 'generated-mcp-session'
    assert result['status'] == 'read_only_result' and result['output_schema_validated'] is True
    assert result['result']['structuredContent'] == {'count': 2, 'summary': 'Generated typed alerts'}
    assert bearer not in repr(result)
