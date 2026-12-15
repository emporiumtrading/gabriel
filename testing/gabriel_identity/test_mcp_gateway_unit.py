import pytest

from gabriel.identity.mcp_gateway import McpTransport, minimize_result, normalize_endpoint, safe_manifest
from gabriel.identity.model_protocol import ProbeError
from gabriel.identity.service import InvalidIdentityInput


def test_mcp_endpoint_is_https_and_has_no_ambient_authority():
    assert normalize_endpoint('https://example.test/mcp') == 'https://example.test/mcp'
    for value in ('http://example.test/mcp', 'https://user@example.test/mcp',
                  'https://example.test/mcp?redirect=https://evil.test', 'https://example.test'):
        with pytest.raises(InvalidIdentityInput):
            normalize_endpoint(value)


def test_mcp_manifest_admits_only_explicit_read_only_tools():
    manifest = safe_manifest([
        {'name': 'search_alerts', 'description': 'Read alert metadata',
         'annotations': {'readOnlyHint': True, 'destructiveHint': False}},
        {'name': 'delete_alert', 'description': 'Delete an alert',
         'annotations': {'readOnlyHint': True, 'destructiveHint': False}},
        {'name': 'unknown_tool', 'description': 'Unclassified', 'annotations': {}},
    ])
    assert [item['name'] for item in manifest] == ['search_alerts']


def test_mcp_results_are_minimized_and_bounded():
    result = minimize_result({'token': 'do-not-export', 'alert': {'id': 'a1'}, 'items': list(range(3))})
    assert result['raw_result_exported'] is False
    assert result['result']['token'] == '[hidden]'


def test_mcp_manifest_sends_initialized_notification_and_follows_pagination(monkeypatch):
    transport = McpTransport('https://example.test/mcp')
    events = []

    def request(method, params=None):
        events.append(('request', method, params))
        if method == 'initialize':
            return {'result': {'protocolVersion': '2025-06-18'}}
        if method == 'tools/list' and params is None:
            return {'result': {'tools': [{'name': 'search_alerts', 'description': 'Read alerts',
                'annotations': {'readOnlyHint': True, 'destructiveHint': False}}], 'nextCursor': 'page-2'}}
        if method == 'tools/list' and params == {'cursor': 'page-2'}:
            return {'result': {'tools': [{'name': 'read_host', 'description': 'Read host',
                'annotations': {'readOnlyHint': True, 'destructiveHint': False}}]}}
        raise AssertionError((method, params))

    def notify(method, params=None):
        events.append(('notify', method, params))

    monkeypatch.setattr(transport, 'request', request)
    monkeypatch.setattr(transport, 'notify', notify)
    assert [row['name'] for row in transport.manifest()] == ['read_host', 'search_alerts']
    assert events == [
        ('request', 'initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
            'clientInfo': {'name': 'Gabriel', 'version': 'gabriel-mcp-gateway-v1'}}),
        ('notify', 'notifications/initialized', None),
        ('request', 'tools/list', None),
        ('request', 'tools/list', {'cursor': 'page-2'}),
    ]


def test_mcp_manifest_rejects_repeated_cursor(monkeypatch):
    transport = McpTransport('https://example.test/mcp')

    def request(method, params=None):
        if method == 'initialize':
            return {'result': {}}
        return {'result': {'tools': [], 'nextCursor': 'repeat'}}

    monkeypatch.setattr(transport, 'request', request)
    monkeypatch.setattr(transport, 'notify', lambda method, params=None: None)
    with pytest.raises(ProbeError, match='mcp_tools_invalid'):
        transport.manifest()
