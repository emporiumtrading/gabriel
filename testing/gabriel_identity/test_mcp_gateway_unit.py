import json

import pytest

from gabriel.identity.mcp_gateway import (McpTransport, minimize_result, normalize_endpoint,
    parse_arguments_json, safe_manifest, validate_arguments, validate_input_schema)
from gabriel.identity.model_protocol import ProbeError
from gabriel.identity.service import InvalidIdentityInput


class FakeHttpResponse:
    def __init__(self, body, content_type='application/json', status=200):
        self.body = body
        self.content_type = content_type
        self.status = status

    def getheader(self, name, default=None):
        return self.content_type if name.lower() == 'content-type' else default

    def read(self, limit):
        return self.body[:limit]


def fake_https(monkeypatch, response):
    class FakeConnection:
        def __init__(self, host, port, timeout=None, context=None):
            self.host = host
            self.port = port

        def request(self, method, path, body=None, headers=None):
            self.sent = (method, path, body, headers)

        def getresponse(self):
            return response

        def close(self):
            pass

    monkeypatch.setattr('gabriel.identity.mcp_gateway.http.client.HTTPSConnection', FakeConnection)


def test_mcp_jsonrpc_response_ids_and_errors_are_enforced(monkeypatch):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {'ok': True}}).encode()
    fake_https(monkeypatch, FakeHttpResponse(body))
    assert McpTransport('https://example.test/mcp').request('initialize')['result']['ok'] is True

    body = json.dumps({'jsonrpc': '2.0', 'id': 99, 'result': {'ok': True}}).encode()
    fake_https(monkeypatch, FakeHttpResponse(body))
    with pytest.raises(ProbeError, match='mcp_response_invalid'):
        McpTransport('https://example.test/mcp').request('initialize')

    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'generated missing method'}}).encode()
    fake_https(monkeypatch, FakeHttpResponse(body))
    with pytest.raises(ProbeError, match='mcp_jsonrpc_error'):
        McpTransport('https://example.test/mcp').request('initialize')


def test_mcp_sse_multiline_response_ignores_notifications_but_rejects_server_requests(monkeypatch):
    notification = json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progress': 1}})
    first = '{"jsonrpc":"2.0",'
    second = '"id":1,"result":{"ok":true}}'
    body = ('data: ' + notification + '\n\ndata: ' + first + '\ndata: ' + second + '\n\n').encode()
    fake_https(monkeypatch, FakeHttpResponse(body, 'text/event-stream'))
    assert McpTransport('https://example.test/mcp').request('tools/list')['result']['ok'] is True

    request = json.dumps({'jsonrpc': '2.0', 'id': 'server-1', 'method': 'sampling/createMessage', 'params': {}})
    response = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {'ok': True}})
    body = ('data: ' + request + '\n\ndata: ' + response + '\n\n').encode()
    fake_https(monkeypatch, FakeHttpResponse(body, 'text/event-stream'))
    with pytest.raises(ProbeError, match='mcp_server_requests_unsupported'):
        McpTransport('https://example.test/mcp').request('tools/list')


def test_mcp_endpoint_is_https_and_has_no_ambient_authority():
    assert normalize_endpoint('https://example.test/mcp') == 'https://example.test/mcp'
    for value in ('http://example.test/mcp', 'https://user@example.test/mcp',
                  'https://example.test/mcp?redirect=https://evil.test', 'https://example.test'):
        with pytest.raises(InvalidIdentityInput):
            normalize_endpoint(value)


def test_mcp_manifest_admits_only_explicit_read_only_tools():
    manifest = safe_manifest([
        {'name': 'search_alerts', 'description': 'Read alert metadata',
         'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}},
        {'name': 'delete_alert', 'description': 'Delete an alert',
         'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}},
        {'name': 'unknown_tool', 'description': 'Unclassified', 'annotations': {}},
        {'name': 'untyped_output', 'description': 'Read output',
         'annotations': {'readOnlyHint': True, 'destructiveHint': False},
         'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
         'outputSchema': {'type': 'object', 'properties': {'x': {'anyOf': [{'type': 'string'}]}}}},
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
            return {'result': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'serverInfo': {'name': 'generated', 'version': '1'}}}
        if method == 'tools/list' and params is None:
            return {'result': {'tools': [{'name': 'search_alerts', 'description': 'Read alerts',
                'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}], 'nextCursor': 'page-2'}}
        if method == 'tools/list' and params == {'cursor': 'page-2'}:
            return {'result': {'tools': [{'name': 'read_host', 'description': 'Read host',
                'annotations': {'readOnlyHint': True, 'destructiveHint': False}, 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}]}}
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


def test_mcp_initialize_requires_the_pinned_protocol_result(monkeypatch):
    transport = McpTransport('https://example.test/mcp')
    monkeypatch.setattr(transport, 'request', lambda method, params=None:
        {'result': {'protocolVersion': '2024-11-05', 'capabilities': {}, 'serverInfo': {'name': 'generated', 'version': '1'}}})
    with pytest.raises(ProbeError, match='mcp_initialize_invalid'):
        transport.manifest()


def test_mcp_manifest_rejects_repeated_cursor(monkeypatch):
    transport = McpTransport('https://example.test/mcp')

    def request(method, params=None):
        if method == 'initialize':
            return {'result': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'serverInfo': {'name': 'generated', 'version': '1'}}}
        return {'result': {'tools': [], 'nextCursor': 'repeat'}}

    monkeypatch.setattr(transport, 'request', request)
    monkeypatch.setattr(transport, 'notify', lambda method, params=None: None)
    with pytest.raises(ProbeError, match='mcp_tools_invalid'):
        transport.manifest()


def call_request(result):
    def request(method, params=None):
        if method == 'initialize':
            return {'result': {'protocolVersion': '2025-06-18', 'capabilities': {},
                'serverInfo': {'name': 'generated', 'version': '1'}}}
        if method == 'tools/call':
            return {'result': result}
        raise AssertionError(method)
    return request


def test_mcp_tool_error_is_not_reported_as_context(monkeypatch):
    transport = McpTransport('https://example.test/mcp')
    monkeypatch.setattr(transport, 'request', call_request(
        {'isError': True, 'content': [{'type': 'text', 'text': 'generated failure'}]}))
    monkeypatch.setattr(transport, 'notify', lambda method, params=None: None)
    with pytest.raises(ProbeError, match='mcp_tool_error'):
        transport.call('search_alerts', {})


def test_mcp_declared_output_schema_is_enforced_when_present(monkeypatch):
    transport = McpTransport('https://example.test/mcp')
    schema = {'type': 'object', 'required': ['count'], 'additionalProperties': False,
        'properties': {'count': {'type': 'integer', 'minimum': 0}}}
    monkeypatch.setattr(transport, 'notify', lambda method, params=None: None)
    monkeypatch.setattr(transport, 'request', call_request({'structuredContent': {'count': 1}, 'content': []}))
    result = transport.call('search_alerts', {}, schema)
    assert result['output_schema_validated'] is True
    monkeypatch.setattr(transport, 'request', call_request({'structuredContent': {'count': 'one'}, 'content': []}))
    with pytest.raises(ProbeError, match='mcp_tool_result_invalid'):
        transport.call('search_alerts', {}, schema)


def test_mcp_results_fail_closed_when_the_server_reflects_its_bearer(monkeypatch):
    credential = 'generated-reflected-bearer-token'
    transport = McpTransport('https://example.test/mcp', credential)
    monkeypatch.setattr(transport, 'notify', lambda method, params=None: None)
    monkeypatch.setattr(transport, 'request', call_request(
        {'structuredContent': {'count': 1}, 'content': [{'type': 'text', 'text': credential}]}))
    with pytest.raises(ProbeError, match='mcp_sensitive_result'):
        transport.call('search_alerts', {})


def test_fixed_mcp_arguments_are_bounded_json_objects():
    assert validate_arguments({'limit': 2, 'labels': ['generated'], 'nested': {'ok': True}})['limit'] == 2
    for value in ({'token': 'abc'}, {'query': 'line\nbreak'}, {'items': list(range(65))},
                  {'depth': {'a': {'b': {'c': {'d': {'e': {'f': {'g': {'h': 1}}}}}}}}}):
        with pytest.raises(InvalidIdentityInput, match='invalid_mcp_arguments'):
            validate_arguments(value)


def test_fixed_mcp_arguments_enforce_the_admitted_input_schema_subset():
    schema = {'type': 'object', 'required': ['limit'], 'additionalProperties': False,
        'properties': {
            'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5},
            'labels': {'type': 'array', 'maxItems': 2, 'items': {'type': 'string', 'maxLength': 8}},
            'window': {'type': 'string', 'maxLength': 8},
            'enabled': {'type': 'boolean'},
        }}
    assert validate_arguments({'limit': 2, 'labels': ['gen'], 'enabled': True}, schema)['limit'] == 2
    numeric = {'type': 'object', 'additionalProperties': False,
        'properties': {'value': {'type': 'number', 'const': 1}}}
    assert validate_arguments({'value': 1.0}, numeric)['value'] == 1.0
    with pytest.raises(InvalidIdentityInput, match='invalid_mcp_arguments'):
        validate_arguments({'value': True}, numeric)
    for value in ({}, {'limit': 0}, {'limit': True}, {'limit': 1.5},
                  {'limit': 1, 'labels': ['a', 'b', 'c']}, {'limit': 1, 'labels': ['too-long-label']},
                  {'limit': 1, 'unexpected': 1}, {'limit': 1, 'window': 2}):
        with pytest.raises(InvalidIdentityInput, match='invalid_mcp_arguments'):
            validate_arguments(value, schema)


def test_mcp_input_schema_validation_fails_closed_on_unsupported_or_unbounded_features():
    assert validate_input_schema({'type': 'object', 'properties': {}, 'additionalProperties': False}) is True
    assert validate_input_schema({'type': 'object', 'properties': {'x': {'type': 'integer', 'minimum': 10**1000}}, 'additionalProperties': False}) is True
    assert validate_input_schema({'type': 'object', 'additionalProperties': False, 'properties': {'rows': {'type': 'array',
        'items': {'type': 'object', 'additionalProperties': False, 'properties': {'x': {'type': 'string'}}}}}}) is True
    for schema in ({}, {'type': 'array'}, {'type': 'object', 'properties': {}},
                   {'type': 'object', 'properties': {}, 'additionalProperties': True},
                   {'type': 'object', 'properties': {'x': {'type': 'string', 'pattern': '.*'}}},
                   {'type': 'object', 'properties': {'x': {'anyOf': [{'type': 'string'}]}}},
                   {'type': 'object', 'additionalProperties': {'type': 'string'}},
                   {'type': 'object', 'properties': {'token': {'type': 'string'}}},
                   {'type': 'object', 'properties': {'x': {'type': 'number', 'enum': [1, 1.0]}}}):
        assert validate_input_schema(schema) is False


def test_fixed_mcp_argument_json_rejects_duplicate_keys_and_nonfinite_numbers():
    assert parse_arguments_json('{"limit":1}') == {'limit': 1}
    for raw in ('{"limit":1,"limit":2}', '{"limit":NaN}', '[]', '{"token":"abc"}'):
        with pytest.raises(InvalidIdentityInput, match='invalid_mcp_arguments'):
            parse_arguments_json(raw)
