"""Fail-closed, read-only MCP gateway for role-scoped specialist context.

The gateway is deliberately narrower than a general MCP client: HTTPS only,
no redirects, bearer credentials stay encrypted, only explicitly read-only
tools are admitted, and results cross the boundary as bounded typed summaries.
"""
import http.client
from hashlib import sha256
import json
import math
import os
import re
import ssl
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from gabriel.identity.evidence_store import canonical
from gabriel.identity.model_protocol import ProbeError, decode
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, connection
from gabriel.identity.specialist_contracts import ROLES, role_name
from gabriel.identity.vault import ProviderCredential, ProviderVault, SecretUnavailable, _secret

VERSION = 'gabriel-mcp-gateway-v1'
PROTOCOL_VERSION = '2025-06-18'
MAX_MANIFEST_TOOLS = 128
MAX_RESULT_BYTES = 16384
MAX_ARGUMENT_BYTES = 4096
NAME = re.compile(r'[a-z][a-z0-9_.-]{2,63}')
DENY_WORDS = re.compile(r'(?:write|delete|destroy|remove|create|update|modify|execute|run|send|close|disable|enable|rotate|reset|install|uninstall|publish|revoke)', re.I)
SENSITIVE_KEY = re.compile(r'(?:password|passwd|secret|token|cookie|authorization|credential|private[_-]?key|api[_-]?key)', re.I)
SCHEMA_TYPES = frozenset({'object','array','string','integer','number','boolean','null'})
SCHEMA_KEYS = frozenset({'type','properties','required','additionalProperties','items','enum','const','minLength','maxLength','minimum','maximum','minItems','maxItems','description','title'})
MAX_SCHEMA_BYTES = 2048


def normalize_endpoint(value):
    if not isinstance(value, str) or len(value) > 512 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise InvalidIdentityInput('invalid_mcp_endpoint')
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.netloc != parsed.netloc.lower() or '\\' in value or '%' in value
            or not parsed.path or not parsed.path.startswith('/') or parsed.path == '//'):
        raise InvalidIdentityInput('invalid_mcp_endpoint')
    try:
        port = parsed.port
    except ValueError:
        raise InvalidIdentityInput('invalid_mcp_endpoint') from None
    if port is not None and not 1 <= port <= 65535:
        raise InvalidIdentityInput('invalid_mcp_endpoint')
    return 'https://' + parsed.netloc + parsed.path


def _roles(value):
    if isinstance(value, str):
        value = [v.strip() for v in value.split(',') if v.strip()]
    if not isinstance(value, (list, tuple, set)) or not 1 <= len(value) <= len(ROLES):
        raise InvalidIdentityInput('invalid_mcp_roles')
    result = sorted(set(value))
    if len(result) != len(value) or any(v not in ROLES for v in result):
        raise InvalidIdentityInput('invalid_mcp_roles')
    return result


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise InvalidIdentityInput('invalid_mcp_name')
    return value


def _json_equal(left, right):
    def numeric(value):
        return type(value) in {int, float} and not isinstance(value, bool)
    if numeric(left) and numeric(right):
        return left == right
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(_json_equal(left[key], right[key]) for key in left)
    if type(left) is list:
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def validate_input_schema(schema):
    """Validate the bounded JSON-Schema subset Gabriel can enforce exactly."""
    try:
        if type(schema) is not dict or len(canonical(schema)) > MAX_SCHEMA_BYTES or schema.get('type') != 'object':
            return False

        def bounded_json(value):
            return len(canonical(value)) <= 256

        def valid(node, depth):
            if type(node) is not dict or depth > 5 or set(node) - SCHEMA_KEYS:
                return False
            kind = node.get('type')
            if kind not in SCHEMA_TYPES:
                return False
            if 'description' in node and (not isinstance(node['description'], str) or len(node['description']) > 256):
                return False
            if 'title' in node and (not isinstance(node['title'], str) or len(node['title']) > 128):
                return False
            if 'const' in node and not bounded_json(node['const']):
                return False
            if 'enum' in node:
                values = node['enum']
                if (not isinstance(values, list) or not 1 <= len(values) <= 32
                        or any(not bounded_json(item) for item in values)
                        or any(_json_equal(values[index], values[other])
                               for index in range(len(values)) for other in range(index + 1, len(values)))):
                    return False
            for key in ('minimum', 'maximum'):
                if key in node and ((type(node[key]) not in {int, float}) or isinstance(node[key], bool)
                        or (type(node[key]) is float and not math.isfinite(node[key]))):
                    return False
            if 'minimum' in node and 'maximum' in node and node['minimum'] > node['maximum']:
                return False
            for minimum, maximum, limit in (('minLength', 'maxLength', 512), ('minItems', 'maxItems', 64)):
                for key in (minimum, maximum):
                    if key in node and (type(node[key]) is not int or not 0 <= node[key] <= limit):
                        return False
                if minimum in node and maximum in node and node[minimum] > node[maximum]:
                    return False
            if kind == 'object':
                properties = node.get('properties', {})
                if type(properties) is not dict or len(properties) > 32 or node.get('additionalProperties') is not False:
                    return False
                if any(not isinstance(key, str) or not 1 <= len(key) <= 128 or SENSITIVE_KEY.search(key) for key in properties):
                    return False
                required = node.get('required', [])
                if (not isinstance(required, list) or len(required) > 32
                        or any(not isinstance(key, str) or key not in properties for key in required)
                        or len(set(required)) != len(required)):
                    return False
                if 'additionalProperties' in node and type(node['additionalProperties']) is not bool:
                    return False
                if any(not valid(child, depth + 1) for child in properties.values()):
                    return False
            if kind == 'array' and 'items' in node and not valid(node['items'], depth + 1):
                return False
            return True

        return valid(schema, 0)
    except (TypeError, ValueError, RecursionError):
        return False


def _json_kind(value):
    if value is None:
        return 'null'
    if type(value) is bool:
        return 'boolean'
    if type(value) is int:
        return 'integer'
    if type(value) is float:
        return 'number'
    if type(value) is str:
        return 'string'
    if type(value) is list:
        return 'array'
    if type(value) is dict:
        return 'object'
    return 'unsupported'


def _validate_schema_value(value, schema, depth=0):
    if depth > 8:
        raise InvalidIdentityInput('invalid_mcp_arguments')
    expected = schema.get('type')
    actual = _json_kind(value)
    if actual != expected and not (expected == 'number' and actual == 'integer'):
        raise InvalidIdentityInput('invalid_mcp_arguments')
    if 'const' in schema and not _json_equal(value, schema['const']):
        raise InvalidIdentityInput('invalid_mcp_arguments')
    if 'enum' in schema and not any(_json_equal(value, option) for option in schema['enum']):
        raise InvalidIdentityInput('invalid_mcp_arguments')
    if actual in {'integer', 'number'}:
        if 'minimum' in schema and value < schema['minimum']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
        if 'maximum' in schema and value > schema['maximum']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
    if actual == 'string':
        if 'minLength' in schema and len(value) < schema['minLength']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
        if 'maxLength' in schema and len(value) > schema['maxLength']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
    if actual == 'array':
        if 'minItems' in schema and len(value) < schema['minItems']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
        if 'maxItems' in schema and len(value) > schema['maxItems']:
            raise InvalidIdentityInput('invalid_mcp_arguments')
        if 'items' in schema:
            for child in value:
                _validate_schema_value(child, schema['items'], depth + 1)
    if actual == 'object':
        properties = schema.get('properties', {})
        for key in schema.get('required', []):
            if key not in value:
                raise InvalidIdentityInput('invalid_mcp_arguments')
        if schema.get('additionalProperties') is False and any(key not in properties for key in value):
            raise InvalidIdentityInput('invalid_mcp_arguments')
        for key, child_schema in properties.items():
            if key in value:
                _validate_schema_value(value[key], child_schema, depth + 1)


def validate_arguments(value, schema=None):
    """Validate the fixed administrator-approved argument object sent to one MCP tool."""
    if type(value) is not dict:
        raise InvalidIdentityInput('invalid_mcp_arguments')
    count = 0

    def walk(item, depth, key=''):
        nonlocal count
        count += 1
        if count > 128 or depth > 8:
            raise InvalidIdentityInput('invalid_mcp_arguments')
        if isinstance(item, dict):
            if len(item) > 64:
                raise InvalidIdentityInput('invalid_mcp_arguments')
            for child_key, child in item.items():
                if (not isinstance(child_key, str) or not 1 <= len(child_key) <= 128
                        or any(ord(c) < 32 or ord(c) == 127 for c in child_key)
                        or SENSITIVE_KEY.search(child_key)):
                    raise InvalidIdentityInput('invalid_mcp_arguments')
                walk(child, depth + 1, child_key)
        elif isinstance(item, list):
            if len(item) > 64:
                raise InvalidIdentityInput('invalid_mcp_arguments')
            for child in item:
                walk(child, depth + 1, key)
        elif isinstance(item, str):
            if len(item) > 512 or len(item.encode('utf-8')) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in item):
                raise InvalidIdentityInput('invalid_mcp_arguments')
        elif isinstance(item, bool) or item is None or type(item) is int:
            pass
        elif type(item) is float:
            if not math.isfinite(item):
                raise InvalidIdentityInput('invalid_mcp_arguments')
        else:
            raise InvalidIdentityInput('invalid_mcp_arguments')

    walk(value, 0)
    try:
        encoded = canonical(value)
    except (TypeError, ValueError, RecursionError):
        raise InvalidIdentityInput('invalid_mcp_arguments') from None
    if len(encoded) > MAX_ARGUMENT_BYTES:
        raise InvalidIdentityInput('invalid_mcp_arguments')
    if schema is not None:
        if not validate_input_schema(schema):
            raise InvalidIdentityInput('invalid_mcp_arguments')
        _validate_schema_value(value, schema)
    return value

def _argument_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError


def parse_arguments_json(raw):
    if not isinstance(raw, str) or not 1 <= len(raw.encode('utf-8')) <= MAX_ARGUMENT_BYTES:
        raise InvalidIdentityInput('invalid_mcp_arguments')
    try:
        value = json.loads(raw, object_pairs_hook=_argument_pairs, parse_constant=_reject_constant)
    except (ValueError, TypeError, RecursionError):
        raise InvalidIdentityInput('invalid_mcp_arguments') from None
    return validate_arguments(value)


def stored_arguments(raw):
    try:
        return parse_arguments_json(raw)
    except InvalidIdentityInput:
        raise AccessDenied('mcp_read_template_integrity_failed') from None


def argument_digest(arguments):
    return sha256(canonical(validate_arguments(arguments))).hexdigest()


def _aad(row, key_id):
    return canonical([VERSION, str(row['organization_id']), str(row['id']), row['revision'], key_id])


def _credential(value):
    secret = value.reveal() if isinstance(value, ProviderCredential) else value
    if not isinstance(secret, str) or not 1 <= len(secret.encode('utf-8')) <= 8192:
        raise InvalidIdentityInput('invalid_mcp_credential')
    if any(ord(c) < 32 or ord(c) == 127 for c in secret):
        raise InvalidIdentityInput('invalid_mcp_credential')
    return secret


def _safe_tool(row):
    if not isinstance(row, dict) or not isinstance(row.get('name'), str) or not NAME.fullmatch(row['name']):
        return None
    description = row.get('description', '')
    if not isinstance(description, str) or len(description) > 512 or any(ord(c) < 32 and c not in '\t\n' for c in description):
        return None
    annotations = row.get('annotations') if isinstance(row.get('annotations'), dict) else {}
    # Annotation values are untrusted, but absence is not safe enough for an
    # external agent.  Only an explicit read-only declaration is admitted.
    if annotations.get('readOnlyHint') is not True or annotations.get('destructiveHint') is True:
        return None
    if DENY_WORDS.search(row['name']) or DENY_WORDS.search(description):
        return None
    schema = row.get('inputSchema')
    output_schema = row.get('outputSchema')
    if not validate_input_schema(schema) or (output_schema is not None and not validate_input_schema(output_schema)):
        return None
    admitted = dict(name=row['name'], description=description[:512], annotations=dict(readOnlyHint=True, destructiveHint=False),
        inputSchema=schema)
    if output_schema is not None:
        admitted['outputSchema'] = output_schema
    return admitted


def safe_manifest(tools):
    if not isinstance(tools, list) or len(tools) > MAX_MANIFEST_TOOLS:
        raise ProbeError('mcp_manifest_invalid')
    result = []
    seen = set()
    for tool in tools:
        safe = _safe_tool(tool)
        if safe and safe['name'] not in seen:
            seen.add(safe['name'])
            result.append(safe)
    return sorted(result, key=lambda row: row['name'])


def _minimize(value, *, key=''):
    if SENSITIVE_KEY.search(key):
        return '[hidden]'
    if isinstance(value, dict):
        return {str(k)[:64]: _minimize(v, key=str(k)) for k, v in list(value.items())[:64]
                if isinstance(k, str) and len(k) <= 128}
    if isinstance(value, list):
        return [_minimize(v, key=key) for v in value[:64]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str):
            return value[:512]
        return value
    return None


def _contains_string(value, needle):
    if isinstance(value, str):
        return needle in value
    if isinstance(value, dict):
        return any(_contains_string(key, needle) or _contains_string(child, needle) for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_string(child, needle) for child in value)
    return False


def minimize_result(value):
    minimized = _minimize(value)
    encoded = canonical(minimized)
    if len(encoded) > MAX_RESULT_BYTES:
        return dict(status='result_too_large', result_digest=sha256(encoded).hexdigest(), raw_result_exported=False)
    return dict(status='read_only_result', result=minimized, result_digest=sha256(encoded).hexdigest(), raw_result_exported=False)


def _sse_events(raw):
    events, data = [], []
    for line in raw.decode('utf-8').splitlines():
        line = line[:-1] if line.endswith('\r') else line
        if not line:
            if data:
                events.append('\n'.join(data))
                data = []
            continue
        if line.startswith(':'):
            continue
        if line.startswith('data:'):
            value = line[5:]
            data.append(value[1:] if value.startswith(' ') else value)
    if data:
        events.append('\n'.join(data))
    return events


def _validate_reply(reply, expected_id):
    if not isinstance(reply, dict) or reply.get('jsonrpc') != '2.0' or reply.get('id') != expected_id:
        raise ProbeError('mcp_response_invalid')
    if 'error' in reply:
        error = reply['error']
        if (not isinstance(error, dict) or type(error.get('code')) is not int
                or isinstance(error.get('code'), bool) or not isinstance(error.get('message'), str)):
            raise ProbeError('mcp_response_invalid')
        raise ProbeError('mcp_jsonrpc_error')
    if 'result' not in reply:
        raise ProbeError('mcp_response_invalid')
    return reply


def _sse_reply(raw, expected_id):
    events = _sse_events(raw)
    if not events:
        raise ProbeError('mcp_event_missing')
    reply = None
    for event in events:
        candidate = decode(event.encode('utf-8'))
        if not isinstance(candidate, dict) or candidate.get('jsonrpc') != '2.0':
            raise ProbeError('mcp_response_invalid')
        if 'method' in candidate:
            if 'id' in candidate:
                raise ProbeError('mcp_server_requests_unsupported')
            continue
        validated = _validate_reply(candidate, expected_id)
        if reply is not None:
            raise ProbeError('mcp_response_invalid')
        reply = validated
    if reply is None:
        raise ProbeError('mcp_response_missing')
    return reply


class McpTransport:
    def __init__(self, target, credential=None):
        self.target = normalize_endpoint(target)
        self.credential = _credential(credential) if credential is not None else None
        parsed = urlsplit(self.target)
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.path = parsed.path
        self.session_id = None
        self._request_id = 0
        self._initialized = False

    def request(self, method, params=None, *, notification=False):
        payload = dict(jsonrpc='2.0', method=method)
        if not notification:
            self._request_id += 1
            payload['id'] = self._request_id
        if params is not None:
            payload['params'] = params
        body = canonical(payload)
        if len(body) > 8192:
            raise ProbeError('mcp_request_limit')
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
        if self.credential:
            headers['Authorization'] = 'Bearer ' + self.credential
        if self.session_id:
            headers['Mcp-Session-Id'] = self.session_id
        client = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=ssl.create_default_context())
        try:
            client.request('POST', self.path, body=body, headers=headers)
            response = client.getresponse()
            if response.status not in {200, 202}:
                raise ProbeError('mcp_http_' + str(response.status))
            self.session_id = response.getheader('Mcp-Session-Id') or self.session_id
            raw = response.read(MAX_RESULT_BYTES + 1)
            if len(raw) > MAX_RESULT_BYTES:
                raise ProbeError('mcp_response_limit')
            content_type = response.getheader('Content-Type', '').lower()
            if notification:
                return {}
            if 'text/event-stream' in content_type:
                reply = _sse_reply(raw, self._request_id)
            else:
                if 'application/json' not in content_type:
                    raise ProbeError('mcp_content_type_invalid')
                reply = _validate_reply(decode(raw), self._request_id)
            if self.credential and _contains_string(reply, self.credential):
                raise ProbeError('mcp_sensitive_result')
            return reply
        except ProbeError:
            raise
        except (OSError, http.client.HTTPException, UnicodeError, ValueError, RecursionError):
            raise ProbeError('mcp_transport_unresolved') from None
        finally:
            client.close()

    def notify(self, method, params=None):
        return self.request(method, params, notification=True)

    def initialize(self):
        if self._initialized:
            return
        initialize = self.request('initialize', dict(protocolVersion=PROTOCOL_VERSION, capabilities={},
            clientInfo=dict(name='Gabriel', version=VERSION)))
        result = initialize.get('result') if isinstance(initialize, dict) else None
        server_info = result.get('serverInfo') if isinstance(result, dict) else None
        if (not isinstance(result, dict) or result.get('protocolVersion') != PROTOCOL_VERSION
                or not isinstance(result.get('capabilities'), dict)
                or not isinstance(server_info, dict) or not isinstance(server_info.get('name'), str)
                or not isinstance(server_info.get('version'), str)):
            raise ProbeError('mcp_initialize_invalid')
        self.notify('notifications/initialized')
        self._initialized = True

    def manifest(self):
        self.initialize()
        tools = []
        cursor = None
        seen_cursors = set()
        for _ in range(16):
            params = None if cursor is None else dict(cursor=cursor)
            listing = self.request('tools/list', params)
            if not isinstance(listing, dict) or not isinstance(listing.get('result'), dict):
                raise ProbeError('mcp_tools_invalid')
            page = listing['result'].get('tools')
            if not isinstance(page, list):
                raise ProbeError('mcp_tools_invalid')
            tools.extend(page)
            if len(tools) > MAX_MANIFEST_TOOLS:
                raise ProbeError('mcp_manifest_invalid')
            next_cursor = listing['result'].get('nextCursor')
            if next_cursor is None or next_cursor == '':
                return safe_manifest(tools)
            if (not isinstance(next_cursor, str) or len(next_cursor) > 256
                    or any(ord(c) < 32 or ord(c) == 127 for c in next_cursor)
                    or next_cursor in seen_cursors):
                raise ProbeError('mcp_tools_invalid')
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        raise ProbeError('mcp_pagination_limit')

    def call(self, tool, arguments, output_schema=None):
        if not isinstance(arguments, dict) or len(canonical(arguments)) > MAX_ARGUMENT_BYTES:
            raise ProbeError('mcp_argument_limit')
        self.initialize()
        reply = self.request('tools/call', dict(name=tool, arguments=arguments))
        if not isinstance(reply, dict) or not isinstance(reply.get('result'), dict):
            raise ProbeError('mcp_tool_result_invalid')
        result = reply['result']
        if self.credential and _contains_string(result, self.credential):
            raise ProbeError('mcp_sensitive_result')
        if result.get('isError') is True:
            raise ProbeError('mcp_tool_error')
        if 'isError' in result and result['isError'] is not False:
            raise ProbeError('mcp_tool_result_invalid')
        if output_schema is not None:
            if not validate_input_schema(output_schema):
                raise ProbeError('mcp_tool_result_invalid')
            try:
                _validate_schema_value(result.get('structuredContent'), output_schema)
            except InvalidIdentityInput:
                raise ProbeError('mcp_tool_result_invalid') from None
        minimized = minimize_result(result)
        minimized['output_schema_validated'] = output_schema is not None
        return minimized


class McpGateway:
    def __init__(self, vault):
        if not isinstance(vault, ProviderVault):
            raise ValueError('provider_vault_required')
        self.vault = vault

    def _operator(self, conn, token, *, write=False):
        principal = self.vault._principal(conn, token, lock=True)
        if write and principal.role not in {'owner','admin','analyst'}:
            raise AccessDenied('operation_not_permitted')
        return principal

    def _secret(self, conn, row):
        secret = conn.execute('''SELECT * FROM gabriel_identity.mcp_connection_secrets
            WHERE organization_id=%s AND connection_id=%s AND revoked_at IS NULL''',
            (row['organization_id'], row['id'])).fetchone()
        if not secret:
            return None
        try:
            self.vault._register_key(conn, secret['key_id'])
            return AESGCM(self.vault._ring._key(secret['key_id'])).decrypt(
                bytes(secret['nonce']), bytes(secret['ciphertext']), _aad(dict(secret,id=secret['connection_id']), secret['key_id'])).decode('utf-8')
        except (InvalidTag, UnicodeError, ValueError, TypeError):
            raise SecretUnavailable('mcp_secret_integrity_failed') from None

    def register(self, token, name, target, roles, *, bearer_token=None):
        name, target, roles = _name(name), normalize_endpoint(target), _roles(roles)
        if bearer_token is not None:
            bearer_token = _credential(bearer_token)
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            self.vault._active(conn, principal)
            if conn.execute('SELECT 1 FROM gabriel_identity.mcp_connections WHERE organization_id=%s AND name=%s', (principal.organization_id, name)).fetchone():
                raise AccessDenied('mcp_name_already_registered')
            connection_id = uuid4()
            row = conn.execute('''INSERT INTO gabriel_identity.mcp_connections
                (organization_id,id,name,endpoint,roles,auth_mode,tool_manifest,created_by)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *''',
                (principal.organization_id, connection_id, name, target, roles,
                 'bearer' if bearer_token else 'none', json.dumps([]), principal.user_id)).fetchone()
            if bearer_token:
                key_id, nonce = self.vault._ring.active, os.urandom(12)
                self.vault._register_key(conn, key_id)
                ciphertext = AESGCM(self.vault._ring._key(key_id)).encrypt(nonce, bearer_token.encode('utf-8'), _aad(dict(row, revision=1), key_id))
                conn.execute('''INSERT INTO gabriel_identity.mcp_connection_secrets
                    (organization_id,connection_id,revision,key_id,nonce,ciphertext,updated_by)
                    VALUES (%s,%s,1,%s,%s,%s,%s)''',
                    (principal.organization_id, connection_id, key_id, nonce, ciphertext, principal.user_id))
            _audit(conn, 'mcp.connection_registered', principal, connection_id)
        return dict(id=str(connection_id), name=name, endpoint=target, roles=roles, status='registered')

    def list(self, token):
        with connection(self.vault._dsn) as conn:
            principal = self._operator(conn, token)
            rows = conn.execute('''SELECT id,name,endpoint,roles,auth_mode,status,tool_manifest,tool_manifest_digest,
                    checked_at,created_at,revoked_at FROM gabriel_identity.mcp_connections
                WHERE organization_id=%s ORDER BY name LIMIT 64''', (principal.organization_id,)).fetchall()
            include_manifest = principal.role in {'owner','admin'}
            return [dict(id=str(row['id']), name=row['name'], endpoint=row['endpoint'], roles=list(row['roles']),
                auth_mode=row['auth_mode'], status=row['status'], tool_count=len(row['tool_manifest'] or []),
                tools=[tool['name'] for tool in (row['tool_manifest'] or [])],
                tool_manifest=(row['tool_manifest'] or []) if include_manifest else [],
                tool_manifest_digest=row['tool_manifest_digest'], checked_at=row['checked_at'].isoformat() if row['checked_at'] else None,
                revoked=bool(row['revoked_at'])) for row in rows]

    def refresh(self, token, connection_id):
        connection_id = str(connection_id)
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            row = conn.execute('''SELECT * FROM gabriel_identity.mcp_connections
                WHERE organization_id=%s AND id=%s AND revoked_at IS NULL FOR UPDATE''',
                (principal.organization_id, connection_id)).fetchone()
            if not row:
                raise AccessDenied('mcp_connection_not_accessible')
            secret = self._secret(conn, row)
        try:
            manifest = McpTransport(row['endpoint'], secret).manifest()
            status, error = ('ready' if manifest else 'degraded'), None
        except ProbeError as exc:
            manifest, status, error = [], 'degraded', exc.code
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            digest = sha256(canonical(manifest)).hexdigest()
            conn.execute('''UPDATE gabriel_identity.mcp_connections SET tool_manifest=%s,tool_manifest_digest=%s,
                    status=%s,last_error=%s,checked_at=clock_timestamp(),updated_at=clock_timestamp(),updated_by=%s
                WHERE organization_id=%s AND id=%s AND revoked_at IS NULL''',
                (json.dumps(manifest), digest, status, error, principal.user_id, principal.organization_id, connection_id))
            _audit(conn, 'mcp.manifest_refreshed', principal, connection_id)
        return dict(id=connection_id, status=status, tool_count=len(manifest), tool_manifest_digest=digest, error=error)

    def revoke(self, token, connection_id):
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            row = conn.execute('''UPDATE gabriel_identity.mcp_connections SET status='revoked',revoked_at=clock_timestamp(),
                    updated_at=clock_timestamp(),updated_by=%s WHERE organization_id=%s AND id=%s AND revoked_at IS NULL RETURNING id''',
                (principal.user_id, principal.organization_id, str(connection_id))).fetchone()
            if not row:
                raise AccessDenied('mcp_connection_not_accessible')
            conn.execute('UPDATE gabriel_identity.mcp_connection_secrets SET revoked_at=clock_timestamp() WHERE organization_id=%s AND connection_id=%s', (principal.organization_id, row['id']))
            _audit(conn, 'mcp.connection_revoked', principal, row['id'])

    def create_template(self, token, connection_id, name, tool, arguments, *, approved=False):
        if approved is not True:
            raise AccessDenied('mcp_read_template_approval_required')
        name, tool, arguments = _name(name), _name(tool), validate_arguments(arguments)
        digest = argument_digest(arguments)
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            connection_row = conn.execute('''SELECT * FROM gabriel_identity.mcp_connections
                WHERE organization_id=%s AND id=%s AND revoked_at IS NULL FOR UPDATE''',
                (principal.organization_id, str(connection_id))).fetchone()
            if not connection_row or connection_row['status'] != 'ready':
                raise AccessDenied('mcp_connection_scope_denied')
            admitted = next((item for item in connection_row['tool_manifest'] if item.get('name') == tool), None)
            if not admitted or not admitted.get('annotations', {}).get('readOnlyHint'):
                raise AccessDenied('mcp_tool_not_admitted')
            try:
                validate_arguments(arguments, admitted.get('inputSchema'))
            except InvalidIdentityInput:
                raise AccessDenied('mcp_template_arguments_not_admitted') from None
            existing = conn.execute('''SELECT * FROM gabriel_identity.mcp_read_templates
                WHERE organization_id=%s AND connection_id=%s AND name=%s''',
                (principal.organization_id, connection_row['id'], name)).fetchone()
            if existing:
                if (existing['tool'] == tool and existing['argument_digest'] == digest
                        and existing['revoked_at'] is None):
                    return dict(id=str(existing['id']), connection_id=str(connection_row['id']), name=name,
                        tool=tool, argument_digest=digest, replayed=True)
                raise AccessDenied('mcp_read_template_conflict')
            count = conn.execute('''SELECT count(*) AS n FROM gabriel_identity.mcp_read_templates
                WHERE organization_id=%s AND connection_id=%s AND revoked_at IS NULL''',
                (principal.organization_id, connection_row['id'])).fetchone()['n']
            if count >= 8:
                raise AccessDenied('mcp_read_template_limit')
            template_id = uuid4()
            inserted = conn.execute('''INSERT INTO gabriel_identity.mcp_read_templates
                (organization_id,connection_id,id,name,tool,arguments,argument_digest,created_by)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (organization_id,connection_id,name) DO NOTHING RETURNING id''',
                (principal.organization_id, connection_row['id'], template_id, name, tool,
                 canonical(arguments).decode('utf-8'), digest, principal.user_id)).fetchone()
            if not inserted:
                existing = conn.execute('''SELECT * FROM gabriel_identity.mcp_read_templates
                    WHERE organization_id=%s AND connection_id=%s AND name=%s''',
                    (principal.organization_id, connection_row['id'], name)).fetchone()
                if (existing and existing['tool'] == tool and existing['argument_digest'] == digest
                        and existing['revoked_at'] is None):
                    return dict(id=str(existing['id']), connection_id=str(connection_row['id']), name=name,
                        tool=tool, argument_digest=digest, replayed=True)
                raise AccessDenied('mcp_read_template_conflict')
            _audit(conn, 'mcp.read_template_created', principal, template_id)
        return dict(id=str(template_id), connection_id=str(connection_row['id']), name=name,
            tool=tool, argument_digest=digest, replayed=False)

    def list_templates(self, token, connection_id=None):
        with connection(self.vault._dsn) as conn:
            principal = self._operator(conn, token)
            clauses = ['t.organization_id=%s']
            params = [principal.organization_id]
            if connection_id is not None:
                clauses.append('t.connection_id=%s')
                params.append(str(connection_id))
            rows = conn.execute('''SELECT t.*,c.name AS connection_name,c.status AS connection_status,c.revoked_at AS connection_revoked_at FROM gabriel_identity.mcp_read_templates t
                JOIN gabriel_identity.mcp_connections c ON (c.organization_id,c.id)=(t.organization_id,t.connection_id)
                WHERE ''' + ' AND '.join(clauses) + ' ORDER BY c.name,t.name LIMIT 128', params).fetchall()
            include_arguments = principal.role in {'owner','admin'}
            return [dict(id=str(row['id']), connection_id=str(row['connection_id']), connection_name=row['connection_name'],
                name=row['name'], tool=row['tool'], argument_digest=row['argument_digest'],
                arguments=stored_arguments(row['arguments']) if include_arguments else None,
                created_at=row['created_at'].isoformat(), revoked=bool(row['revoked_at']),
                connection_status=row['connection_status'], connection_revoked=bool(row['connection_revoked_at'])) for row in rows]

    def revoke_template(self, token, template_id, expected_digest):
        if not isinstance(expected_digest, str) or not re.fullmatch('[a-f0-9]{64}', expected_digest):
            raise InvalidIdentityInput('invalid_mcp_template_digest')
        with connection(self.vault._dsn) as conn:
            principal = self.vault._admin(conn, token)
            row = conn.execute('''SELECT * FROM gabriel_identity.mcp_read_templates
                WHERE organization_id=%s AND id=%s FOR UPDATE''',
                (principal.organization_id, str(template_id))).fetchone()
            if not row or row['argument_digest'] != expected_digest:
                raise AccessDenied('mcp_read_template_not_accessible')
            if row['argument_digest'] != argument_digest(stored_arguments(row['arguments'])):
                raise AccessDenied('mcp_read_template_integrity_failed')
            if row['revoked_at'] is not None:
                return dict(id=str(template_id), revoked=True, replayed=True)
            conn.execute('''UPDATE gabriel_identity.mcp_read_templates SET revoked_by=%s,revoked_at=clock_timestamp()
                WHERE organization_id=%s AND id=%s''', (principal.user_id, principal.organization_id, row['id']))
            _audit(conn, 'mcp.read_template_revoked', principal, row['id'])
        return dict(id=str(template_id), revoked=True, replayed=False)

    def templates_for_role(self, token, role, *, limit=4):
        role_name(role)
        if type(limit) is not int or not 1 <= limit <= 4:
            raise InvalidIdentityInput('invalid_mcp_template_limit')
        with connection(self.vault._dsn) as conn:
            principal = self._operator(conn, token)
            return conn.execute('''SELECT t.*,c.name AS connection_name,count(*) OVER () AS total_count FROM gabriel_identity.mcp_read_templates t
                JOIN gabriel_identity.mcp_connections c ON (c.organization_id,c.id)=(t.organization_id,t.connection_id)
                WHERE t.organization_id=%s AND t.revoked_at IS NULL AND c.revoked_at IS NULL AND c.status='ready'
                  AND %s=ANY(c.roles)
                ORDER BY t.created_at,t.id LIMIT %s''',
                (principal.organization_id, role, limit + 1)).fetchall()

    def read_template(self, token, template_id, role):
        role_name(role)
        with connection(self.vault._dsn) as conn:
            principal = self._operator(conn, token, write=True)
            row = conn.execute('''SELECT t.*,c.endpoint,c.name AS connection_name,c.roles,c.status,c.tool_manifest,c.revoked_at AS connection_revoked_at
                FROM gabriel_identity.mcp_read_templates t
                JOIN gabriel_identity.mcp_connections c ON (c.organization_id,c.id)=(t.organization_id,t.connection_id)
                WHERE t.organization_id=%s AND t.id=%s AND t.revoked_at IS NULL''',
                (principal.organization_id, str(template_id))).fetchone()
            if not row or row['connection_revoked_at'] or row['status'] != 'ready' or role not in row['roles']:
                raise AccessDenied('mcp_connection_scope_denied')
            arguments = stored_arguments(row['arguments'])
            if row['argument_digest'] != argument_digest(arguments):
                raise AccessDenied('mcp_read_template_integrity_failed')
            admitted = next((item for item in row['tool_manifest'] if item.get('name') == row['tool']), None)
            if not admitted or not admitted.get('annotations', {}).get('readOnlyHint'):
                raise AccessDenied('mcp_tool_not_admitted')
            try:
                validate_arguments(arguments, admitted.get('inputSchema'))
            except InvalidIdentityInput:
                raise AccessDenied('mcp_template_arguments_not_admitted') from None
            secret = self._secret(conn, dict(row, id=row['connection_id']))
            _audit(conn, 'mcp.read_template_dispatched', principal, row['id'])
        try:
            result = McpTransport(row['endpoint'], secret).call(row['tool'], arguments, admitted.get('outputSchema'))
        except ProbeError:
            with connection(self.vault._dsn) as conn:
                principal = self._operator(conn, token, write=True)
                _audit(conn, 'mcp.read_template_failed', principal, row['id'])
            raise
        with connection(self.vault._dsn) as conn:
            principal = self._operator(conn, token, write=True)
            _audit(conn, 'mcp.read_completed', principal, row['id'])
        return dict(connection_id=str(row['connection_id']), connection_name=row['connection_name'],
            template_id=str(row['id']), template_name=row['name'], role=role, tool=row['tool'],
            argument_digest=row['argument_digest'], **result)
