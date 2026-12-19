"""Single-page Wazuh 4.14.9 alert reader for the private compatibility lab.

This module is packaged only in the isolated console client. No URL, body,
index name or arbitrary DSL crosses the caller boundary.
"""
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import http.client
import json
import re
import ssl
from time import monotonic

from gabriel.identity.console_compatibility import (
    compile_wazuh_alert_search, plan_read_only_query, WAZUH_QUERY_ADAPTER_VERSION,
)

MAX_RESPONSE = 512 * 1024
SOURCE_FIELDS = ('id', 'timestamp', 'rule.id', 'agent.id', 'agent.name',
                 'full_log', 'location', 'data.srcip', 'data.srcport', 'data.dstuser')
ACCOUNT_PATH = '/_opendistro/_security/api/account'


def _require(condition):
    if not condition:
        raise ValueError('wazuh_read_denied_or_source_changed')


def _unique_object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _request(context, authorization, deadline, *, search=None):
    remaining = deadline - monotonic()
    _require(remaining > 0)
    conn = http.client.HTTPSConnection('wazuh.indexer', 9200, context=context, timeout=min(8, remaining))
    try:
        method, path, body = 'GET', ACCOUNT_PATH, None
        if search is not None:
            method, path = search['method'], search['path']
            body = json.dumps(search['body'], allow_nan=False).encode()
        conn.request(method, path, body=body, headers={
            'Authorization': authorization, 'Content-Type': 'application/json',
            'Accept': 'application/json', 'Accept-Encoding': 'identity',
        })
        response = conn.getresponse()
        _require(response.status == 200 and response.headers.get_content_type() == 'application/json')
        _require(response.getheader('Content-Encoding', 'identity') == 'identity')
        raw = response.read(MAX_RESPONSE + 1)
        _require(0 < len(raw) <= MAX_RESPONSE and monotonic() < deadline)
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
        _require(type(result) is dict)
        return result
    finally:
        conn.close()


def _check_account(account, username):
    roles = account.get('roles')
    _require(account.get('user_name') == username and type(roles) is list
             and 'gabriel_lab_viewer' in roles and set(roles) <= {'gabriel_lab_viewer', 'own_index'})


def _projection(hit, marker, start, end):
    _require(type(hit) is dict and re.fullmatch(r'wazuh-alerts-[a-z0-9_.-]{1,120}', hit['_index']))
    row = hit['_source']
    _require(type(row) is dict and set(row) <= {f.split('.')[0] for f in SOURCE_FIELDS})
    when = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
    _require(when.utcoffset() is not None and start <= when <= end)
    _require(re.fullmatch(r'[0-9]{1,30}\.[0-9]{1,30}', row['id'])
             and row['rule']['id'] in {'5710', '5712'}
             and row['location'] == '/var/log/gabriel-lab/auth.log'
             and marker in row['full_log'] and len(row['full_log']) < 512)
    return dict(event_id=row['id'], event_time=row['timestamp'], rule_id=row['rule']['id'],
                agent_id=row['agent']['id'], agent_name=row['agent']['name'],
                full_log=row['full_log'], location=row['location'],
                data={key: row.get('data', {}).get(key) for key in ('srcip', 'srcport', 'dstuser')})


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def read_replay(*, username, password, marker, started_at, version):
    """Return a digest for comparison against independently collected browser and manager rows."""
    _require(version == '4.14.9' and re.fullmatch(r'gabriel-viewer-[a-f0-9]{10}', username)
             and re.fullmatch(r'gabriel-lab-[a-f0-9]{12}', marker)
             and type(password) is str and 32 <= len(password) <= 128)
    end = datetime.now(timezone.utc)
    start = datetime.fromisoformat(started_at)
    _require(start.utcoffset() == timedelta(0) and timedelta(0) < end-start <= timedelta(minutes=20))
    plan = plan_read_only_query('wazuh-indexer', version, 'alert_list', {
        'from': start.isoformat(), 'to': end.isoformat(), 'limit': 25, 'search': marker,
    })
    search = compile_wazuh_alert_search(plan)
    _require(search['adapter_version'] == WAZUH_QUERY_ADAPTER_VERSION and search['read_only'] is True
             and search['method'] == 'POST' and search['path'] ==
             '/wazuh-alerts-*/_search?ignore_unavailable=true&allow_no_indices=true')
    search['body'].update(_source=list(SOURCE_FIELDS), timeout='5s')
    context = ssl.create_default_context(cafile='/run/lab/indexer-ca.pem')
    authorization = 'Basic ' + base64.b64encode((username + ':' + password).encode()).decode('ascii')
    deadline = monotonic() + 20
    _check_account(_request(context, authorization, deadline), username)
    result = _request(context, authorization, deadline, search=search)
    _check_account(_request(context, authorization, deadline), username)
    shards, hits = result['_shards'], result['hits']
    _require(result.get('timed_out') is False and not result.get('terminated_early')
             and shards['failed'] == 0 and shards['successful'] == shards['total'] > 0)
    records = hits['hits']
    _require(type(records) is list and len(records) <= plan['max_records']
             and hits['total'] == {'value': len(records), 'relation': 'eq'})
    rows = [_projection(hit, marker, start, end) for hit in records]
    _require(len({row['event_id'] for row in rows}) == len(rows))
    return dict(adapter_version=search['adapter_version'], console_version=version,
                generated_lab=True, production_admitted=False, model_calls=0,
                account_rechecked=True, search_requests=1, record_count=len(rows),
                request_sha256=_digest(search['body']),
                projection_sha256=_digest(sorted(rows, key=lambda row: row['event_id'])))
