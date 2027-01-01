"""Import already exported telemetry. Never query live sensors or endpoints."""
import json

MAX_LINES = 500
MAX_BYTES = 1048576
APPROVED_OSQUERY = frozenset({'generated_processes', 'generated_users'})


def _bytes(raw):
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if not isinstance(raw, (bytes, bytearray)) or not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError('export_size_limit')
    return bytes(raw)


def _lines(raw):
    lines = _bytes(raw).decode('utf-8').splitlines()
    if not 1 <= len(lines) <= MAX_LINES:
        raise ValueError('export_record_limit')
    return lines


def import_zeek_conn(raw):
    records = []
    for line in _lines(raw):
        if line.startswith('#'):
            continue
        row = json.loads(line)
        if type(row) is not dict or 'ts' not in row:
            raise ValueError('zeek_conn_schema_required')
        path = row.get('_path')
        if path not in (None, 'conn'):
            raise ValueError('zeek_conn_schema_required')
        if path is None and not any(key in row for key in ('uid', 'proto', 'id.orig_h')):
            raise ValueError('zeek_conn_schema_required')
        records.append(dict(ts=row['ts'], proto=row.get('proto'), service=row.get('service')))
    return dict(adapter='zeek-conn-export-v1', records=len(records), live_sensor=False,
                addresses_exported=False, source='exported_zeek_logs_only')


def import_suricata_eve(raw):
    alerts = 0
    for line in _lines(raw):
        row = json.loads(line)
        if type(row) is not dict or 'event_type' not in row:
            raise ValueError('suricata_eve_schema_required')
        if row['event_type'] == 'alert':
            alerts += 1
    return dict(adapter='suricata-eve-export-v1', alerts=alerts, inline_prevention=False,
                live_sensor=False, license_note='GPL-2.0 engine is not bundled; exported alerts only')


def import_osquery(raw):
    rows = json.loads(_bytes(raw).decode('utf-8'))
    if type(rows) is not list or len(rows) > MAX_LINES:
        raise ValueError('osquery_export_required')
    approved = True
    for row in rows:
        if type(row) is not dict or type(row.get('name')) is not str:
            raise ValueError('osquery_export_required')
        if row['name'] not in APPROVED_OSQUERY:
            approved = False
    if not approved:
        raise ValueError('osquery_export_required')
    return dict(adapter='osquery-export-v1', rows=len(rows), live_queries=False,
                approved_query_pack_results_only=True)


def _misp_events(doc):
    if type(doc) is dict and type(doc.get('response')) is list:
        doc = doc['response']
    if type(doc) is list:
        events = []
        for item in doc:
            if type(item) is dict and type(item.get('Event')) is dict:
                events.append(item['Event'])
            elif type(item) is dict and 'Attribute' in item:
                events.append(item)
            else:
                raise ValueError('intel_export_required')
        return events
    if type(doc) is dict:
        events = doc.get('Event')
        if type(events) is dict:
            return [events]
        return events
    return None


def import_intel_export(raw):
    """Read a bounded offline intel export. Never performs a live lookup."""
    doc = json.loads(_bytes(raw).decode('utf-8'))
    if type(doc) is dict and doc.get('type') == 'bundle':
        objects = doc.get('objects')
        if type(objects) is not list or not 1 <= len(objects) <= MAX_LINES:
            raise ValueError('intel_export_required')
        return dict(adapter='offline-intel-export-v1', records=len(objects),
                    live_lookup=False, source_verified=False)
    events = _misp_events(doc)
    if type(events) is not list or not 1 <= len(events) <= 64:
        raise ValueError('intel_export_required')
    attributes = 0
    for event in events:
        if type(event) is not dict:
            raise ValueError('intel_export_required')
        rows = event.get('Attribute') or []
        if type(rows) is not list:
            raise ValueError('intel_export_required')
        attributes += len(rows)
        objects = event.get('Object') or []
        if type(objects) is not list:
            raise ValueError('intel_export_required')
        for item in objects:
            if type(item) is not dict:
                raise ValueError('intel_export_required')
            nested = item.get('Attribute') or []
            if type(nested) is not list:
                raise ValueError('intel_export_required')
            attributes += len(nested)
        if attributes > MAX_LINES:
            raise ValueError('export_record_limit')
    return dict(adapter='offline-intel-export-v1', records=len(events), attributes=attributes,
                live_lookup=False, source_verified=False,
                license_note='OpenCTI and MISP are not embedded; offline exports only')


def import_velociraptor(raw):
    doc = json.loads(_bytes(raw).decode('utf-8'))
    if type(doc) is not dict or doc.get('format') != 'velociraptor-export-v1':
        raise ValueError('velociraptor_export_required')
    artifacts = doc.get('artifacts')
    if type(artifacts) is not list or len(artifacts) > MAX_LINES:
        raise ValueError('velociraptor_export_required')
    return dict(adapter='velociraptor-export-v1', artifacts=len(artifacts),
                hunts_triggered=False, collection_started=False,
                license_note='AGPL-3.0 product is not embedded; exported collections only')
