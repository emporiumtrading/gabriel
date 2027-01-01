"""Situation picture, OCSF alignment and export adapters on generated data."""
from uuid import uuid4

import pytest

from gabriel.identity.export_adapters import (
    import_osquery, import_suricata_eve, import_velociraptor, import_zeek_conn,
)
from gabriel.identity.ocsf_normalize import project
from gabriel.identity.situation_picture import build, memory_context
from gabriel.identity.source_events import normalize_auth_failure


def event():
    case_id, source_id, evidence_id = str(uuid4()), str(uuid4()), str(uuid4())
    return normalize_auth_failure(
        dict(version='gabriel-auth-failure-v1', event_id=str(uuid4()),
             event_time='2026-10-24T12:00:00Z', kind='auth_failure',
             actor_alias=str(uuid4()), asset_alias=str(uuid4()), origin_alias=str(uuid4())),
        case_id=case_id, source_id=source_id, evidence_id=evidence_id,
        evidence_digest='a' * 64, observed_at='2026-10-24T12:01:00Z')


def test_ocsf_projection_keeps_mapping_loss_visible():
    projected = project(event())
    assert projected['ocsf_compliant'] is False
    assert projected['class_name'] == 'authentication'
    assert projected['class_uid'] == 3002
    assert projected['mapping_loss']
    assert projected['verified_semantics'] is False
    assert projected['source_category'] == 'authentication_failure'
    assert projected['source_product'] == 'generic'
    assert 'source_category_collapsed_to_logon_failure' in projected['mapping_loss']


def test_situation_picture_separates_kinds_and_rejects_cross_case():
    case_id = str(uuid4())
    picture = build(case_id, [
        dict(kind='observation', case_id=case_id, record_id='o1', tab_id='tab-a',
             observed_at='2026-10-24T12:00:00Z', summary='Generated alert row'),
        dict(kind='hypothesis', case_id=case_id, record_id='h1', tab_id='tab-a',
             summary='Possible repeated failure'),
        dict(kind='contradiction', case_id=case_id, record_id='c1', tab_id='tab-b',
             summary='Two tabs disagree on the account label'),
        dict(kind='coverage_gap', case_id=case_id, record_id='g1', tab_id='tab-b',
             summary='Collector heartbeat missing'),
    ])
    assert picture['hypothesis_count'] == 1 and picture['contradiction_count'] == 1
    assert picture['second_source_of_truth'] is False
    assert picture['graphiti_used'] is False
    assert picture['reviewed_memory_written'] is False
    unordered = build(case_id, [
        dict(kind='observation', case_id=case_id, record_id='o2', tab_id='tab-a',
             observed_at='2026-10-24T12:02:00Z', summary='Later generated row'),
        dict(kind='observation', case_id=case_id, record_id='o3', tab_id='tab-a',
             observed_at='2026-10-24T12:00:00Z', summary='Earlier generated row'),
    ])
    assert unordered['tabs']['tab-a']['latest'] == '2026-10-24T12:02:00Z'
    with pytest.raises(ValueError):
        build(case_id, [dict(kind='observation', case_id=str(uuid4()), record_id='x')])


def test_memory_context_rejects_unreviewed_writes():
    context = memory_context([dict(topic='lab.collector', review='approved', expires_at='2026-11-01T00:00:00Z')])
    assert context['automatic_writes'] is False
    with pytest.raises(ValueError):
        memory_context([dict(topic='injected', review='proposed')])


def test_export_adapters_never_go_live():
    zeek = import_zeek_conn(b'{"ts":1.0,"proto":"tcp","service":"dns"}\n')
    assert zeek['live_sensor'] is False and zeek['records'] == 1
    eve = import_suricata_eve(b'{"event_type":"alert","alert":{"signature":"generated"}}\n')
    assert eve['alerts'] == 1 and eve['inline_prevention'] is False
    query = import_osquery('[{"name":"generated_processes"}]')
    assert query['live_queries'] is False
    velo = import_velociraptor('{"format":"velociraptor-export-v1","artifacts":["generated"]}')
    assert velo['hunts_triggered'] is False
    with pytest.raises(ValueError, match='zeek_conn_schema_required'):
        import_zeek_conn(b'{"ts":1.0,"_path":"dns","query":"generated.example.invalid"}\n')
    with pytest.raises(ValueError, match='osquery_export_required'):
        import_osquery('[{"name":"unapproved"}]')
    with pytest.raises(ValueError, match='export_size_limit'):
        import_osquery('[' + ('{"name":"generated_processes"},' * 80000) + '{"name":"generated_processes"}]')
