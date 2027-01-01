"""Offline forensic helpers and the generated upgrade trial."""
from gabriel.identity.forensic_tools import hunt_zeek_export, inspect_supplied_file, supplied_timeline
from gabriel.identity.export_adapters import import_intel_export
from gabriel.identity.knowledge_candidates import (
    admit_mcp_or_skill, admit_memory_candidate, attack_flow_export, defensive_skills,
    hunt_memory_records, splunk_stories,
)
from gabriel.identity.simulated_trial import run


def test_supplied_file_inspection_never_executes_or_bundles_copyleft():
    result = inspect_supplied_file(b'ElfFile\x00generated powershell -enc AAA')
    assert result['evtx_header'] is True
    assert result['executed_sample'] is False
    assert result['floss_emulation'] is False
    assert result['chainsaw_bundled'] is False and result['hayabusa_bundled'] is False
    assert result['volatility_bundled'] is False
    memory = inspect_supplied_file(b'MDMP generated memory header')
    assert memory['memory_image_header'] is True and memory['executed_sample'] is False
    assert inspect_supplied_file(b'PAGEDUMP generated dump')['memory_image_header'] is True
    capa = inspect_supplied_file(b'generated CreateRemoteThread reference')
    assert 'process_injection_reference' in capa['static_capabilities']['capabilities']
    assert capa['static_capabilities']['capa_bundled'] is False
    long_run = inspect_supplied_file(b'ElfFile\x00' + b'A' * 100)
    assert long_run['static_strings'] == ['ElfFile', 'A' * 80]
    assert all(len(item) <= 80 for item in long_run['static_strings'])


def test_zeek_hunt_and_timeline_stay_hypotheses():
    hunt = hunt_zeek_export(b'{"query":"beacon.example.invalid","service":"dns"}\n' * 5)
    assert hunt['beacon_candidates'] == ['beacon.example.invalid']
    assert hunt['hypotheses_only'] is True
    timeline = supplied_timeline([
        dict(timestamp='2026-10-24T12:05:00Z', summary='later'),
        dict(timestamp='2026-10-24T12:00:00Z', summary='first'),
    ])
    assert timeline['clocks_verified'] is False and timeline['plaso_used'] is False


def test_candidate_knowledge_never_grants_tools_or_imports_queries():
    assert splunk_stories()['queries_imported'] is False
    assert hunt_memory_records()['admitted_automatically'] is False
    assert defensive_skills()['skill_text_grants_tools'] is False
    flow = attack_flow_export(['Generated first step'])
    assert flow['evidence'] is False
    denied = admit_mcp_or_skill(dict(name='playwright', readOnlyHint=True, description='drive browser'))
    assert denied['admitted'] is False
    allowed = admit_mcp_or_skill(dict(name='readonly-notes', readOnlyHint=True, description='read notes'))
    assert allowed['admitted'] is True
    annotated = admit_mcp_or_skill(dict(
        name='readonly-notes', description='read notes',
        annotations=dict(readOnlyHint=True)))
    assert annotated['admitted'] is True
    nested = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools=[dict(name='browser', description='playwright driver')]))
    assert nested['admitted'] is False
    destructive = admit_mcp_or_skill(dict(
        name='notes', annotations=dict(readOnlyHint=True, destructiveHint=True)))
    assert destructive['admitted'] is False
    keyed = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True, tools={'playwright': dict(description='drive')}))
    assert keyed['admitted'] is False
    identifiers = admit_mcp_or_skill(dict(
        name='write_file', readOnlyHint=True, description='store notes'))
    assert identifiers['admitted'] is False
    browser = admit_mcp_or_skill(dict(
        name='browser_use', readOnlyHint=True, description='read notes'))
    assert browser['admitted'] is False
    automatic = admit_memory_candidate(dict(source='mem0', automatic=True, analyst_reviewed=True))
    assert automatic['admitted'] is False and automatic['writes_memory'] is False
    reviewed = admit_memory_candidate(dict(source='analyst', analyst_reviewed=True))
    assert reviewed['proposal_allowed'] is True and reviewed['writes_memory'] is False
    intel = import_intel_export('{"Event":{"Attribute":[{"type":"domain"}]}}')
    assert intel['live_lookup'] is False and intel['records'] == 1
    listed = import_intel_export('{"Event":[{"Attribute":[{"type":"domain"}]}]}')
    assert listed['records'] == 1
    nested = import_intel_export('{"Event":{"Object":[{"Attribute":[{"type":"domain"}]}]}}')
    assert nested['attributes'] == 1
    wrapped = import_intel_export('[{"Event":{"Attribute":[{"type":"domain"}]}}]')
    assert wrapped['records'] == 1 and wrapped['attributes'] == 1
    response = import_intel_export('{"response":[{"Event":{"Attribute":[{"type":"domain"}]}}]}')
    assert response['records'] == 1 and response['attributes'] == 1
    camel = admit_mcp_or_skill(dict(
        name='writeFile', readOnlyHint=True, description='store notes'))
    assert camel['admitted'] is False
    dotted = admit_mcp_or_skill(dict(
        name='browser.use', readOnlyHint=True, description='read notes'))
    assert dotted['admitted'] is False
    nested_hint = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools=[dict(name='notes', annotations=dict(readOnlyHint=False))]))
    assert nested_hint['admitted'] is False
    nested_destructive = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools=[dict(name='notes', annotations=dict(readOnlyHint=True, destructiveHint=True))]))
    assert nested_destructive['admitted'] is False
    undeclared = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools=[dict(name='notes', description='read notes')]))
    assert undeclared['admitted'] is False
    string_hint = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools=[dict(name='notes', description='read notes', annotations=dict(readOnlyHint='false'))]))
    assert string_hint['admitted'] is False
    mutation = admit_mcp_or_skill(dict(
        name='delete_notes', readOnlyHint=True, description='read notes'))
    assert mutation['admitted'] is False
    benign = admit_mcp_or_skill(dict(
        name='readonly-notes', readOnlyHint=True, description='exploitation timeline notes'))
    assert benign['admitted'] is True
    lookalike = admit_mcp_or_skill(dict(
        name='ｐｌａｙｗｒｉｇｈｔ', readOnlyHint=True, description='read notes'))
    assert lookalike['admitted'] is False
    split = admit_mcp_or_skill(dict(
        name='play.wright', readOnlyHint=True, description='read notes'))
    assert split['admitted'] is False
    split_suffix = admit_mcp_or_skill(dict(
        name='play.wright-helper', readOnlyHint=True, description='read notes'))
    assert split_suffix['admitted'] is False
    invisible = admit_mcp_or_skill(dict(
        name='play\u200bwright', readOnlyHint=True, description='read notes'))
    assert invisible['admitted'] is False
    keyed_readonly = admit_mcp_or_skill(dict(
        name='helper', readOnlyHint=True,
        tools={'notes': dict(name='notes', description='read notes', readOnlyHint=True)}))
    assert keyed_readonly['admitted'] is True
    metadata = admit_mcp_or_skill(dict(
        name='readonly-notes', readOnlyHint=True, description='read notes',
        resources=[dict(name='alert-feed', description='generated alerts')]))
    assert metadata['admitted'] is True
    split_hints = admit_mcp_or_skill(dict(
        name='notes', readOnlyHint=True, description='read notes',
        annotations=dict(destructiveHint=False)))
    assert split_hints['admitted'] is True


def test_generated_trial_passes_without_live_systems():
    report = run()
    assert report['passed'] is True
    assert report['live_systems_contacted'] is False
    assert report['production_qualification'] is False
    assert report['generated_data_only'] is True
