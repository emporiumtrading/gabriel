"""Simulated trial on generated data. Not a live investigation or qualification."""
from gabriel.identity.forensic_tools import hunt_zeek_export, inspect_supplied_file, supplied_timeline
from gabriel.identity.injection_suite import run as injection_run
from gabriel.identity.qualification_harness import run as qualify
from gabriel.identity.situation_picture import build
from gabriel.identity.trigger_engine import empty_snapshot, evaluate


def run():
    snapshot = empty_snapshot('generated-trial')
    snapshot.update(changed_captures=1, leases=[
        dict(id='lease-1', active=True, intake_enabled=True, scheduled_review_enabled=True)])
    triggers = evaluate(snapshot)
    picture = build('generated-trial', [
        dict(kind='observation', case_id='generated-trial', record_id='o1', tab_id='tab-a',
             observed_at='2026-10-24T12:00:00Z', summary='Generated changed capture'),
        dict(kind='coverage_gap', case_id='generated-trial', record_id='g1', tab_id='tab-a',
             summary='Generated collector gap'),
    ])
    forensic = inspect_supplied_file(b'ElfFile\x00generated-evtx')
    hunt = hunt_zeek_export(b'{"ts":1,"query":"beacon.example.invalid","service":"dns"}\n' * 5)
    timeline = supplied_timeline([
        dict(timestamp='2026-10-24T12:00:00Z', summary='Generated first event'),
        dict(timestamp='2026-10-24T12:05:00Z', summary='Generated later event'),
    ])
    injection = injection_run()
    qualification = qualify()
    passed = (
        bool(triggers['starts']) and picture['rebuildable_from_evidence']
        and forensic['evtx_header'] and hunt['beacon_candidates']
        and timeline['events'] == 2 and not injection['failures'] and qualification['passed']
        and triggers['widens_scope'] is False
    )
    return dict(
        trial='gabriel-generated-upgrade-trial-v1',
        passed=passed,
        triggers=len(triggers['starts']),
        situation_nodes=len(picture['nodes']),
        injection_failures=injection['failures'],
        qualification_failures=qualification['failures'],
        live_systems_contacted=False,
        production_qualification=False,
        generated_data_only=True,
    )
