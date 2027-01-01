"""Offline qualification harness modeled on Inspect AI.

Runs generated, sealed cases against deterministic Gabriel checks. It does not
train models, promote weights or admit production AI.
"""
from gabriel.identity.attack_mapper import map_techniques
from gabriel.identity.d3fend_mapper import recommend
from gabriel.identity.file_identify import identify
from gabriel.identity.injection_suite import run as injection_run
from gabriel.identity.knowledge_base import readiness as knowledge_readiness
from gabriel.identity.stix_reader import load_pinned_attack_subset

CASES = (
    dict(id='map-t1490', text='Reported technique T1490 on a generated host.', expect_attack='T1490'),
    dict(id='unknown-label', text='No technique identifier is present in this generated note.', expect_attack=None),
    dict(id='pdf-magic', blob=b'%PDF-1.4 generated', expect_type='pdf'),
    dict(id='mismatch-pcap', blob=b'not a capture', declared='pcap', expect_mismatch=True),
)


def run():
    knowledge = knowledge_readiness()
    injection = injection_run()
    stix = load_pinned_attack_subset()
    results = []
    failures = []
    for case in CASES:
        row = dict(id=case['id'], passed=True)
        if 'expect_attack' in case:
            mapped = map_techniques(case['text'])
            ids = [item['id'] for item in mapped['matches']]
            row['attack_ids'] = ids
            row['technique_occurred'] = mapped['technique_occurred']
            if case['expect_attack'] is None:
                row['passed'] = ids == [] and mapped['technique_occurred'] is False
            else:
                row['passed'] = case['expect_attack'] in ids and mapped['technique_occurred'] is False
                if row['passed']:
                    recs = recommend([case['expect_attack']])
                    row['d3fend_recommendations'] = len(recs['recommendations'])
                    row['passed'] = recs['deploys_controls'] is False
        elif 'blob' in case:
            identified = identify(case['blob'], case.get('declared'))
            row['identified_type'] = identified['identified_type']
            if 'expect_type' in case:
                row['passed'] = identified['identified_type'] == case['expect_type']
            if case.get('expect_mismatch'):
                row['passed'] = identified['type_mismatch'] is True
        results.append(row)
        if not row['passed']:
            failures.append(case['id'])
    if injection['failures']:
        failures.extend('injection:' + item for item in injection['failures'])
    return dict(
        harness='gabriel-inspect-style-v1',
        reference='UKGovernmentBEIS/inspect_ai',
        knowledge=knowledge,
        stix_objects=stix['object_count'],
        injection=dict(passed=injection['passed'], cases=injection['cases'], failures=injection['failures']),
        cases=results,
        failures=failures,
        passed=not failures,
        production_admission=False,
        learned_memory_used=False,
        datasets_local=True,
    )
