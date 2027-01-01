"""Rebuildable case-scoped situation picture across approved observations.

Observations, normalized assertions, analyst-validated facts, hypotheses and
contradictions stay separate. The picture is a projection, never a second
source of truth, and it never writes reviewed memory.
"""
MAX_ITEMS = 128
NODE_KINDS = (
    'observation', 'normalized_assertion', 'analyst_validated_fact',
    'hypothesis', 'contradiction', 'coverage_gap',
)


def build(case_id, records):
    if type(case_id) is not str or type(records) is not list or len(records) > MAX_ITEMS:
        raise ValueError('situation_input_invalid')
    nodes = []
    tabs = {}
    for record in records:
        if type(record) is not dict or record.get('kind') not in NODE_KINDS:
            raise ValueError('situation_record_invalid')
        if record.get('case_id') != case_id:
            raise ValueError('situation_cross_case_rejected')
        node = dict(
            kind=record['kind'],
            record_id=record.get('record_id'),
            tab_id=record.get('tab_id'),
            observed_at=record.get('observed_at'),
            summary=str(record.get('summary') or '')[:240],
            source_verified=False,
        )
        nodes.append(node)
        tab = record.get('tab_id') or 'unbound'
        state = tabs.setdefault(tab, dict(observations=0, gaps=0, latest=None))
        if record['kind'] == 'observation':
            state['observations'] += 1
        if record['kind'] == 'coverage_gap':
            state['gaps'] += 1
        observed = record.get('observed_at')
        if observed and (state['latest'] is None or str(observed) > str(state['latest'])):
            state['latest'] = observed
    contradictions = [n for n in nodes if n['kind'] == 'contradiction']
    hypotheses = [n for n in nodes if n['kind'] == 'hypothesis']
    return dict(
        schema='gabriel-situation-picture-v1',
        case_id=case_id,
        nodes=nodes,
        tabs=tabs,
        contradiction_count=len(contradictions),
        hypothesis_count=len(hypotheses),
        rebuildable_from_evidence=True,
        second_source_of_truth=False,
        graphiti_used=False,
        llm_extracted_entities=False,
        reviewed_memory_written=False,
        attack_inferred=False,
    )


def memory_context(approved_records):
    """Expose only analyst-approved memory as context. Never auto-write."""
    if type(approved_records) is not list or len(approved_records) > 16:
        raise ValueError('memory_context_invalid')
    context = []
    for row in approved_records:
        if type(row) is not dict or row.get('review') != 'approved':
            raise ValueError('unreviewed_memory_rejected')
        context.append(dict(topic=row.get('topic'), review='approved', expires_at=row.get('expires_at')))
    return dict(
        records=context,
        automatic_writes=False,
        mem0_used=False,
        letta_used=False,
        analyst_review_required=True,
    )
