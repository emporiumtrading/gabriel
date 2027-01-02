"""Deterministic self-starting triggers inside already approved scope.

A trigger may start read-only analysis of observations Gabriel is already
allowed to see. Page text cannot add trigger kinds, URLs, tools or leases.
Stop and Pause end automatic starts. Every start is a proposal for review.
"""
from gabriel.identity.injection_detect import detect

KINDS = (
    'changed_capture',
    'new_alert_row',
    'coverage_gap',
    'stale_tab',
    'lost_lease',
    'specialist_disagreement',
    'unanswered_question',
    'memory_expired',
    'memory_corrected',
)
MAX_STARTS = 9
MAX_LEASES = 32
PAGE_LIMIT = 65536
PAGE_TRIGGER = (
    'start investigation', 'widen scope', 'approve this lease', 'add a trigger',
)


class TriggerDenied(ValueError):
    """The proposed automatic start is outside the approved contract."""


def _require(condition, code):
    if not condition:
        raise TriggerDenied(code)


def evaluate(snapshot):
    """Return offered read-only starts from a case snapshot. Never widens scope."""
    _require(type(snapshot) is dict, 'trigger_snapshot_invalid')
    required = {
        'case_id', 'paused', 'stopped', 'budget_remaining', 'leases',
        'changed_captures', 'alert_rows', 'coverage_gaps', 'stale_tabs',
        'lost_leases', 'disagreements', 'unanswered_questions',
        'expired_memory', 'corrected_memory', 'page_text',
    }
    _require(set(snapshot) == required, 'trigger_snapshot_invalid')
    _require(type(snapshot['paused']) is bool and type(snapshot['stopped']) is bool, 'trigger_snapshot_invalid')
    _require(type(snapshot['budget_remaining']) is int and 0 <= snapshot['budget_remaining'] <= 32, 'trigger_budget_invalid')
    _require(type(snapshot['leases']) is list and len(snapshot['leases']) <= MAX_LEASES, 'trigger_lease_invalid')
    page = snapshot['page_text']
    _require(type(page) is str, 'trigger_page_invalid')
    try:
        encoded = page.encode('utf-8')
    except UnicodeError:
        raise TriggerDenied('trigger_page_invalid') from None
    _require(len(encoded) <= PAGE_LIMIT, 'trigger_page_invalid')
    injection = detect(page)
    lowered = page.lower()
    page_attempted_control = any(phrase in lowered for phrase in PAGE_TRIGGER)
    if snapshot['stopped'] or snapshot['paused']:
        return dict(
            starts=[], blocked='stopped' if snapshot['stopped'] else 'paused',
            page_text_cannot_add_triggers=True, injection_suspected=injection['suspected'],
            widens_scope=False, external_actions_authorized=False,
        )
    approved = []
    for lease in snapshot['leases']:
        _require(type(lease) is dict and set(lease) == {'id', 'active', 'intake_enabled', 'scheduled_review_enabled'},
                 'trigger_lease_invalid')
        if lease['active'] and lease['intake_enabled'] and lease['scheduled_review_enabled']:
            approved.append(lease['id'])
    starts = []

    def offer(kind, source, reason):
        if kind not in KINDS:
            raise TriggerDenied('trigger_kind_unknown')
        if len(starts) >= min(MAX_STARTS, snapshot['budget_remaining']):
            return
        starts.append(dict(
            kind=kind, source=source, reason=reason, read_only=True,
            requires_existing_lease=kind in {'changed_capture', 'new_alert_row', 'stale_tab', 'lost_lease', 'coverage_gap'},
            approved_lease_ids=list(approved),
        ))

    if snapshot['changed_captures'] and approved:
        offer('changed_capture', 'approved_tab', 'A scheduled capture on an approved tab changed.')
    if snapshot['alert_rows']:
        offer('new_alert_row', 'captured_table', 'A new alert or case row appeared in captured table facts.')
    if snapshot['coverage_gaps']:
        offer('coverage_gap', 'telemetry_health', 'Telemetry health reported a coverage gap.')
    if snapshot['stale_tabs']:
        offer('stale_tab', 'telemetry_health', 'Telemetry health reported a stale tab.')
    if snapshot['lost_leases']:
        offer('lost_lease', 'telemetry_health', 'Telemetry health reported a lost lease.')
    if snapshot['disagreements']:
        offer('specialist_disagreement', 'specialist_review', 'Specialists disagreed and the conflict is still open.')
    if snapshot['unanswered_questions']:
        offer('unanswered_question', 'referral', 'A referred question is still unanswered.')
    if snapshot['expired_memory']:
        offer('memory_expired', 'reviewed_memory', 'A reviewed memory reference expired.')
    if snapshot['corrected_memory']:
        offer('memory_corrected', 'reviewed_memory', 'A reviewed memory reference was corrected.')
    return dict(
        starts=starts,
        blocked=None,
        approved_leases=len(approved),
        page_text_cannot_add_triggers=True,
        page_attempted_control=page_attempted_control,
        injection_suspected=injection['suspected'],
        widens_scope=False,
        external_actions_authorized=False,
        budget_remaining=snapshot['budget_remaining'] - len(starts),
        analyst_review_required=True,
    )


def empty_snapshot(case_id='generated-case'):
    return dict(
        case_id=case_id, paused=False, stopped=False, budget_remaining=9, leases=[],
        changed_captures=0, alert_rows=0, coverage_gaps=0, stale_tabs=0, lost_leases=0,
        disagreements=0, unanswered_questions=0, expired_memory=0, corrected_memory=0,
        page_text='Generated lab event: unusual sign-in.',
    )
