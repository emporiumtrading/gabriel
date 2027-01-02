"""Project validated Gabriel source events onto OCSF-aligned fields.

The projection is OCSF-aligned, not OCSF-compliant. Mapping loss stays visible.
Normalized fields are not treated as verified semantics.
"""
from gabriel.identity.knowledge_base import ocsf_index
from gabriel.identity.source_events import validate_event

AUTH_CLASS = 'authentication'


def _class_meta():
    for row in ocsf_index()['classes']:
        if row['name'] == AUTH_CLASS:
            return row
    raise ValueError('ocsf_authentication_class_missing')


def project(event):
    event = validate_event(event)
    meta = _class_meta()
    lost = [
        'actor_alias_is_pseudonymous_not_ocsf_user',
        'origin_alias_is_not_a_verified_endpoint',
        'source_clock_unverified',
        'source_bytes_unverified',
        'source_category_collapsed_to_logon_failure',
    ]
    return dict(
        schema='gabriel-ocsf-aligned-v1',
        ocsf_version=ocsf_index()['version'],
        ocsf_compliant=False,
        class_name=meta['name'],
        class_uid=meta['class_uid'],
        category=meta['category'],
        activity='logon_failure',
        time=event['reported_event_time'],
        observed_time=event['observed_at'],
        case_id=event['case_id'],
        evidence_id=event['evidence_id'],
        native_event_id=event['native_event_id'],
        actor_alias=event['actor_alias'],
        asset_alias=event['asset_alias'],
        source_id=event['source_id'],
        source_product=event['source_product'],
        source_category=event['category'],
        mapping_loss=lost,
        source_authenticated=False,
        verified_semantics=False,
        attack_status='unknown',
    )
