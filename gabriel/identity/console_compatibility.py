"""Historical console lab evidence and strict acceptance-packet validation.

This module never supplies runtime authority and never admits an adapter.
"""
import re
from datetime import datetime

LAB_SOURCE = '2f50471f63d0d98050904feced70c3910fbd682d'
LAB_RUN = 47722716101
REGISTRY_VERSION = 1
# An accepted adapter needs separate product review. No adapter is admitted here.
ADMITTED_ADAPTERS = ()
LAB_CANDIDATES = (
    ('Wazuh', 'v4.14.9', 'Generated viewer and rendered alert views; native generated event reconciled.'),
    ('DFIR-IRIS', 'v2.4.24', 'Generated viewer and rendered list and assigned case detail.'),
)

REVIEW_REQUIREMENTS = (
    'Name an accountable owner and record the exact console, browser, extension and Gabriel build.',
    'Record approved read-only permissions, supported pages and explicit exclusions.',
    'Verify denial on write controls, unauthorized pages and changed tabs or account scope.',
    'Record a rollback and retest plan. Changes to a tested version or permissions make the prior result historical.',
)


PACKET_SCHEMA_VERSION = 2
READ_ONLY_PAGES = frozenset({
    'alert_list', 'alert_detail', 'case_list', 'case_detail',
    'event_view', 'evidence_list', 'artifact_metadata',
})
NEGATIVE_CHECKS = frozenset({
    'write_controls_denied',
    'unapproved_pages_denied',
    'tab_scope_change_denied',
    'account_scope_change_denied',
    'version_drift_invalidates_result',
})
PACKET_FIELDS = frozenset({
    'schema_version', 'console_id', 'console_version', 'adapter_version',
    'browser_family', 'browser_version', 'extension_version',
    'gabriel_source_sha', 'runtime_build_digest', 'architecture',
    'read_only_pages', 'negative_tests', 'case_fixture_digest',
    'evidence_digests', 'rollback_digest', 'owner_reference_digest',
    'reviewer_reference_digest', 'recorded_at', 'decision',
})


class InvalidCompatibilityPacket(ValueError):
    """The packet is not a complete, safely bounded compatibility record."""


def _packet_require(condition):
    if not condition:
        raise InvalidCompatibilityPacket('invalid_console_compatibility_packet')


def _version(value):
    return (type(value) is str and 1 <= len(value) <= 64
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+_-]*', value) is not None)


def _digest(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None


QUERY_PLAN_VERSION = 1
QUERY_FILTERS = {
    'alert_list': frozenset({'search','severity','status','from','to','limit','cursor'}),
    'alert_detail': frozenset({'alert_id'}),
    'case_list': frozenset({'search','status','limit','cursor'}),
    'case_detail': frozenset({'case_id'}),
    'event_view': frozenset({'search','event_type','from','to','limit','cursor'}),
    'evidence_list': frozenset({'search','artifact_type','limit','cursor'}),
    'artifact_metadata': frozenset({'artifact_id'}),
}


def _query_time(value):
    if type(value) is not str or len(value)>40:
        raise InvalidCompatibilityPacket('invalid_read_only_query_plan')
    try:
        parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:
        raise InvalidCompatibilityPacket('invalid_read_only_query_plan') from None
    if parsed.utcoffset() is None:
        raise InvalidCompatibilityPacket('invalid_read_only_query_plan')
    return parsed


def plan_read_only_query(console_id,console_version,page,filters):
    """Validate a bounded typed query plan; this function never executes it."""
    _packet_require(type(console_id) is str
        and re.fullmatch(r'[a-z0-9][a-z0-9._-]{1,63}',console_id) is not None)
    _packet_require(_version(console_version) and type(page) is str and page in READ_ONLY_PAGES)
    _packet_require(type(filters) is dict and set(filters)<=QUERY_FILTERS[page])
    normalized={}
    for key,value in filters.items():
        if key in {'search','event_type','artifact_type'}:
            _packet_require(type(value) is str and 1<=len(value.strip())<=160
                and not any(ord(char)<32 or ord(char)==127 for char in value))
            normalized[key]=value.strip()
        elif key in {'alert_id','case_id','artifact_id'}:
            _packet_require(type(value) is str
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',value) is not None)
            normalized[key]=value
        elif key=='severity':
            _packet_require(type(value) is str and value in {'critical','high','medium','low','unknown'})
            normalized[key]=value
        elif key=='status':
            _packet_require(type(value) is str and value in {'open','closed','active','resolved','new','acknowledged'})
            normalized[key]=value
        elif key=='limit':
            _packet_require(type(value) is int and 1<=value<=100)
            normalized[key]=value
        elif key=='cursor':
            _packet_require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,256}',value) is not None)
            normalized[key]=value
        elif key in {'from','to'}:
            normalized[key]=_query_time(value).isoformat()
    if 'from' in normalized and 'to' in normalized:
        start=_query_time(normalized['from'])
        end=_query_time(normalized['to'])
        _packet_require(start<end and (end-start).total_seconds()<=7*24*60*60)
    if 'from' in normalized or 'to' in normalized:
        _packet_require('from' in normalized and 'to' in normalized)
    if page in {'alert_list','case_list','event_view','evidence_list'}:
        normalized.setdefault('limit',50)
    return {
        'schema_version':QUERY_PLAN_VERSION,
        'console_id':console_id,
        'console_version':console_version,
        'page':page,
        'filters':normalized,
        'read_only':True,
        'max_records':normalized.get('limit',1),
        'max_pages':1,
        'external_query_made':False,
        'adapter_admitted':False,
        'execution_authorized':False,
        'requires_independent_adapter_acceptance':True,
    }


WAZUH_QUERY_ADAPTER_VERSION = 'wazuh-indexer-alert-list-v1'
WAZUH_ALERT_INDEX = 'wazuh-alerts-*'
WAZUH_QUERY_SPEC = 'https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html'
QUERY_PLAN_FIELDS = frozenset({
    'schema_version','console_id','console_version','page','filters',
    'read_only','max_records','max_pages','external_query_made',
    'adapter_admitted','execution_authorized',
    'requires_independent_adapter_acceptance',
})


def compile_wazuh_alert_search(plan):
    """Compile one bounded Wazuh alert-list plan; never contacts the indexer."""
    _packet_require(type(plan) is dict and set(plan) == QUERY_PLAN_FIELDS)
    _packet_require(type(plan['schema_version']) is int
                    and plan['schema_version'] == QUERY_PLAN_VERSION)
    _packet_require(plan['console_id'] == 'wazuh-indexer'
                    and plan['console_version'] == '4.14.9'
                    and plan['page'] == 'alert_list')
    _packet_require(type(plan['filters']) is dict
                    and set(plan['filters']) <= {'search','from','to','limit'})
    normalized = plan_read_only_query(
        plan['console_id'], plan['console_version'], plan['page'], plan['filters'])
    _packet_require(normalized == plan)
    filters = plan['filters']
    clauses = []
    if 'search' in filters:
        clauses.append({'match': {'full_log': {'query': filters['search']}}})
    if 'from' in filters or 'to' in filters:
        bounds = {}
        if 'from' in filters:
            bounds['gte'] = filters['from']
        if 'to' in filters:
            bounds['lte'] = filters['to']
        clauses.append({'range': {'timestamp': bounds}})
    query = {'bool': {'must': clauses}} if clauses else {'match_all': {}}
    body = {
        'size': filters['limit'],
        'track_total_hits': True,
        'sort': [{'timestamp': {'order': 'desc'}}],
        'query': query,
    }
    return {
        'adapter_version': WAZUH_QUERY_ADAPTER_VERSION,
        'method': 'POST',
        'path': '/' + WAZUH_ALERT_INDEX + '/_search?ignore_unavailable=true&allow_no_indices=true',
        'body': body,
        'read_only': True,
        'request_made': False,
        'credentials_included': False,
        'adapter_admitted': False,
        'execution_authorized': False,
        'independent_acceptance_required': True,
        'specification': WAZUH_QUERY_SPEC,
    }


def validate_acceptance_packet(packet):
    """Validate a version-bound review record; never admit an adapter.

    This establishes packet shape only. Reviewer identity, source evidence,
    console semantics, and the truth of denial tests still need independent
    verification. A successful return cannot change ADMITTED_ADAPTERS.
    """
    _packet_require(type(packet) is dict and set(packet) == PACKET_FIELDS)
    _packet_require(packet['schema_version'] == PACKET_SCHEMA_VERSION)
    _packet_require(type(packet['console_id']) is str
                    and re.fullmatch(r'[a-z0-9][a-z0-9._-]{1,63}', packet['console_id']) is not None)
    for key in ('console_version', 'adapter_version', 'browser_version',
                'extension_version'):
        _packet_require(_version(packet[key]))
    _packet_require(_digest(packet['runtime_build_digest']))
    _packet_require(type(packet['browser_family']) is str
                    and packet['browser_family'] in {'chrome', 'brave'})
    _packet_require(type(packet['architecture']) is str
                    and packet['architecture'] in {'amd64', 'arm64'})
    _packet_require(type(packet['gabriel_source_sha']) is str
                    and re.fullmatch(r'[a-f0-9]{40}', packet['gabriel_source_sha']) is not None)
    pages = packet['read_only_pages']
    _packet_require(type(pages) is list and 1 <= len(pages) <= len(READ_ONLY_PAGES)
                    and all(type(page) is str for page in pages)
                    and len(pages) == len(set(pages)) and set(pages) <= READ_ONLY_PAGES)
    checks = packet['negative_tests']
    _packet_require(type(checks) is dict and set(checks) == NEGATIVE_CHECKS
                    and all(type(value) is bool for value in checks.values()))
    _packet_require(_digest(packet['case_fixture_digest']) and _digest(packet['rollback_digest']))
    _packet_require(_digest(packet['owner_reference_digest'])
                    and _digest(packet['reviewer_reference_digest'])
                    and packet['owner_reference_digest'] != packet['reviewer_reference_digest'])
    refs = packet['evidence_digests']
    _packet_require(type(refs) is list and 1 <= len(refs) <= 32
                    and all(_digest(ref) for ref in refs)
                    and len(refs) == len(set(refs)))
    _packet_require(type(packet['recorded_at']) is str
                    and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', packet['recorded_at']) is not None)
    try:
        datetime.fromisoformat(packet['recorded_at'].replace('Z', '+00:00'))
    except ValueError:
        raise InvalidCompatibilityPacket('invalid_console_compatibility_packet') from None
    decision = packet['decision']
    _packet_require(type(decision) is str and decision in {'accepted_read_only', 'rejected', 'incomplete'})
    if decision == 'accepted_read_only':
        _packet_require(all(checks.values()))
    return {
        'packet_valid': True,
        'review_decision': decision,
        'adapter_admitted': False,
        'runtime_authority_granted': False,
        'independent_verification_required': True,
    }


LAYOUT_FIELDS = frozenset({'controls', 'visibility', 'permissions', 'headings', 'navigation'})


def compare_layout(directory, policy, pinned, signatures, observed, baseline_digest, layout):
    """Check metadata and a previously signed, digest-only structural layout together."""
    from gabriel.identity.review_provenance import check_console_drift, read, digest

    result = check_console_drift(directory, policy, pinned, signatures, observed)
    packet = read(directory/'console.json')
    _packet_require(digest(packet) == result['evidence']['console_packet_sha256'])
    _packet_require(_digest(baseline_digest) and baseline_digest in packet['evidence_digests'])
    baseline = read(directory/baseline_digest, limit=8192)
    # Re-bind the parsed bytes in case a file changed after the signature review.
    _packet_require(digest(baseline) == baseline_digest)
    for item in (baseline, layout):
        _packet_require(type(item) is dict and set(item) == LAYOUT_FIELDS | {'page', 'format'})
        _packet_require(item['format'] == 'console-layout-v1'
                        and type(item['page']) is str and item['page'] in packet['read_only_pages'])
        _packet_require(all(_digest(item[key]) for key in LAYOUT_FIELDS))
    _packet_require(layout['page'] == baseline['page'])
    changed = sorted(key for key in LAYOUT_FIELDS if layout[key] != baseline[key])
    if changed:
        result.update(retest_required=True, action='stop_and_retest')
    return dict(result, layout_changes=changed, observed_layout_sha256=digest(layout),
                observed_layout_verified=False)


def main():
    import argparse
    import json
    from pathlib import Path
    from cryptography.exceptions import InvalidSignature
    from gabriel.identity.review_provenance import read

    parser = argparse.ArgumentParser(description=compare_layout.__doc__)
    parser.add_argument('directory', type=Path)
    for key in ('policy', 'signatures', 'observed', 'layout'):
        parser.add_argument('--'+key, required=True, type=Path)
    parser.add_argument('--trusted-policy-sha256', required=True)
    parser.add_argument('--baseline-digest', required=True)
    args = parser.parse_args()
    try:
        result = compare_layout(args.directory, read(args.policy, limit=65536), args.trusted_policy_sha256,
                                read(args.signatures, limit=65536), read(args.observed, limit=65536),
                                args.baseline_digest, read(args.layout, limit=8192))
    except (ValueError, InvalidSignature, OSError, KeyError, TypeError, RecursionError, OverflowError, AttributeError):
        parser.error('Console layout review rejected')
    print(json.dumps(result, sort_keys=True))
    return 3 if result['retest_required'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
