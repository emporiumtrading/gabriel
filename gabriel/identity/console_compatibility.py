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
