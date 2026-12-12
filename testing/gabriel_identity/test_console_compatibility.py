"""Strict read-only console compatibility packet validation."""
from copy import deepcopy
import pytest

from gabriel.identity import console_compatibility as compatibility


def packet():
    return {
        "schema_version": compatibility.PACKET_SCHEMA_VERSION,
        "console_id": "wazuh",
        "console_version": "4.14.9",
        "adapter_version": "1.0.0",
        "browser_family": "chrome",
        "browser_version": "155.0.8059.84",
        "extension_version": "0.3.0",
        "gabriel_source_sha": "a" * 40,
        "runtime_build_digest": "2" * 64,
        "architecture": "arm64",
        "read_only_pages": ["alert_list", "alert_detail"],
        "negative_tests": {name: True for name in compatibility.NEGATIVE_CHECKS},
        "case_fixture_digest": "b" * 64,
        "evidence_digests": ["c" * 64],
        "rollback_digest": "d" * 64,
        "owner_reference_digest": "e" * 64,
        "reviewer_reference_digest": "f" * 64,
        "recorded_at": "2026-12-10T05:00:00Z",
        "decision": "accepted_read_only",
    }


def test_packet_validation_is_not_adapter_admission():
    result = compatibility.validate_acceptance_packet(packet())
    assert result == {
        "packet_valid": True,
        "review_decision": "accepted_read_only",
        "adapter_admitted": False,
        "runtime_authority_granted": False,
        "independent_verification_required": True,
    }
    assert compatibility.ADMITTED_ADAPTERS == ()


@pytest.mark.parametrize("mutation", [
    lambda p: p["negative_tests"].update(write_controls_denied=False),
    lambda p: p["negative_tests"].update(tab_scope_change_denied=False),
    lambda p: p["negative_tests"].update(account_scope_change_denied=False),
    lambda p: p.update(reviewer_reference_digest=p["owner_reference_digest"]),
    lambda p: p.update(read_only_pages=["alert_list", "write_action"]),
    lambda p: p.update(read_only_pages=["alert_list", {}]),
    lambda p: p.update(decision=[]),
    lambda p: p.update(gabriel_source_sha="not-a-commit"),
    lambda p: p.update(extra="secret"),
    lambda p: p.update(rollback_digest="not-a-digest"),
])
def test_acceptance_packet_rejects_incomplete_or_unsafe_records(mutation):
    value = packet()
    mutation(value)
    with pytest.raises(compatibility.InvalidCompatibilityPacket):
        compatibility.validate_acceptance_packet(value)


def test_rejected_and_incomplete_packets_can_be_recorded_without_acceptance():
    value = packet()
    value["decision"] = "incomplete"
    value["negative_tests"]["write_controls_denied"] = False
    result = compatibility.validate_acceptance_packet(value)
    assert result["packet_valid"] is True
    assert result["adapter_admitted"] is False
