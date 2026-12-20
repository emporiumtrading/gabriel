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


def test_detached_review_requires_pinned_separate_signers_and_unchanged_evidence(tmp_path):
    from hashlib import sha256
    import json
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from gabriel.identity.review_provenance import PURPOSE, digest, review

    document = packet()
    document['recorded_at'] = '2020-01-01T00:00:00Z'
    for name in ('case_fixture_digest','rollback_digest','evidence_digests'):
        data = ('fixture/' + name).encode()
        checksum = sha256(data).hexdigest()
        (tmp_path/checksum).write_bytes(data)
        document[name] = [checksum] if name == 'evidence_digests' else checksum
    layout = dict.fromkeys(compatibility.LAYOUT_FIELDS, '1'*64)
    layout.update(page='alert_list', format='console-layout-v1')
    checksum = digest(layout)
    from gabriel.identity.model_evaluation import canonical
    (tmp_path/checksum).write_bytes(canonical(layout))
    document['evidence_digests'].append(checksum)
    (tmp_path/'console.json').write_text(json.dumps(document))
    keys = {role:Ed25519PrivateKey.generate() for role in ('owner','reviewer')}
    signers = {role:dict(id=document[role+'_reference_digest'],
                         public_key=key.public_key().public_bytes_raw().hex()) for role,key in keys.items()}
    policy = dict(purpose=PURPOSE,kind='console',source_sha=document['gabriel_source_sha'],
                  runtime_sha256=document['runtime_build_digest'],subject_sha256=digest(document),
                  valid_from='2020-01-01T00:00:00Z',expires_at='2100-01-01T00:00:00Z',signers=signers)
    pinned = digest(policy)
    proposed = review(tmp_path,policy,pinned)
    assert not proposed['signatures_verified']
    messages = proposed['messages_hex']
    signatures = {role:key.sign(bytes.fromhex(messages[role])).hex() for role,key in keys.items()}
    result = review(tmp_path,policy,pinned,signatures)
    assert result['signatures_verified'] and not result['production_admitted']
    assert result['human_acceptance']=='pending' and compatibility.ADMITTED_ADAPTERS==()
    from gabriel.identity.review_provenance import check_console_drift
    check=check_console_drift(tmp_path,policy,pinned,signatures,document)

    def compare(current, base=checksum, packet=document):
        return compatibility.compare_layout(tmp_path, policy, pinned, signatures, packet, base, current)

    assert compare(layout)['action'] == 'manual_approval_required'
    for key in compatibility.LAYOUT_FIELDS:
        drift = compare(dict(layout, **{key: '2'*64}))
        assert drift['layout_changes'] == [key] and drift['action'] == 'stop_and_retest'
        assert drift['retest_required'] and not drift['runtime_authority_granted']
    assert compare(layout, packet=dict(document, console_version='6.0'))['retest_required']
    for invalid in [dict(layout, page='alert_detail'), dict(layout, controls='raw'), dict(layout, extra=True)]:
        with pytest.raises(ValueError):
            compare(invalid)
    with pytest.raises(ValueError):
        compare(layout, base='a'*64)
    assert check['action']=='manual_approval_required' and not check['runtime_authority_granted']
    newer=dict(document,console_version='5.0.0',read_only_pages=['alert_list'])
    changed=check_console_drift(tmp_path,policy,pinned,signatures,newer)
    assert changed['action']=='stop_and_retest' and changed['changed_fields']==['console_version','read_only_pages']
    assert not changed['observed_signatures_verified'] and not changed['production_admitted']
    with pytest.raises(ValueError):
        check_console_drift(tmp_path,policy,pinned,None,newer)
    with pytest.raises(InvalidSignature):
        review(tmp_path,policy,pinned,dict(signatures,reviewer=signatures['owner']))
    with pytest.raises(ValueError):
        review(tmp_path,policy,pinned,{'owner':signatures['owner']})
    with pytest.raises(ValueError):
        review(tmp_path,policy,'a'*64,signatures)
    expired = dict(policy,expires_at='2020-01-02T00:00:00Z')
    with pytest.raises(ValueError):
        review(tmp_path,expired,digest(expired))
    shared = deepcopy(policy)
    shared['signers']['reviewer']['public_key'] = signers['owner']['public_key']
    with pytest.raises(ValueError):
        review(tmp_path,shared,digest(shared))
    (tmp_path/document['rollback_digest']).write_bytes(b'altered fixture')
    with pytest.raises(ValueError):
        review(tmp_path,policy,pinned,signatures)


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
