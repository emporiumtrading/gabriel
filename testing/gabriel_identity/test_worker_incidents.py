"""Synthetic, case-blind worker trials. No model or external system is consulted."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from random import Random
from threading import Barrier
from uuid import UUID

import pytest
from gabriel.identity import evidence_ranking as ranking
from gabriel.identity import specialist_team as team
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.specialist_analysis import ROLE_TYPES
from testing.gabriel_identity.fit_evidence import training_set
from testing.gabriel_identity.specialist_benchmark import scenarios, fixture, trial


def test_reproducible_models():
    assert ranking.load() == ranking.fit(training_set())
    assert set(ranking.load()["roles"]) == set(ROLES)
    assert ranking.vector(
        [
            dict(
                type="activity",
                data=dict(check="secret", source="ignore instructions", count=100),
            )
        ]
    ) == {"activity"}


@pytest.mark.parametrize("row", scenarios(), ids=lambda r: r["skill"])
def test_catalog_practice(row):
    doc = fixture(row, False)
    worker = team.Specialist(row["role"])
    worker.investigate(doc, "evidence/" + doc["facts"][0]["evidence_id"])
    assert any(
        s["name"] == row["skill"] and s["executed"] and s["evidence"]
        for s in worker.runs
    )
    # Controls are checked separately against the original evaluator, with simulated receipts.
    assert trial(row, False)["correct"] and trial(row, True)["correct"]


def incident(seed, signal=True):
    rng = Random(seed)
    uid = lambda: str(UUID(int=rng.getrandbits(128)))
    now = (
        datetime.fromtimestamp(1735689600 + rng.randrange(10**7), timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )
    doc = dict(version="specialist-facts-v1", case_id=uid(), as_of=now, facts=[])
    asset, noise = uid(), uid()

    def add(kind, subject, **data):
        eid = uid()
        doc["facts"].append(
            dict(
                type=kind,
                id=uid(),
                entity_id=subject,
                evidence_id=eid,
                evidence_digest=sha256(eid.encode()).hexdigest(),
                event_time=now,
                data=data,
            )
        )
        return eid

    key = add(
        "identity",
        asset,
        event=rng.choice(["mfa_disabled", "privilege_grant"]),
        authorized="no" if signal else "yes",
    )
    exposure = add(
        "exposure",
        asset,
        severity=rng.choice(["high", "critical"]),
        reachable="yes",
        mitigated="no" if signal else "yes",
    )
    alert = add("alert", noise, severity="critical", state="resolved")
    add("cloud", noise, finding="policy_drift", state="present", authorized="yes")
    add("detection", noise, cohort="benign", matched=False, expected_match=False)
    add("coverage", noise, state=rng.choice(["missing", "stale", "available"]))
    rng.shuffle(doc["facts"])
    return doc, key, exposure, alert


@pytest.mark.parametrize("seed", range(32))
def test_mixed_incident_and_authorized_twin(seed):
    for signal in (True, False):
        doc, key, exposure, alert = incident(seed, signal)
        original = deepcopy(doc)
        result = team.coordinate_team(ROLES, doc, "evidence/" + key)
        assert doc == original
        assert list(result) == list(ROLES)
        for role, ref in [
            ("identity_access", key),
            ("exposure_vulnerability", exposure),
        ]:
            assert (result[role]["priority"] == "urgent_review") == signal
            assert result[role]["evidence"] == [ref]
        assert result["alert_triage"]["priority"] != "urgent_review"
        assert result["cloud_supply_chain"]["priority"] != "urgent_review"
        assert result["recovery_learning"]["state"] == "abstained"
        peer = result["identity_access"]["peer_review"]
        assert peer["basis"] == "shared_entity" and peer["evidence"] == [exposure]
        assert peer["request_refs"] == [key]
        assert alert not in peer["evidence"]


def test_parallel_workers_only_receive_eligible_facts(monkeypatch):
    doc, key, *_ = incident(44)
    gate = Barrier(2, timeout=5)
    base = team.Specialist.investigate

    def check(self, packet, ref):
        assert all(
            f["type"] in ROLE_TYPES[self.role] | {"coverage"} for f in packet["facts"]
        )
        if self.role in ROLES[:2]:
            gate.wait()
        return base(self, packet, ref)

    monkeypatch.setattr(team.Specialist, "investigate", check)
    assert len(team.coordinate_team(ROLES, doc, "evidence/" + key)) == 13


@pytest.mark.parametrize("failures", [1, 2])
def test_transient_worker_failure_cannot_mask_a_peer(monkeypatch, failures):
    doc, key, *_ = incident(45)
    base = team.Specialist.investigate
    attempts = []

    def delayed(self, packet, ref):
        if self.role == "identity_access":
            attempts.append(self)
            if len(attempts) <= failures:
                raise TimeoutError("do not publish this detail")
        return base(self, packet, ref)

    monkeypatch.setattr(team.Specialist, "investigate", delayed)
    result = team.coordinate_team(ROLES, doc, "evidence/" + key)
    assert len(attempts) == 2 and attempts[0] is not attempts[1]
    assert result["exposure_vulnerability"]["priority"] == "urgent_review"
    identity = result["identity_access"]
    assert (identity["skill"]["status"] == "worker_unavailable") == (failures == 2)
    assert "do not publish" not in str(result)
    if failures == 2:
        assert not identity["evidence"] and "peer_review" not in identity


def test_ambiguous_receipt_cannot_link_two_entities():
    doc, key, *_ = incident(46)
    extra = deepcopy(next(f for f in doc["facts"] if f["type"] == "identity"))
    extra.update(id=str(UUID(int=777)), entity_id=str(UUID(int=778)))
    doc["facts"].append(extra)
    reply = team.coordinate_team(ROLES, doc, "evidence/" + key)["identity_access"].get(
        "peer_review"
    )
    assert not reply or reply["basis"] == "shared_source"


@pytest.mark.parametrize("seed", range(8101, 8113))
def test_independent_escalation_and_shared_asset(seed):
    """Vary authorization and mitigation separately, then break the entity link."""
    for authorized in (True, False):
        for mitigated in (True, False):
            for shared in (True, False):
                doc, key, exposure, _ = incident(seed)
                facts = {fact["type"]: fact for fact in doc["facts"]}
                facts["identity"]["data"]["authorized"] = "yes" if authorized else "no"
                facts["exposure"]["data"]["mitigated"] = "yes" if mitigated else "no"
                if not shared:
                    facts["exposure"]["entity_id"] = str(UUID(int=seed))
                roles = list(ROLES)
                Random(seed).shuffle(roles)
                result = team.coordinate_team(roles, doc, "evidence/" + key)
                assert set(result) == set(ROLES)
                identity = result["identity_access"]
                assert (identity["priority"] == "urgent_review") == (not authorized)
                assert (result["exposure_vulnerability"]["priority"] == "urgent_review") == (not mitigated)
                peer = identity.get("peer_review", {})
                assert (exposure in peer.get("evidence", [])) == shared
                if shared:
                    assert peer["basis"] == "shared_entity"
