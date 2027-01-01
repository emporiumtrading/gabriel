"""Packaged production routing model. Generated fixtures only."""
from hashlib import sha256
import json
from pathlib import Path

import pytest

from gabriel.identity.routing_model import (
    ARTIFACT,
    MAX_MODEL_BYTES,
    PRODUCTION_ID,
    RoutingModelError,
    load,
    production_pointer,
    require_production,
    route,
    route_roles,
)
from gabriel.identity.specialist_contracts import ROLES

ROOT = Path(__file__).resolve().parents[2]
CLASSROOM = ROOT / "testing/gabriel_browser/candidate87.json"
APPROVED = "26edfca51dd3cbb5cccf024be64d5724828476bb1cd66ff9a88fc63088233f57"


def test_packaged_model_matches_approved_hash_and_classroom_copy():
    packaged = ARTIFACT.read_bytes()
    assert sha256(packaged).hexdigest() == APPROVED
    assert ARTIFACT.stat().st_size == 1210876
    assert ARTIFACT.stat().st_size > 1024 * 1024
    assert MAX_MODEL_BYTES >= ARTIFACT.stat().st_size
    if CLASSROOM.is_file():
        assert CLASSROOM.read_bytes() == packaged
    pointer = require_production()
    assert pointer["id"] == PRODUCTION_ID
    assert pointer["sha256"] == APPROVED
    assert Path(pointer["path"]).name == "candidate87.json"
    assert "testing" not in Path(pointer["path"]).parts
    assert load()["tasks"][0]["bias"] and len(load()["tasks"][0]["bias"]) == len(ROLES)


def test_missing_or_mismatched_model_fails_closed(tmp_path, monkeypatch):
    import gabriel.identity.routing_model as routing_model

    missing = tmp_path / "candidate87.json"
    monkeypatch.setattr(routing_model, "ARTIFACT", missing)
    routing_model.load.cache_clear()
    with pytest.raises(RoutingModelError, match="routing_model_unavailable"):
        routing_model.load()

    missing.write_bytes(b'{"mean":[],"tasks":[]}')
    routing_model.load.cache_clear()
    with pytest.raises(RoutingModelError, match="routing_model_hash_mismatch"):
        routing_model.load()
    routing_model.load.cache_clear()


def test_route_uses_packaged_model_for_generated_observations():
    observations = [
        ("Report", "Generated readiness investigation found a missing telemetry collector."),
        ("Verification", "The generated fixture records an unverified coverage gap."),
    ]
    lead, peer, detail = route((ROLES[0], ROLES[1]), observations)
    assert lead in ROLES and peer in ROLES
    assert detail["model"] == PRODUCTION_ID
    ordered, record = route_roles(list(ROLES), [
        {"type": "coverage", "data": {"state": "missing", "source": "generated collector"}},
        {"type": "alert", "data": {"category": "alert", "state": "open"}},
    ])
    assert record["used"] is True
    assert record["id"] == PRODUCTION_ID
    assert record["sha256"] == APPROVED
    assert ordered[0] in ROLES
    assert production_pointer()["training_digest"] == APPROVED
    json.dumps(record)
