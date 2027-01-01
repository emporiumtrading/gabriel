"""Standalone controls for the assessment manifest using generated non-incident strings."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .blind_series import CHARTERS, freeze, score, validate


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("Expected rejection")


def controls(root):
    model = root / "example"
    model.write_text("v1")
    cases = [dict(observations=[["1", uuid4().hex], ["2", uuid4().hex]], gaps=[]) for _ in CHARTERS]
    labels = [dict(lead=r, label="gap") for r in CHARTERS]
    key = dict(batch=validate(cases), answers=labels)
    for name in ("a", "b"):
        (root / (name+"-key.json")).write_text(json.dumps(key))
        (root / (name+"-pack.json")).write_text(json.dumps(cases))
    reject(lambda: freeze(root, ["a", "b"], model))
    for row in cases:
        row["observations"] = [["3", t.upper()] for _, t in reversed(row["observations"])]
    (root / "b-pack.json").write_text(json.dumps(cases))
    reject(lambda: freeze(root, ["a", "b"], model))
    manifest = freeze(root, ["a"], model)
    roles = list(CHARTERS)
    receipt = dict(batch=key["batch"], results=[
        dict(lead=role, peer=roles[i-1], decision="abstain", disputed=False)
        for i, role in enumerate(roles)])
    (root / "a-receipt.json").write_text(json.dumps(receipt))
    assert score(root, manifest, model)["a"]["joint"] == 13
    reject(lambda: freeze(root, ["a"], model))
    model.write_text("v2")
    reject(lambda: score(root, manifest, model))
    model.write_text("v1")
    (root / "a-key.json").write_text(json.dumps(key) + " ")
    reject(lambda: score(root, manifest, model))
    (root / "a-key.json").write_text(json.dumps(key))
    (root / "a-pack.json").write_text(json.dumps(cases))
    reject(lambda: score(root, manifest, model))


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        controls(Path(directory))
    print("Freshness, score, prior attempt, reviewer, key and evidence controls passed")


def challenge_controls():
    from unittest.mock import patch
    from . import incident_classroom as lab

    assert lab.missing_record("The audit trail is unavailable.")
    assert lab.missing_record("Missing source checksum.")
    assert not lab.missing_record("The audit trail is complete.")
    assert not lab.missing_record("Missing funds.")
    rows = [("a", "Session records are unavailable."),
            ("b", "Audit confirmed unauthorized use of the account.")]
    for reply in [(0, 1), (1, 1), (0, 0), (None, None)]:
        with patch.object(lab, "infer", return_value=reply):
            assert lab.corroborate_impact("local", rows, ["session"]) == (reply == (0, 1))
    memory = [("a", "A partial memory capture shows a module."), ("b", "Identity unknown.")]
    with patch.object(lab, "infer", return_value=(0, 0)):
        assert lab.verify_disposition("local", "escalate", memory, ["incomplete acquisition"]) == "abstain"
        adverse = [memory[0], ("b", "The module executed and deleted user files.")]
        assert lab.verify_disposition("local", "escalate", adverse, ["incomplete acquisition"]) != "abstain"


if __name__ == "__main__":
    challenge_controls()
    print("Citation binding, unavailable records and independent harm controls passed")
