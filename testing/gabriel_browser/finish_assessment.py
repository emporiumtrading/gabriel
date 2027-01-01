"""Recover a missing score from a complete and independently verified first-attempt receipt."""
import sys
from pathlib import Path
from unittest.mock import patch
from . import followup_audit, owner_impact_exam
from .blind_series import load, score

base = owner_impact_exam.base


def finish(number, model):
    if number not in (120,121,122):
        raise ValueError("Unexpected policy")
    name = f"challenge{number}"
    directory = base.ROOT
    weights = Path(__file__).with_name("candidate87.json")
    if (directory / f"{name}-scores.json").exists():
        raise ValueError("Score already present")
    manifest = load(directory / f"{name}-manifest.json")
    with patch.object(base.trial.semantic_review, "FILE", weights):
        expected = score(directory,manifest,model)
    # Recompute the policy decisions from the saved reviewer votes, verify the
    # full frozen runtime, source hashes, ordered journal and worker counts.
    checked = followup_audit.check(number, pending_scores=expected)
    if checked["totals"]["incomplete"] or checked["totals"]["cases"] != 13:
        raise ValueError("Incomplete pack")
    base.trial.write(f"{name}-scores.json", expected)
    return expected


if __name__ == "__main__":
    print(finish(int(sys.argv[1]), Path(sys.argv[2])))
