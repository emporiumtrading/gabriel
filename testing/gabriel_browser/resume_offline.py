"""Resume only on fresh material after a case-free health gate. Never replay a started case."""
import argparse
from pathlib import Path
import secrets
from unittest.mock import patch

from . import corroboration_exam, offline_readiness, unseen_tail
from .blind_series import CHARTERS, fingerprint, load, validate

EXPECTED = "94f07923fe85ff6c974469792c568b6f514a973d33669899e51474aed9384d87"
base = corroboration_exam.base


def resume(model, image, source=None, *, ready=offline_readiness.stable):
    if not ready(model):
        raise RuntimeError("Local reviewer unavailable. No assessment opened.")
    if source is None:
        with patch.object(base, "run_sealed", unseen_tail.run_tail):
            corroboration_exam.run(image, model, "challenge118")
        return
    if any(base.ROOT.glob("challenge119-*")):
        raise ValueError("Existing assessment must be retained")
    if fingerprint(source) != EXPECTED:
        raise ValueError("Changed source")
    items = load(source)
    if sorted(r["lead"] for r in items) != sorted(CHARTERS):
        raise ValueError("Incomplete roster")
    secrets.SystemRandom().shuffle(items)
    rows = [dict(observations=r["observations"],gaps=[]) for r in items]
    key = dict(batch=validate(rows),answers=[dict(lead=r["lead"],label=r["label"]) for r in items])
    base.trial.write("challenge119-pack.json",rows)
    base.trial.write("challenge119-key.json",key)
    corroboration_exam.run(image, model, "challenge119")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--unseen-tail", action="store_true")
    mode.add_argument("--fresh", type=Path)
    args = parser.parse_args()
    resume(args.model, args.image, args.fresh)
