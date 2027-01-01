"""Continue a sealed assessment that stopped before its first case."""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from . import offline_readiness, owner_impact_exam
from .blind_series import build, fingerprint, load, validate

base = owner_impact_exam.base


@contextmanager
def reserve(directory):
    with (directory / ".assessment-resume.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify_unopened(directory, name, model, image):
    expected_files = {f"{name}-{suffix}" for suffix in ("manifest.json","key.json","pack.json","trace.jsonl")}
    if {p.name for p in directory.glob(f"{name}-*")} != expected_files:
        raise ValueError("An assessment record is missing or a case was already presented")
    if (directory / f"{name}-trace.jsonl").stat().st_size:
        raise ValueError("Reviewer trace already contains a decision")
    manifest = load(directory / f"{name}-manifest.json")
    pack = directory / f"{name}-pack.json"
    key = directory / f"{name}-key.json"
    batch = validate(load(pack))
    with (patch.object(base, "integrity_review", owner_impact_exam.owner_impact),
          patch.object(base.trial.semantic_review, "FILE", Path(__file__).with_name("candidate87.json"))):
        if (manifest["runtime"] != owner_impact_exam.seal(image) or manifest["build"] != build(model)
                or manifest["batches"] != {name:dict(batch=batch,key_sha256=fingerprint(key))}
                or load(key)["batch"] != batch):
            raise ValueError("Sealed evidence or runtime changed")


def resume(model, image, name):
    if not offline_readiness.stable(model, delays=(0,5,20,5)):
        raise RuntimeError("Local reviewer did not pass consecutive case-free checks")
    with reserve(base.ROOT):
        verify_unopened(base.ROOT,name,model,image)
        saved = Path(mkdtemp(prefix=f".unopened-{name}-",dir=base.ROOT))
        moved = []
        try:
            for suffix in ("trace.jsonl","manifest.json"):
                source = base.ROOT / f"{name}-{suffix}"
                dest = saved / source.name
                os.rename(source,dest)
                moved.append((dest,source))
        except OSError:
            for dest,source in reversed(moved):
                os.rename(dest,source)
            raise
        owner_impact_exam.run(image,model,name)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image")
    p.add_argument("model", type=Path)
    p.add_argument("name", choices=["challenge121","challenge122"])
    a=p.parse_args()
    resume(a.model,a.image,a.name)
