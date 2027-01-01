"""Run bounded, case-free health checks before opening an independent pack."""
import argparse
import json
from pathlib import Path
import subprocess
import time

from .incident_classroom import DECISIONS
from .semantic_review import assess


def probe(reviewer):
    # The classroom inference wrapper has its own long backoff. Do not
    # multiply that budget by nesting it inside the readiness loop.
    rows = [["1", "Receiver check."], ["2", "No records available."]]
    if not assess(rows):
        return False
    request = dict(task="Check available evidence and cite one record.",
                   observations=[dict(index=i,time=t,content=v) for i,(t,v) in enumerate(rows)],
                   missing=[], options=[dict(index=i,answer=v) for i,v in enumerate(DECISIONS.values())])
    try:
        process = subprocess.run([str(reviewer)], input=json.dumps(request)+"\n", text=True,
                                 capture_output=True, timeout=45)
    except subprocess.TimeoutExpired:
        return False
    if process.returncode in {8, 10, 12}:
        return False
    if process.returncode:
        raise RuntimeError(f"Reviewer health failed ({process.returncode}). No case opened.")
    choice, ref = map(int, process.stdout.split())
    return choice in range(len(DECISIONS)) and ref in (0,1)


def stable(reviewer, *, check=probe, sleep=time.sleep, delays=(0, 5, 20, 5, 60, 5, 120, 5)):
    successes = 0
    for delay in delays:
        if delay:
            sleep(delay)
        if check(reviewer):
            successes += 1
            if successes >= 2:
                return True
        else:
            successes = 0
    return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reviewer", type=Path)
    if not stable(parser.parse_args().reviewer.resolve(strict=True)):
        raise SystemExit("Local reviewer unavailable. No cases opened.")
    print("Two consecutive local readiness checks passed.", flush=True)
