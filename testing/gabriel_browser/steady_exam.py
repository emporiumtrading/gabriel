"""Single-flight transport for sealed Mac classroom runs. Never replay a case."""
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import threading
import time

from . import incident_classroom as classroom
from . import guarded_exam as exam
from .blind_series import build, fingerprint, load, validate
from .focus_report import DIRECTORY


def wait_ready(model, probe, sleep=time.sleep):
    """Only harmless health probes may be repeated during a service outage."""
    for delay in (0, 10, 30, 60):
        if delay:
            sleep(delay)
        if probe(model):
            return True
    return False


@contextmanager
def single_flight(stats):
    # The frozen investigator starts two independent threads. Serialize only
    # model access in this dedicated CLI process, retaining the original infer
    # function's retry exclusions and exact input, output and refusal behavior.
    native = classroom.infer
    lock = threading.Lock()

    def queued(*args, **kwargs):
        with lock:
            stats["requests"] += 1
            result = native(*args, **kwargs)
            if result[0] is None:
                stats["no_response"] += 1
            return result

    classroom.infer = queued
    try:
        yield
    finally:
        classroom.infer = native


def verify(directory, model, waves):
    jobs = []
    expected = build(model)
    for wave in waves:
        path = directory/f"trial{wave}-manifest.json"
        manifest = load(path)
        names = [f"{writer}{wave}" for writer in ("delta","sparrow","oak")]
        if manifest["build"] != expected or set(manifest["batches"]) != set(names):
            raise ValueError("Wrong reviewer or packs")
        for name in names:
            seal = manifest["batches"][name]
            if any((directory/(name+s)).exists() for s in ("-receipt.json","-attempt.jsonl")):
                raise ValueError("Prior first attempt exists")
            if (fingerprint(directory/(name+"-key.json")) != seal["key_sha256"]
                or validate(load(directory/(name+"-pack.json"))) != seal["batch"]):
                raise ValueError("Changed evidence or key")
            jobs.append((path, name))
    return jobs


def run(directory, model, waves):
    trace = directory/f"service-{waves[0]}-{waves[-1]}.jsonl"
    def health(model):
        return wait_ready(model, exam.ready)

    if not all(health(model) for _ in range(3)):
        raise RuntimeError("Reviewer unavailable before exam")
    jobs = verify(directory, model, waves)
    with trace.open("x") as stream:
        def record(**data):
            stream.write(json.dumps(data)+"\n")
            stream.flush()
        record(runner=fingerprint(Path(__file__)), guard=fingerprint(Path(exam.__file__)),
               manifests={p.name:fingerprint(p) for p,_ in jobs})
        for path, name in jobs:
            stats = dict(requests=0, no_response=0)
            started = time.monotonic()
            completed = False
            try:
                with single_flight(stats):
                    exam.administer(model, path, name, health=health)
                completed = True
            finally:
                record(pack=name, complete=completed, seconds=round(time.monotonic()-started,1), **stats)
            print(name, stats, flush=True)


if __name__ == "__main__":
    run(DIRECTORY, Path(sys.argv[1]), [int(n) for n in sys.argv[2:]])
