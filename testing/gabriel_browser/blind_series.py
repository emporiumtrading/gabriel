"""Commit separate packs and keys before evaluation. Score all first attempts."""
import argparse
import os
from hashlib import sha256
import json
from pathlib import Path
import re
import unicodedata

from .blind_exam import CHARTERS, grade, validate

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]


def fingerprint(path):
    return sha256(path.read_bytes()).hexdigest()


def build(model):
    from .semantic_review import encoder, FILE
    extra = [encoder()] if os.environ.get("GABRIEL_CLASSROOM_ENCODER") else []
    return {p.name: fingerprint(p) for p in (
        BASE / "triage_facts.py", BASE / "evidence_review.py", BASE / "focus_lessons.py", BASE / "semantic_review.py", BASE / "semantic_features.swift", ROOT / "tooling/scripts/gabriel_local_reviewer.swift", FILE, *extra,
        Path(__file__), BASE / "blind_exam.py", BASE / "incident_classroom.py",
        BASE / "context_review.py", BASE / "context_weights.json",
        BASE / "assignment.py", BASE / "assignment.json",
        ROOT / "gabriel/identity/team_instruction.py",
        ROOT / "gabriel/identity/role_lessons.py", model,
    )}


def normalized(row):
    # Changing order, capitalization, timestamps or numeric labels is not fresh evidence.
    return tuple(sorted(re.sub(r"\d+", "#", " ".join(re.findall(
        r"\w+", unicodedata.normalize("NFKC", text).casefold()
    ))) for _, text in row["observations"]))


def load(path):
    return json.loads(path.read_text())


def freeze(directory, names, model):
    directory = directory.resolve()
    old = list((BASE / "exams").glob("*/pack.json")) + list((BASE / "exams").glob("local-room/*-pack.json"))
    old += [p for p in (BASE / "exams/independent").glob("*-pack.json")
            if p not in {directory / (n+"-pack.json") for n in names}]
    seen = {normalized(row) for pack in old for row in load(pack)}
    if not names or len(set(names)) != len(names):
        raise ValueError("Expected distinct assessment names")
    records = {}
    for name in names:
        evidence = directory / (name + "-pack.json")
        key = directory / (name + "-key.json")
        rows = load(evidence)
        batch = validate(rows)
        if len(rows) != len(CHARTERS):
            raise ValueError("Expected one case per specialist")
        for row in rows:
            signature = normalized(row)
            if signature in seen:
                raise ValueError("Repeated evidence")
            seen.add(signature)
        if (directory / (name+"-receipt.json")).exists():
            raise ValueError("Previous run cannot be enrolled")
        records[name] = dict(batch=batch, key_sha256=fingerprint(key))
    return dict(build=build(model), batches=records, prior_packs=len(old))


def score(directory, manifest, model):
    if manifest["build"] != build(model):
        raise ValueError("Build changed during assessment")
    results = {}
    for name, expected in manifest["batches"].items():
        key = directory / (name+"-key.json")
        receipt = directory / (name+"-receipt.json")
        if (fingerprint(key) != expected["key_sha256"]
                or validate(load(directory / (name+"-pack.json"))) != expected["batch"]):
            raise ValueError("Evidence or key changed")
        answers = load(key)
        if answers["batch"] != expected["batch"] or sorted(a["lead"] for a in answers["answers"]) != sorted(CHARTERS):
            raise ValueError("Missing role or batch mismatch")
        totals = grade(load(receipt), answers)
        results[name] = dict(**totals, receipt_sha256=fingerprint(receipt))
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("model", type=Path)
    cli.add_argument("manifest", type=Path)
    cli.add_argument("--freeze", nargs="+")
    args = cli.parse_args()
    if args.freeze:
        data = freeze(args.manifest.parent, args.freeze, args.model)
        with args.manifest.open("x") as out:
            json.dump(data, out, indent=2)
            out.write("\n")
        print("Frozen manifest", fingerprint(args.manifest))
    else:
        print(json.dumps(score(args.manifest.parent, load(args.manifest), args.model), indent=2))
