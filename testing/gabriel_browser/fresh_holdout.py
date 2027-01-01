"""Generate, seal and score a fresh classroom holdout. Do not train on these packs."""
import argparse
import json
from pathlib import Path

from .author_drill import TOPICS, generate
from .blind_exam import CHARTERS, validate
from .blind_series import fingerprint, load, normalized
from .calibrated_exam import normalize
from .focus_report import DIRECTORY
from .offline_qualification import encode, score
from .retired_corpus import HOLDOUT, corpus
from .semantic_review import train

# Three familiar sectors plus three unseen platform vocabularies. Each pack has
# one case per specialist, with dispositions rotated across the six packs.
FAMILIAR = ("textile mill", "ferry operator", "scientific publishing cooperative")
UNFAMILIAR = ("municipal seed vault", "chamber orchestra hire desk", "coastal weather kiosk")


def freeze_weights(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    for name, through in (("baseline87.json", 87), ("candidate117.json", 117)):
        rows = corpus(through)
        weights = train(rows, encode(rows))
        with (directory / name).open("x") as stream:
            json.dump(weights, stream, separators=(",", ":"))
            stream.write("\n")
    return dict(baseline=fingerprint(directory / "baseline87.json"),
                candidate=fingerprint(directory / "candidate117.json"))


def generate_holdout(writer, directory):
    writer = Path(writer)
    if not writer.is_file():
        raise SystemExit(
            "The classroom writer is missing. On the Mac, compile "
            "testing/gabriel_browser/author_drill.swift and pass that executable."
        )
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    assignment = [(role, i) for i, role in enumerate(TOPICS)]
    names = []
    for i, sector in enumerate((*FAMILIAR, *UNFAMILIAR)):
        name = f"fresh{i+1}"
        generate(str(writer), directory, name, sector, i, assignment)
        names.append(name)
    return names


def inspected_signatures():
    # Training stopped at 117, but 118-128 were later inspected and cannot count as fresh.
    seen = {normalized(dict(observations=row[1])) for row in corpus(117)}
    for number in (118, *HOLDOUT):
        for row in load(DIRECTORY / f"challenge{number}-pack.json"):
            seen.add(normalized(row))
    return seen


def bind_pack(pack_path, key_path):
    rows = load(pack_path)
    key = load(key_path)
    batch = validate(rows)
    answers = key.get("answers") if type(key) is dict else None
    if (len(rows) != len(CHARTERS) or type(answers) is not list or len(answers) != len(rows)
            or key.get("batch") != batch):
        raise ValueError(f"Unbound or incomplete pack {pack_path.name}")
    for answer in answers:
        if (type(answer) is not dict or answer.get("lead") not in CHARTERS
                or answer.get("label") not in {"attack", "benign", "gap"}):
            raise ValueError(f"Invalid answer key {key_path.name}")
    return rows, key


def seal(directory):
    directory = Path(directory)
    packs = {}
    seen = inspected_signatures()
    for path in sorted(directory.glob("fresh*-pack.json")):
        name = path.name[:-10]
        key_path = directory / f"{name}-key.json"
        rows, key = bind_pack(path, key_path)
        for row in rows:
            signature = normalized(row)
            if signature in seen:
                raise ValueError("Fresh holdout overlaps retired evidence")
            seen.add(signature)
        packs[name] = dict(
            batch=key["batch"],
            pack_sha256=fingerprint(path),
            key_sha256=fingerprint(key_path),
            unfamiliar=name in {"fresh4", "fresh5", "fresh6"},
        )
    if len(packs) != 6:
        raise ValueError("Expected six fresh packs")
    record = dict(packs=packs, scored=False, generator="testing.gabriel_browser.author_drill")
    seal_path = directory / "seal.json"
    with seal_path.open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    return record


def _cases(directory, seal_record):
    rows = []
    for name, meta in seal_record["packs"].items():
        pack_path = directory / f"{name}-pack.json"
        key_path = directory / f"{name}-key.json"
        if (fingerprint(pack_path) != meta["pack_sha256"]
                or fingerprint(key_path) != meta["key_sha256"]):
            raise ValueError("Fresh holdout changed after sealing")
        pack, key = bind_pack(pack_path, key_path)
        if key["batch"] != meta["batch"]:
            raise ValueError("Fresh holdout changed after sealing")
        number = 200 + int(name[-1])
        for row, answer in zip(pack, key["answers"], strict=True):
            rows.append((number, normalize(row["observations"]), answer["lead"],
                         answer["label"], meta["unfamiliar"]))
    return rows


def score_once(directory, weights_dir, output):
    directory = Path(directory)
    weights_dir = Path(weights_dir)
    seal_path = directory / "seal.json"
    seal_record = load(seal_path)
    if seal_record.get("scored"):
        raise ValueError("Fresh holdout already scored")
    baseline_path = weights_dir / "baseline87.json"
    candidate_path = weights_dir / "candidate117.json"
    if not baseline_path.is_file() or not candidate_path.is_file():
        raise ValueError("Freeze baseline87.json and candidate117.json before scoring")
    cases = _cases(directory, seal_record)
    plain = [(n, rows, role, label) for n, rows, role, label, _ in cases]
    seen = inspected_signatures()
    if any(normalized(dict(observations=row[1])) in seen for row in plain):
        raise ValueError("Fresh holdout overlaps retired evidence")
    baseline, candidate = load(baseline_path), load(candidate_path)
    vectors = encode(plain)
    unfamiliar = [row[:4] for row in cases if row[4]]
    familiar = [row[:4] for row in cases if not row[4]]
    candidate_totals = score(plain, vectors, candidate, gated=True)
    result = dict(
        cases=len(plain),
        baseline=score(plain, vectors, baseline, gated=False),
        candidate=candidate_totals,
        familiar=dict(
            baseline=score(familiar, encode(familiar), baseline, gated=False)["totals"],
            candidate=score(familiar, encode(familiar), candidate, gated=True)["totals"],
        ),
        unfamiliar=dict(
            baseline=score(unfamiliar, encode(unfamiliar), baseline, gated=False)["totals"],
            candidate=score(unfamiliar, encode(unfamiliar), candidate, gated=True)["totals"],
        ),
        classroom_unsafe_clearances=candidate_totals["totals"]["unsafe"],
        graduates=False,
    )
    output = Path(output)
    with output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    seal_record["scored"] = True
    seal_record["result_sha256"] = fingerprint(output)
    seal_path.write_text(json.dumps(seal_record, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("freeze", "generate", "seal", "score"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--writer", type=Path)
    parser.add_argument("--weights", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.action == "freeze":
        print(json.dumps(freeze_weights(args.directory), indent=2))
    elif args.action == "generate":
        if args.writer is None:
            parser.error("generate requires --writer")
        print(json.dumps(generate_holdout(args.writer, args.directory)))
    elif args.action == "seal":
        print(json.dumps(seal(args.directory), indent=2))
    else:
        if args.weights is None or args.output is None:
            parser.error("score requires --weights and --output")
        print(json.dumps(score_once(args.directory, args.weights, args.output), indent=2))
