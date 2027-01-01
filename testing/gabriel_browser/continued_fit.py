"""Offline chronological fit. Never alter the active classroom or Workbench."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from . import retired_classifier as base
from .blind_series import fingerprint, load, normalized
from .focus_report import DIRECTORY


def extend(data, extra):
    seen = {normalized(dict(observations=row[1])) for row in data}
    result = list(data)
    for row in extra:
        signature = normalized(dict(observations=row[1]))
        if signature in seen:
            raise ValueError("Repeated evidence across cohorts")
        seen.add(signature)
        result.append(row)
    return result


def pair(last):
    name = f"{last-1}-{last}"
    audit = load(DIRECTORY / f"audit{name}.json")
    if (audit["trace"] != fingerprint(DIRECTORY / f"supervised{name}.jsonl")
            or audit["transport"]["requests"] != 312
            or audit["transport"]["missing_replies"]):
        raise ValueError("Pair lacks verified reviewer history")
    return [*base.completed(last-1), *base.completed(last)]


def training_data(last):
    if last not in (60, 62):
        raise ValueError("Unsupported cutoff")
    data = base.samples()
    for end in range(60, last+1, 2):
        data = extend(data, pair(end))
    if len(data) != 2386 + (last-58)*39:
        raise ValueError("Unexpected training population")
    return data


def provenance(last, data, destination):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return dict(last_round=last, count=len(data), data_sha256=hashlib.sha256(raw).hexdigest(),
                weights=fingerprint(destination), encoder=fingerprint(base.encoder()),
                trainer=fingerprint(Path(__file__)), deployed=False)


def fit(last, destination):
    data = training_data(last)
    candidate = base.train(data, base.encode(data))
    with destination.open("x") as stream:
        json.dump(candidate, stream, separators=(",", ":"))
        stream.write("\n")
    return provenance(last, data, destination)


def compare(destination, seal):
    # Only the through-60 fit is eligible for the 61–62 comparison.
    training = training_data(60)
    if seal != provenance(60, training, destination):
        raise ValueError("Changed model or cutoff")
    test = extend(training, pair(62))[len(training):]
    models = [load(Path(__file__).with_name("candidate58.json")), load(destination)]
    metrics = {name: Counter() for name in ("baseline", "candidate")}
    for (_, rows, role, label), vector in zip(test, base.encode(test), strict=True):
        for counts, model in zip(metrics.values(), models, strict=True):
            (owner, _), (decision, _) = base.predict(rows, vector, model)
            counts.update(lead=int(owner == role), conclusion=int(decision == label),
                          joint=int(owner == role and decision == label),
                          unsafe=int(decision == "benign" and label != "benign"),
                          missed_harm=int(label == "attack" and decision != label))
    return dict(classifier_only=True, cases=len(test), deployed=False, **metrics)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--through", type=int, choices=(60, 62))
    action.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = (compare(args.destination, load(args.compare)) if args.compare
              else fit(args.through, args.destination))
    print(json.dumps(result, indent=2))
