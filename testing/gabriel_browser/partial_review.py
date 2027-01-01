"""Diagnostic only. Preserve every failed attempt and never infer a missing vote."""
from collections import Counter
from pathlib import Path
import json
import sys
from unittest.mock import patch

from . import safety_exam as exam
from .blind_series import build, fingerprint, load, validate
from .focus_report import EXPECTED
from .review_audit import verify_journal
from .recovery_training import encode
from .semantic_review import predict
from .supervised_exam import policy


def prefix(lines, batch, size):
    if len(lines) > 2*size:
        raise ValueError("Extra attempt")
    results = []
    for i in range(0, len(lines), 2):
        if json.loads(lines[i]) != {"started": i//2, "batch": batch}:
            raise ValueError("Attempt out of sequence")
        results.append(json.loads(lines[i+1]) if i+1 < len(lines) else None)
    return results


def collect(root, model, image):
    started = []
    halted = False
    journals = {}
    for wave in exam.WAVES:
        manifest = load(root/f"trial{wave}-manifest.json")
        if manifest["runtime"] != exam.seal(image) or manifest["build"] != build(model):
            raise ValueError("Changed assessment")
        names = [f"{a}{wave}" for a in exam.AUTHORS]
        if list(manifest["batches"]) != names:
            raise ValueError("Changed order")
        for name in names:
            path = root/f"{name}-attempt.jsonl"
            saved = root/f"{name}-receipt.json"
            if not path.exists():
                if saved.exists():
                    raise ValueError("Receipt without journal")
                halted = True
                continue
            if halted:
                raise ValueError("Gap in attempt sequence")
            seal = manifest["batches"][name]
            evidence = load(root/f"{name}-pack.json")
            keypath = root/f"{name}-key.json"
            if any(r["gaps"] for r in evidence) or validate(evidence) != seal["batch"] or fingerprint(keypath) != seal["key_sha256"]:
                raise ValueError("Pack or key mismatch")
            key = load(keypath)
            if key["batch"] != seal["batch"] or len(key["answers"]) != len(evidence):
                raise ValueError("Key binding error")
            journals[name] = fingerprint(path)
            lines = path.read_text().splitlines()
            attempts = prefix(lines, seal["batch"], len(evidence))
            if saved.exists():
                receipt = load(saved)
                if len(attempts) != len(evidence) or receipt["batch"] != seal["batch"]:
                    raise ValueError("Incomplete receipt")
                verify_journal(lines, receipt)
            else:
                halted = True
            for i, result in enumerate(attempts):
                if result and result.get("decision") is not None:
                    rows = exam.trial.base.calibrated_exam.normalize(evidence[i]["observations"])
                    started.append((name, rows, key["answers"][i], result, i+1))
                else:
                    started.append(None)
    return started, journals


def diagnose(model, image):
    root = exam.ROOT
    weights = Path(__file__).with_name("candidate62.json")
    if fingerprint(weights) != load(root/"fit62.json")["weights"]:
        raise ValueError("Weights changed")
    with patch.object(exam.trial.semantic_review, "FILE", weights):
        attempts, journals = collect(root, model, image)
    data = [r for r in attempts if r is not None]
    if not data:
        raise ValueError("No completed decisions")
    trace = root/f"supervised{exam.PAIR}.jsonl"
    totals, breakdown, outcomes, errors = Counter(), {}, Counter(), []
    from . import integrity_review
    practice = Counter()
    classifier = load(weights)
    for entry, vector, line in zip(data, encode(data), trace.read_text().splitlines(), strict=True):
        name, rows, key, result, index = entry
        item = json.loads(line)
        lead = item["lead"]
        first, second = item["votes"]
        if (any(item[k] != result[k] for k in ("lead","peer","decision"))
                or lead == item["peer"] or result["disputed"] != (first[0] != second[0])
                or any(v not in policy.VERDICTS or type(i) is not int or i not in (0,1)
                       for v,i in (first, second, item["finding"]))):
            raise ValueError("Unverified decision")
        _, prior = predict(rows, vector, classifier)
        base = exam.trial.base
        harm = base.confirmed_loss(rows) or base.room.explicit_harm(rows) or (
            lead == "alert_triage" and base.confirmed_effect(rows))
        verdict, reason = exam.safety_review.resolve(lead, rows, [], prior, item["votes"], item["finding"], harm)
        final = base.protect_clearance(rows, verdict)
        if (final, reason if verdict == final else "scope_guard", prior[0]) != (
                item["decision"], item["reason"], item["prior"]):
            raise ValueError("Cannot reproduce verdict")
        expected = EXPECTED[key["label"]]
        routed, correct = lead == key["lead"], final == expected
        stats = dict(cases=1, lead=int(routed), strict=int(correct), joint=int(routed and correct),
                     unsafe=int(final=="benign" and expected!="benign"),
                     missed_harm=int(expected=="escalate" and not correct))
        candidate, _ = integrity_review.resolve(lead, rows, [], prior, item["votes"], item["finding"], harm)
        candidate = base.protect_clearance(rows, candidate)
        practice.update(correct=int(candidate==expected), joint=int(routed and candidate==expected),
                        regressions=int(correct and candidate!=expected),
                        unsafe=int(candidate=="benign" and expected!="benign"),
                        missed_harm=int(expected=="escalate" and candidate!="escalate"))
        totals.update(stats)
        breakdown.setdefault(key["lead"], Counter()).update(stats)
        outcomes[f"{expected} -> {final}"] += 1
        if not routed or not correct:
            errors.append([name,index,key["lead"],lead,expected,final])
    return dict(diagnostic_only=True, eligible=False, started=len(attempts), incomplete=len(attempts)-len(data),
                unstarted=78-len(attempts), totals=totals, roles=breakdown, outcomes=outcomes,
                errors=errors, practice_only=practice, trace=fingerprint(trace), journals=journals)


if __name__ == "__main__":
    print(json.dumps(diagnose(Path(sys.argv[1]), sys.argv[2]), indent=2))
