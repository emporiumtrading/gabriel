"""Verify lead/peer activity and the supervisor's recorded decisions after grading."""
from collections import Counter
import json
from pathlib import Path
import sys

from .blind_series import load, fingerprint
from .focus_report import DIRECTORY, EXPECTED
from .supervised_exam import policy, semantic_review, service, evaluate
from . import calibrated_exam, supervised_exam, normal_exam, context_trial


def configuration(calibrated=False,normal=False,context=False,safety=False):
    if sum((calibrated,normal,context,safety))>1:
        raise ValueError("Choose one build")
    if safety:
        from . import safety_exam
        return safety_exam, "candidate62.json", load(DIRECTORY/"fit62.json")["weights"]
    if context:
        return context_trial,"candidate58.json",context_trial.WEIGHTS
    if normal or calibrated:
        return normal_exam if normal else calibrated_exam,"candidate52.json",calibrated_exam.WEIGHTS
    return supervised_exam,"candidate50.json",load(DIRECTORY/"development51-52.json")["seal"]["candidate"]


def audit(model, image, *, calibrated=False, normal=False, context=False):
    runner,weights,expected=configuration(calibrated,normal,context,safety)
    waves = runner.WAVES
    pair = f"{waves[0]}-{waves[1]}"
    original = semantic_review.FILE
    try:
        semantic_review.FILE = Path(__file__).with_name(weights)
        if fingerprint(semantic_review.FILE) != expected:
            raise ValueError("Classifier mismatch")
        if safety:
            from unittest.mock import patch
            with patch.dict(normal_exam.room.GUIDANCE, runner.lessons()):
                team = evaluate(model, waves)
        elif normal or context:
            # The trial adds the target roles to the balanced-priority audit.
            from unittest.mock import patch
            additions = {role:normal_exam.room.GUIDANCE.get(role,semantic_review.VERIFICATION.get(role,""))+" "+lesson
                         for role,lesson in normal_exam.legitimate_activity.LESSONS.items()}
            with patch.dict(normal_exam.room.GUIDANCE,additions):
                team = evaluate(model,waves)
        else:
            team = evaluate(model,waves)
    finally:
        semantic_review.FILE = original
    transport = service(DIRECTORY,waves)
    if load(DIRECTORY/f"recovery{pair}.json") != json.loads(json.dumps(dict(team=team,transport=transport))):
        raise ValueError("Review changed")
    trace = [json.loads(line) for line in (DIRECTORY/f"supervised{pair}.jsonl").read_text().splitlines()]
    answers = []
    for wave in waves:
        manifest = load(DIRECTORY/f"trial{wave}-manifest.json")
        if manifest["runtime"] != runner.seal(image):
            raise ValueError("Runtime mismatch")
        labels = Counter()
        for pack in manifest["batches"]:
            expected = load(DIRECTORY/f"{pack}-key.json")["answers"]
            receipt = load(DIRECTORY/f"{pack}-receipt.json")["results"]
            answers.extend(zip(expected,receipt,strict=True))
            labels.update((item["lead"],item["label"]) for item in expected)
        if labels != Counter((role,label) for role in team["roles"] for label in EXPECTED):
            raise ValueError("Unbalanced assessment")
    participants, decisions, conflicts = Counter(),Counter(),Counter()
    for row, (expected, result) in zip(trace,answers,strict=True):
        first, second = row["votes"]
        disagreement = first[0] != second[0]
        if (any(row[k]!=result[k] for k in ("lead","peer","decision"))
                or result["disputed"] != disagreement or row["lead"]==row["peer"]
                or any(v not in policy.VERDICTS or type(i) is not int or i not in (0,1)
                       for v,i in (first,second,row["finding"]))):
            raise ValueError("Unbound decision")
        participants.update([row["lead"],row["peer"],"supervisor","supervisor"])
        correct = result["decision"] == EXPECTED[expected["label"]]
        decisions[row["reason"]] += 1
        if disagreement:
            conflicts["correct" if correct else "wrong"] += 1
        else:
            conflicts["agreement_correct" if correct else "agreement_wrong"] += 1
    if sum(participants.values()) != transport["requests"] or transport["missing_replies"]:
        raise ValueError("Missing model replies")
    participants["supervisor"] += 3+transport["packs"]
    if participants != load(DIRECTORY/f"supervised{pair}.counts.json"):
        raise ValueError("Unverified team activity")
    return dict(totals=team["totals"],rounds=team["rounds"],outcomes=team["outcomes"],
                conflicts=conflicts,decisions=decisions,transport=transport,
                trace=fingerprint(DIRECTORY/f"supervised{pair}.jsonl"))


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1]),sys.argv[2],calibrated="--calibrated" in sys.argv[3:],normal="--normal" in sys.argv[3:],context="--context" in sys.argv[3:],safety="--safety" in sys.argv[3:]),indent=2))
