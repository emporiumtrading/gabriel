"""Offline, fixed categorical returns. Keep expected choices outside inference."""
import json
from pathlib import Path
import sys
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tooling.scripts.gabriel_device_review import challenge
from gabriel.identity.device_review import (
    CHALLENGES,
    REVIEWERS,
    SKILL_INPUTS,
    valid_challenge,
)


def run(model, cases):
    rows = []
    for sender, index, signals in cases:
        recipient = REVIEWERS[sender][index]
        packet = dict(
            sender=sender,
            question=index,
            checks=[SKILL_INPUTS[recipient][0]],
            signals=signals,
        )
        assert valid_challenge(packet)
        try:
            selected = CHALLENGES[challenge(model, packet)][0]
        except (OSError, ValueError, subprocess.SubprocessError):
            selected = None
        rows.append(selected)
    return rows


if __name__ == "__main__":
    mode, folder, *args = sys.argv[1:]
    root = Path(folder)
    cases = json.loads((root / "cases.json").read_text())
    if mode == "run":
        answers = run(args[0], cases)
        with (root / "receipt.json").open("x") as f:
            json.dump(answers, f, indent=2)
            f.write("\n")
    elif mode == "grade":
        answers = json.loads((root / "receipt.json").read_text())
        expected = json.loads((root / "key.json").read_text())
        misses = [
            (row[0], want, got)
            for row, want, got in zip(cases, expected, answers, strict=True)
            if got != want
        ]
        print(len(cases) - len(misses), "of", len(cases), misses)
    else:
        raise ValueError(mode)
