"""Mac-only offline comparison. Fixed synthetic prompts, no browser or case data."""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def choose(model, context, question, options):
    prompt = (
        context
        + " Select exactly one option by its zero-based index. Request: "
        + question
        + " Options: "
        + "; ".join(f"{i}: {v.replace('_',' ')}" for i, v in enumerate(options))
    )
    result = subprocess.run(
        [model], input=prompt + "\n", text=True, capture_output=True, timeout=45
    )
    value = result.stdout.strip()
    if (
        result.returncode
        or not re.fullmatch("[0-9]{1,2}", value)
        or int(value) >= len(options)
    ):
        return None
    return options[int(value)]


def main(model):
    sys.path.insert(0, str(ROOT))
    from gabriel.identity.role_lessons import describe

    guided = "--guided" in sys.argv
    source = ast.parse(
        (ROOT / "testing/gabriel_identity/team_transfer_exam.py").read_text()
    )
    questions = next(
        ast.literal_eval(node.value)
        for node in source.body
        if isinstance(node, ast.Assign) and node.targets[0].id == "FRESH"
    )
    rows = json.loads((ROOT / "gabriel/identity/skill_roadmap.json").read_text())[
        "skills"
    ]
    owners = {
        r["accepted_implementation"].split(":")[-1]: r["owner_specialist"] for r in rows
    }
    roles = sorted(set(owners.values()))
    assert len(roles) == 13 and len(owners) == 260 and len(questions) == 26
    results = []
    for target, question in questions.items():
        expected = owners[target]
        lead = choose(
            model,
            "You are Gabriel, a defensive SOC lead. Which specialist should own this analyst question?",
            question,
            [describe(r) for r in roles] if guided else roles,
        )
        if guided and lead:
            lead = roles[[describe(r) for r in roles].index(lead)]
        options = sorted(n for n in owners if owners[n] == expected)
        # A new model process for each worker. No prior answers, targets or case facts.
        skill = choose(
            model,
            "You are the "
            + expected.replace("_", " ")
            + " specialist. Which read-only check best answers this question?",
            question,
            options,
        )
        results.append(
            (lead == expected, skill == target, lead == expected and skill == target)
        )
        print(expected, target, lead, skill, flush=True)
    print("correct", *[sum(column) for column in zip(*results)], flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
