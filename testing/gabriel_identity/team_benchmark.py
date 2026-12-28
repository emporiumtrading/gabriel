"""Offline vocabulary benchmark, excluding display names from this fit."""
from gabriel.identity import skill_catalog
from gabriel.identity.specialist_team import Ranker, LESSONS
from gabriel.identity.specialist_contracts import ROLES


def benchmark():
    rows = skill_catalog.load()["skills"]
    corpus = {role: [] for role in ROLES}
    lead = []
    questions = []
    for row in rows:
        role = row["owner_specialist"]
        name = row["accepted_implementation"].split(":")[-1]
        for text in (name, LESSONS.get(name)):
            if text:
                corpus[role].append((name, text))
                lead.append((role, text))
        questions.append((role, name, row["name"]))
    models = {k: Ranker(v) for k, v in corpus.items()}
    supervisor = Ranker(lead)
    print("| Specialist | Lead chose role | Worker chose skill | Both correct |")
    print("| --- | ---: | ---: | ---: |")
    scores = {role: [0, 0, 0] for role in ROLES}
    misses = []
    for role, name, task in questions:
        owner = supervisor.predict(task, ROLES)
        skill = models[role].predict(task, list(models[role].groups))
        for i, hit in enumerate(
            (owner == role, skill == name, owner == role and skill == name)
        ):
            scores[role][i] += int(hit)
        if owner != role or skill != name:
            misses.append((name, owner, skill))
    for role, counts in scores.items():
        print(
            "| "
            + role.replace("_", " ")
            + " | "
            + " | ".join(str(n) + "/20" for n in counts)
            + " |"
        )
    print(
        "| **Total** | "
        + " | ".join(str(sum(s[i] for s in scores.values())) + "/260" for i in range(3))
        + " |"
    )
    print("\n### Incorrect or ambiguous selections\n")
    for name, owner, skill in misses:
        print(
            f"- `{name}` received `{owner or 'abstained'}` and `{skill or 'abstained'}`"
        )


if __name__ == "__main__":
    benchmark()
