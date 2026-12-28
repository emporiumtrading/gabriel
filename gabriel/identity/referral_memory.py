"""Recover unanswered specialist questions from verified, same-case observations."""
import json

from gabriel.identity import specialist_analysis as rules
from gabriel.identity.device_review import QUESTIONS, REVIEWERS, Reviews


def basis(case, samples, report, sender, refs):
    from gabriel.identity.local_investigation import referral_subjects

    if not refs or not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
        return None
    supported = next((v[1] for role, v in Reviews.inputs(report) if role == sender), ())
    if not set(refs) <= set(supported):
        return None
    views = {s["evidence"]: s for s in samples}
    if not set(refs) <= views.keys():
        return None
    subjects, observations = set(), set()
    for ref in refs:
        sample = views[ref]
        found = referral_subjects(case, sample, sender)
        if not found:
            return None
        subjects.update(found)
        for fact in sample["facts"]:
            if fact["type"] == "artifact" or fact["type"] not in rules.ROLE_TYPES[sender]:
                continue
            # Keep record IDs as well as the primary entity. Two alarms may
            # describe identical symptoms on the same endpoint.
            observations.add((
                fact["type"], json.dumps(fact["data"], sort_keys=True),
                frozenset(sample["fact_keys"].get(fact["id"], ())),
            ))
    if len(subjects) != 1 or None in subjects:
        return None
    return subjects.pop(), frozenset(observations)


def recovered(case, samples, report):
    """Recompute answers from surviving rows. A historical plan alone has no vote."""
    views = {s["evidence"]: s for s in samples}
    for sample in reversed(samples):
        plan = (sample.get("routing") or {}).get("supervision", {})
        q = plan.get("specialist_question")
        if not isinstance(q, dict):
            continue
        sender, step = q.get("sender"), q.get("step")
        if not isinstance(sender, str) or step not in QUESTIONS.get(sender, ()):
            continue
        recipient = REVIEWERS[sender][QUESTIONS[sender].index(step)]
        if recipient != q.get("recipient"):
            continue
        refs = plan.get("referral_basis")
        scope = basis(case, samples, report, sender, refs)
        if not scope:
            continue
        answered = has_answer(case, views, report, q, refs, scope)
        yield (sender, step, scope), answered


def has_answer(case, views, report, question, refs, scope):
    from gabriel.identity.local_investigation import referral_return

    role = report["roles"][question["recipient"]]
    checked = {
        ref for run in (role["skill"], *role["additional_skills"])
        if run["executed"] for ref in run["evidence"]
    }
    return any(
        referral_return(case, dict(question, evidence=refs, returned=ref, checks=True),
                        views, {scope[0]})["state"] == "additional"
        for ref in checked.intersection(views)
    )


def rebind(case, samples, report, memories, options):
    """Bind to current citations only. No previous-run references leave replay."""
    inputs = dict(Reviews.inputs(report))
    for sender, step, scope in memories:
        if sender not in inputs or step not in QUESTIONS[sender]:
            continue
        recipient = REVIEWERS[sender][QUESTIONS[sender].index(step)]
        if recipient not in options:
            continue
        refs = inputs[sender][1]
        if basis(case, samples, report, sender, refs) == scope:
            question = dict(sender=sender, recipient=recipient, step=step, evidence=refs)
            views = {s["evidence"]: s for s in samples}
            if not has_answer(case, views, report, question, refs, scope):
                return question
