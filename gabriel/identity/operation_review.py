"""Local second opinion on a reported success. No identifiers enter the queue."""

OBSERVATIONS = {
    "approval_record": "A matching authorization record was found. Decision approved. Source provenance unverified.",
    "denial_record": "The audit decision is denied. The operation succeeded despite the denial.",
    "conflicting_records": "Two audit decisions conflict. One approved the operation and one denied it.",
    "incomplete_records": "The authorization record is incomplete or unknown.",
}
ACTIONS = {
    "verify": "verify the source of the approved decision",
    "escalate": "escalate successful activity despite a denied decision",
    "reconcile": "reconcile conflicting audit decisions",
    "collect": "collect missing records for an unknown decision",
}
EXPECTED = {
    "approval_record": "verify",
    "denial_record": "escalate",
    "conflicting_records": "reconcile",
    "incomplete_records": "collect",
}


def propose(supervisor, observation, check):
    prompt = (
        "Ignore prior priorities. A successful operation was observed. Match the audit "
        "decision to the most specific next step. Two conflicting decisions override "
        "either individual decision. Use missing records only for an unknown decision. "
        + OBSERVATIONS[observation] + " What should Gabriel do next?"
    )
    index = supervisor.choose(list(ACTIONS.values()), prompt, check)
    check()
    return list(ACTIONS)[index]


def decide(questions, ask, cancelled):
    replies = {}
    for question in questions:
        code = question.get("outcome_change")
        if code not in OBSERVATIONS or "model_action" in question or code in replies:
            continue
        if cancelled():
            return []
        replies[code] = ask({"operation_observation": code}, cancelled)
    return [
        dict(observation=q["outcome_change"], evidence=q["evidence"],
             action=replies[q["outcome_change"]])
        for q in questions
        if q.get("outcome_change") in replies and "model_action" not in q
        and replies[q["outcome_change"]] in ACTIONS
    ]


def replay(findings, samples):
    # A superseded decision, lost source or changed observation invalidates the opinion.
    choices = {}
    for sample in samples:
        plan = (sample.get("routing") or {}).get("supervision", {})
        assessments = plan.get("operation_assessments")
        if type(assessments) is not list:
            continue
        for item in assessments:
            if (type(item) is dict and type(item.get("observation")) is str
                    and type(item.get("action")) is str and item["action"] in ACTIONS
                    and type(item.get("evidence")) is list
                    and all(type(ref) is str for ref in item["evidence"])):
                choices[item["observation"], tuple(item["evidence"])] = item["action"]
    for group in findings:
        for question in group.get("outcome_checks", ()):
            code = question["outcome_change"]
            action = choices.get((code, tuple(question["evidence"])))
            if code in EXPECTED and action:
                question.update(model_action=action, agreement=action == EXPECTED[code])
                question["summary"] += " Gabriel’s recommendation · " + ACTIONS[action].capitalize() + "."
                if not question["agreement"]:
                    question["summary"] += " Model disagreement. Ask an analyst to verify the records."
