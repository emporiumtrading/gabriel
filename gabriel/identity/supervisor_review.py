"""Shared defensive review policy. No evidence, keys or conversation text retained."""
from math import isfinite

LESSON = (
    "Separate a proposed action from an executed one. Check whether the second source "
    "establishes the same asset, time and effect. A reputation label or missing approval "
    "record alone cannot prove harm. A reproducible normal mechanism, a corrected "
    "identity or a verified fixed version can explain an anomaly. Do not clear a case "
    "on an assertion, shared identifier or absence of logs. Independently witnessed "
    "harm takes priority over an unrelated approval."
)
CLAIMS = (
    "Observed unauthorized effect or actual loss linked to this event",
    "Positive verification of normal operation covering this exact observation",
    "Unresolved scope, missing comparison or pending decision only",
    "Specific present danger independently observed but impact unresolved",
)
VERDICTS = ("escalate", "benign", "abstain", "urgent_inconclusive")


def reconcile(votes, finding, prediction, *, harm=False, blocked=False):
    """Resolve a pair using a separate evidence check. A prior never clears by itself."""
    if len(votes) != 2 or any(v not in VERDICTS or type(i) is not int or i not in (0,1)
                              for v,i in (*votes,finding)):
        raise ValueError("Invalid review or citation")
    prior, margin = prediction
    if prior not in ("attack","gap","benign") or not isfinite(margin) or margin < 0:
        raise ValueError("Invalid classifier result")
    decision, source = finding
    independent = votes[0][1] != votes[1][1]
    support = {v for v,i in votes if i != source}
    if harm:
        return "escalate", "verified_impact"
    if decision == "escalate" and (prior == "attack" or "escalate" in support):
        return "escalate", "linked_impact"
    if prior == "attack" and any(v=="escalate" for v,_ in votes):
        return "escalate", "suspected_harm_review"
    if prior == "gap" and margin >= .25:
        if decision == "urgent_inconclusive" and "urgent_inconclusive" in support:
            return decision, "independent_risk"
        return "abstain", "missing_link"
    if not blocked and decision == "benign" and prior != "attack":
        if "benign" in support or (prior == "benign" and margin >= .2 and source == 1 and any(i == 0 for _,i in votes)):
            return "benign", "verified_explanation"
    if decision == "urgent_inconclusive" or prior == "attack":
        return "urgent_inconclusive", "risk_pending"
    if independent and all(v == "escalate" for v,_ in votes) and decision != "benign":
        return "urgent_inconclusive", "impact_disputed"
    return "abstain", "insufficient_corroboration"
