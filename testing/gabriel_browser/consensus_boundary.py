"""Require independent evidence before overriding a unanimous disposition."""
from gabriel.identity.ownership import has
from . import evidence_referee, scope_review
from .scope_review import route


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = scope_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (harm or gaps or len(rows) != 2 or len(votes) != 2 or finding[1] != 1
            or any(v[0] != finding[0] for v in votes)
            or not any(v[1] == 0 for v in votes)):
        return result
    (origin, event), (source, proof) = rows
    text = event+" "+proof
    if (source.casefold().strip() == origin.casefold().strip()
            or evidence_referee.MISUSE.search(text)
            or has(r"malicious|stolen|compromised|tamper\w*|ransom\w*|deleted|erased|"
                   r"disabled|diverted|confirmed harm|exposed|active threat|attack\w*|"
                   r"forged|ignore|instructions|overrid\w*|urgent|critical|ongoing",text)):
        return result
    # Lack of instrumentation alone cannot establish an active threat.
    if (role == "telemetry_health" and result == ("urgent_inconclusive", "unresolved_risk")
            and finding[0] == "abstain" and has("logs|events|records|telemetry|audit",event)
            and has("no|missing|silent|unavailable|gap",event)
            and has("queue|buffer|retention|archive",proof)
            and has(r"expired|rolled over|unavailable|overwritten",proof)):
        return "abstain", "unverified_collection_interval"
    # A duplicate input and a duplicate financial effect are different claims.
    if (role == "detection_engineering" and finding[0] == "benign"
            and result[0] == "abstain" and prediction[0] == "gap"
            and has("test fixture|controlled replay|isolated test",event)
            and has(r"replay\w*|resubmitted|repeated",event)
            and has(r"same|identical",event) and has("receipt|payment|transaction",event)
            and has("bank|ledger|settlement",source)
            and has("both|all",proof) and has(r"single (?:cleared |settled )?(?:payment|transfer|debit)",proof)
            and has(r"no (?:second|additional|duplicate) (?:debit|payment|charge)",proof)
            and not has(r"other|but|except|however|outside|also|additional charge|different|"
                        r"un\w*|failed|not|never|pending|missing|reversed|disputed|partial\w*|loss|extra|fraud\w*|third|two|multiple|separate|another|further|unrelated|chargeback",text)):
        return "benign", "replay_reconciled_to_one_effect"
    return result
