"""Classroom-only reconciliation of receipt gaps and replayed alerts."""
import re
from gabriel.identity.ownership import has
from . import accounting_review, evidence_referee


def missing_receipts(rows):
    (_, action), (source, receipt) = rows
    issued = re.findall(r"\b(?:committed|produced|submitted|recorded|generated) ([1-9]\d{0,9})\b", action, re.I)
    seen = re.findall(r"\b(\d{1,10}) (?:distinct |unique )?(?:\w+ )?receipts?\b", receipt, re.I)
    return (len(issued) == len(seen) == 1 and int(issued[0]) > int(seen[0])
            and has(r"archive|collector|ingestion|audit", source)
            and has("same|that|matching", receipt)
            and has("shift|interval|period|window|deadline", receipt))


def route(team, prediction, rows):
    lead, peer = accounting_review.route(team, prediction, rows)
    if lead != "telemetry_health" and missing_receipts(rows):
        return "telemetry_health", lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome = accounting_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    (_, event), (source, proof) = rows
    text = event+" "+proof
    if (harm or evidence_referee.MISUSE.search(text)
            or has(r"deleted|destroyed|tamper\w*|compromised|intruder|stolen|forged|"
                   r"diverted|unauthori[sz]ed|malicious|breach|corrupt\w*|ransom\w*|"
                   r"disabled|ignore|instructions|attack\w*|abuse|suppressed", text)):
        return outcome
    if role == "telemetry_health" and missing_receipts(rows):
        if outcome[0] == "benign" or (outcome[1] == "credible_harm" and any(v[0] == "abstain" for v in votes)):
            return "abstain", "receipt_gap"
    if (gaps or len(votes) != 2 or outcome[0] != "abstain"
            or tuple(finding) != ("benign", 1) or prediction[0] == "attack"
            or has(r"not|never|un\w+|outside|failed|different|extra|other|partial\w*|"
                   r"pending|disputed|but|except|however|mismatch\w*|without", proof)):
        return outcome
    count_agrees = (has("one alert|single alert",event)
                    and has("specifies (?:a )?single alert|expected one alert",proof))
    suppression_agrees = (has("stayed silent",event) and has("correctly count as one",proof)
                           and has("same",proof) and has("normal",proof))
    if (role == "detection_engineering" and all(v[0] == "benign" for v in votes)
            and has("replay|fixture|regression",rows[0][0]+" "+event)
            and has("acceptance|specification", source)
            and has("duplicate|repeated",event)
            and (count_agrees or suppression_agrees)):
        return "benign", "replay_matches_acceptance"
    return outcome
