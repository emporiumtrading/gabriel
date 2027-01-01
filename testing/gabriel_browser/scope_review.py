"""Distinguish a verified boundary from an assertion of activity outside it."""
import re

from gabriel.identity.ownership import has
from . import reconciliation_review, evidence_referee, accounting_review


def route(team, prediction, rows):
    lead, peer = reconciliation_review.route(team, prediction, rows)
    (source, event), (_, proof) = rows
    if (lead == "alert_triage" and peer == "threat_intelligence"
            and has("exchange|advisory|partners|bulletin", source)
            and has("campaign|counterfeit|fraud|impersonation", event)
            and has("same|that|matching", proof)):
        return peer, lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    prior = reconciliation_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if harm or gaps:
        return prior
    (_, event), (_, proof) = rows
    if (prior[0] == "benign" and has("collector|telemetry|ingestion|buffer", " ".join(r[0] for r in rows))
            and accounting_review.shortfall(rows)):
        return "abstain", "unreconciled_telemetry_counts"
    if (prior[0] != "abstain" or prediction[0] != "benign" or len(votes) != 2
            or tuple(finding) != ("benign", 1) or any(v[0] != "benign" for v in votes)):
        return prior
    if (prior[1] == "unverified_scope" and has("approved|authori[sz]ed", proof)
            and has("matches|matched|reconciled", proof) and has("all|every", proof)
            and has("identifier|reference|job id", proof)):
        # Remove only a complete negative clause about the boundary. All
        # other statements must independently pass the original checks.
        rest = re.sub(r"\bno (?:records|addresses|files|objects|accounts|recipients) outside "
                      r"(?:the )?(?:[a-z]+ ){0,4}(?:scope|list|set|group|window) were "
                      r"(?:read|accessed|copied|included|contacted)\s*(?:[.]|$)", "", proof, flags=re.I)
        if (rest != proof and not evidence_referee.MISUSE.search(event+" "+proof)
                and not has(r"outside|un\w+|failed|except|missing|exceeded|denied|disputed|"
                            r"forged|ignore|additional|extra|also|but|however|not|unknown|"
                            r"incomplete|compromised|malicious|stolen|pending",event+" "+rest)):
            return "benign", "verified_boundary"
    return prior
