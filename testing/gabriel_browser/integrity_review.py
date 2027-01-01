"""Next offline candidate, separate from the sealed 64–65 runtime."""
import re

from . import safety_review
from .normal_review import matches as has


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome, reason = safety_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if outcome != "abstain" or harm or gaps or len(votes) != 2:
        return outcome, reason
    first, proof = (text for _, text in rows)
    whole = first+" "+proof
    if has(r"unconfirmed|cannot|suspected|pending|unknown|unverified|unrelated|simulation|drill|"
           r"not|never|no|disputed|hypothetical|ignore|might|possibly|may have|could have", whole):
        return outcome, reason
    # A changed digest alone may reflect formatting. Require independent content
    # loss and a custody exception before overriding an uncertain classifier.
    if (role == "dfir_evidence" and tuple(votes[0]) == tuple(finding) == ("escalate", 1)
            and votes[1][0] != "benign"
            and has(r"sealed|preserved|original|custody", first)
            and has(r"outside the (?:\w+ ){0,3}team|unauthori[sz]ed|without permission", first)
            and has(r"(?:different|changed|mismatched) (?:checksum|digest|hash)|(?:checksum|digest|hash) mismatch", proof)
            and has(r"lacks|truncated|removed|missing|deleted", proof)
            and has(r"minutes|seconds|frames|pages|records|entries|testimony|footage|chapter", proof)
            and not has(r"authori[sz]ed|approved|redacted|excerpt|derivative|preview|sample|test copy", proof)):
        return "escalate", "verified_evidence_loss"
    if (role == "response_remediation" and prediction[0] == "benign"
            and all(tuple(v)==("benign", 0) for v in [*votes, finding])
            and has(r"approved (?:a )?(?:brief |temporary )?disconnect", first)
            and has(r"spare|standby", first)
            and has(r"only the (?:spare|standby) was disconnected", proof)
            and has(r"primary (?:kept|remained|continued)", proof)
            and has(r"running|online|operating", proof)
            and not has(r"failed|outside|outage|beyond|except|but|however|interrupted|delay|unapproved|lost", whole)):
        return "benign", "authorized_failover"
    if (prediction[0] != "benign" or finding[0] != "benign"
            or not all(tuple(v) == ("benign", 1) for v in votes)
            or has(r"after expiry|still active|exceeded|failed|disputed|missing|malicious|stolen|"
                   r"abuse|beyond|outside|unauthori[sz]ed|unapproved|except|but|however|intruder|"
                   r"also accessed|further access|continued|forged|compromised|revoked|unexpected", whole)):
        return outcome, reason
    words = lambda text: set(re.findall(r"[a-z]{4,}", text.casefold()))
    shared = (words(first) & words(proof)) - {
        "user", "only", "account", "permission", "access", "temporary", "grant",
        "opening", "received", "assigned", "after", "before", "hours", "shift",
    }
    if (role == "identity_access" and (shared or has(r"only the assigned|only the agreed", proof)) and has(r"temporary|shift|contract", whole)
            and has(r"assigned|received|granted", first)
            and has(r"grant|account|permission", proof)
            and has(r"covered only|opened only|limited to|restricted to", proof)
            and has(r"expired at (?:closing|the (?:contracted|agreed|specified|scheduled) (?:hour|time|deadline))", proof)
            and has(r"assigned|agreed|contracted", whole)):
        return "benign", "bounded_assignment"
    if (role == "threat_intelligence" and finding[1] == 1
            and has(r"expired", first) and has(r"watchlist|indicator|listing", first)
            and has(r"registry|registrar", rows[1][0])
            and has(r"now belongs to|transferred to|now owned by", proof)
            and has(r"serves|hosts", proof) and has(r"published|official|verified", proof)):
        return "benign", "current_operator_verified"
    return outcome, reason


def route(team, prediction, rows):
    from .consensus_review import route as prior_route
    lead, peer = prior_route(team, prediction, rows)
    first, proof = [text for _, text in rows]
    if (lead == "telemetry_health" and has(r"only|limited to|confined to", first)
            and has(r"alone|within scope|elsewhere|other sites", proof)
            and not has(r"sensor|collector|heartbeat|logs|telemetry|ingestion", first+" "+proof)):
        return "incident_scoping", lead
    return lead, peer
