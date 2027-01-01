"""Candidate for a future assessment. Keep the original challenge policy frozen."""
from . import consensus_review
from .normal_review import matches as has


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    decision, reason = consensus_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    event, proof = (row[1] for row in rows)
    if (role != "response_remediation" or decision not in ("abstain", "benign")
            or not has(r"lost connectivity|disconnected|network outage", event)
            or not has(r"isolation (?:exercise|drill)|(?:exercise|drill) ended", proof)):
        return decision, reason
    if (harm or gaps or prediction[0] != "benign" or len(votes) != 2
            or not all(tuple(v) == ("benign", 1) for v in [*votes, finding])):
        return "abstain", "disputed_drill"
    if (has(r"remained online|stayed online|remained connected", event)
            and has(r"approved (?:network )?isolation (?:exercise|drill)", proof)
            and has(r"covered (?:those|the affected|these) (?:devices|systems|hosts) and (?:that|the same|the recorded) (?:interval|window|period)", proof)
            and has(r"(?:verified|confirmed) (?:normal connectivity|restored connectivity|reconnection) (?:when|after) the (?:exercise|drill) ended", proof)
            and not has(r"not|never|no|failed|disputed|pending|unknown|unverified|except|unapproved|beyond|"
                        r"outside|additional|however|but|unresolved|unauthori[sz]ed|malicious|intruder|"
                        r"unrelated|ignore|forged|still offline|remained offline|only partially|denied|exceeded", event+" "+proof)):
        return "benign", "verified_isolation_drill"
    return "abstain", "unverified_drill"
