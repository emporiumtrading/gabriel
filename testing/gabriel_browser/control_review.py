"""Separate a missing record from verified absence and effective termination."""
from gabriel.identity.ownership import has
from . import attestation_review


def route(team, prediction, rows):
    lead, peer = attestation_review.route(team, prediction, rows)
    signal, proof = (text for _, text in rows)
    if (has(r"pause|suspension|isolation|shutdown|hold", signal)
            and has(r"authori[sz]ed|ordered|approved|containment", signal)
            and has(r"released|restored|resumed|unblocked|reconnected", proof)
            and has(r"only|limited|scope|approved", proof)):
        owner = "response_remediation"
    elif (has(r"unapproved|unexpected|unexplained|unusual|unknown", signal)
          and has(r"workload\w*|computing job|batch process|compute job|processor time", signal)
          and not has(r"compromised account|revoked|credential|malware|implant|trojan|signed release", signal+" "+proof)):
        owner = "threat_hunting"
    else:
        return lead, peer
    return (lead, peer) if owner == lead else (owner, lead)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    prior = attestation_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (prior[0] != "abstain" or gaps or harm or prediction[0] == "attack" or len(votes) != 2
            or not all(tuple(v)==("benign", 1) for v in [*votes, finding])):
        return prior
    signal, proof = (text for _, text in rows)
    if has(r"unknown|pending|unavailable|incomplete|disputed|might|could|possible|unauthori[sz]ed|"
           r"unverified|forged|unrelated|unexpected|unapproved|different|failed|contradict\w*|"
           r"but|however|except|beyond|after expiry|retained access|renewed|still active|reused|"
           r"stolen|ignore|missing|partial|not|never|exceeded|out of scope|remains installed", signal+" "+proof):
        return prior
    if (role == "exposure_vulnerability" and has(r"scanner|inventory|scan|fingerprint", signal)
            and has(r"flagged|reported|identified|suspected", proof)
            and has(r"absent from both|excluded from both", proof)
            and has(r"image|installation|disk", proof) and has(r"running system|runtime|live host", proof)
            and has(r"supported|approved|verified", proof)
            and not has(r"vulnerable|unsupported|found elsewhere|also present|in use", proof)):
        return "benign", "component_absence_verified"
    if (role == "identity_access" and has(r"solely|limited|temporary|only", signal)
            and has(r"matched|consistent with|aligned with", proof)
            and has(r"signed|approved", proof) and has(r"grant|delegation|assignment", proof)
            and has(r"expired|terminated|ended", proof)
            and has(r"shift end|scheduled time|agreed time|end of the shift|approved deadline", proof)
            and has(r"no active sessions|all sessions (?:closed|ended|terminated)", proof)
            and not has(r"token|refresh|subsequent|later|continued|additional|outside|elevated", proof)):
        return "benign", "authority_and_termination_verified"
    return prior
