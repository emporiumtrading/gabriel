"""Offline reviewer. Strong provenance and timing evidence precede actor names."""
from gabriel.identity.ownership import has
from . import platform_review, evidence_referee


def route(team, prediction, rows):
    lead, peer = platform_review.route(team, prediction, rows)
    role, margin = prediction[0]
    source, event = rows[0]
    record, proof = rows[1]
    if has(r"volatile|memory|runtime", source) and has(r"program|process|implant|execut\w*", event):
        choice = "malware_memory_exploit"
    elif has(r"preservation|custody|forensic", source) and has(r"checksum\w*|hash\w*|digest\w*", event+" "+proof):
        choice = "dfir_evidence"
    elif has(r"test|validation|simulation", source+" "+event) and has(r"replay", record) and has(r"should|expected", event):
        choice = "detection_engineering"
    elif has(r"bulletin|reputation|watchlist", source) and has(r"address|domain|hostname", event):
        choice = "threat_intelligence"
    elif margin >= .08 or (peer == role and margin >= .03):
        choice = role
    else:
        return lead, peer
    return choice, (lead if choice != lead else peer)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = platform_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (harm or gaps or result[0] != "abstain" or prediction[0] == "attack"
            or tuple(finding) != ("benign", 1) or len(votes) != 2
            or any(tuple(v) != ("benign", 1) for v in votes)):
        return result
    (source, first), (record, proof) = rows
    if (evidence_referee.MISUSE.search(proof)
            or has(r"un\w+|never|not|different|other|additional|also|except|but|however|without|"
                   r"denied|failed|missing|lost|pending|disputed|forged|ignore|still|outside|"
                   r"continued|after expiry|before approval|revoked early|stolen|compromised", first+" "+proof)):
        return result
    if (role == "identity_access" and has("approval",source)
            and has("temporary access", first) and has("shift",first)
            and has("permission|access|grant", record)
            and has(r"grant matched", proof) and has(r"expired at shift end",proof)
            and has(r"no active sessions",proof) and not evidence_referee.MISUSE.search(first)):
        return "benign", "matched_shift_expiry"
    if (role == "threat_intelligence" and prediction[0] == "benign"
            and has("former tenant|previous owner",first)
            and has("confirmed reassignment|verified reassignment",proof)
            and has("before the observed", proof)
            and has(r"(?:every|each) (?:transfer|connection|request) matches an approved",proof)
            and not evidence_referee.GAP.search(proof)):
        return "benign", "prior_owner_excluded"
    return result
