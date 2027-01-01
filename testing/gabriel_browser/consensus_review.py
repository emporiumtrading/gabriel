"""Offline second review. Preserve the existing first-attempt policy for audits."""
from . import context_trial
from .normal_review import matches as has


def route(team, prediction, rows):
    lead, peer = context_trial.route(team, prediction, rows)
    if lead != "identity_access":
        return lead, peer
    source, event = rows[0]
    proof = rows[1][1]
    if (has(r"incident|scope|case", source) and has(r"copied|removed|exposed|affected", event)
            and has(r"extended|extending|spread|additional|beyond", proof)
            and has(r"same|linked|related", proof)):
        return "incident_scoping", lead
    if (has(r"response|containment|remediation", source)
            and has(r"disabled|revoked|blocked|isolated", event)
            and has(r"after|following|despite", proof)
            and has(r"intruder|unauthori[sz]ed|illicit", proof)):
        return "response_remediation", lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    decision, reason = context_trial.resolve(role, rows, gaps, prediction, votes, finding, harm)
    event, proof = [text for _, text in rows]
    if decision == "escalate" or harm:
        return decision, reason
    if (role == "detection_engineering" and decision == "benign"
            and has(r"threshold|interval|boundary|condition|trigger", proof)
            and has(r"none|never|no (?:test|example|fixture)\w*|not (?:covered|tested|exercised)", proof)):
        return "abstain", "untested_condition"
    if gaps or decision != "abstain" or len(votes) != 2:
        return decision, reason
    if (role == "malware_memory_exploit"
            and all(tuple(v) == ("escalate", 1) for v in [*votes, finding])
            and has(r"altered|rewrote|modified|corrupted|overwrote", event)
            and has(r"confirmed (?:\w+ ){0,3}(?:implant|malware|trojan)", proof)
            and not has(r"not confirmed|no confirmed|simulated|simulation|exercise|unconfirmed|false positive", event+" "+proof)):
        return "escalate", "confirmed_tampering"
    if (prediction[0] != "benign" or any(v[0] != "benign" for v in votes)
            or not any(v[1] == 1 for v in votes) or finding[1] != 1
            or has(r"pending", proof) or has(r"unknown|pending (?:review|approval|verification)|unapproved|unauthori[sz]ed|unverified|failed|not|never|except|disputed|"
                   r"unresolved|missing|beyond|exceeded|still active|after expiry|unrelated|ignore|stolen|intruder|"
                   r"compromised|malicious|denied|mismatch|incomplete|outside|forged|breach|but|however", event+" "+proof)):
        return decision, reason
    if (role == "response_remediation" and finding[0] in ("benign", "abstain")
            and all(v[1] == 1 for v in votes) and has(r"standby|spare|secondary", event)
            and has(r"approved (?:\w+ ){0,2}(?:exercise|drill)", proof)
            and has(r"both actions|all actions|exact steps", proof)
            and has(r"spare|standby|secondary", proof)
            and has(r"stayed intact|remained intact|remained unaffected", proof)):
        return "benign", "scoped_exercise"
    if finding[0] != "benign":
        return decision, reason
    if (role == "recovery_learning" and has(r"approved", event)
            and has(r"rebuilt|recovered|restored", event)
            and has(r"all (?:\w+ ){0,2}(?:checksums|hashes) matched", proof)
            and has(r"cycles passed|tests passed", proof)):
        return "benign", "restore_verified"
    if (role == "identity_access" and has(r"temporary|time.limited", event)
            and has(r"approved (?:that |the )?(?:specific|exact|same) account and permission", proof)
            and has(r"expired at the (?:recorded|approved|agreed) deadline", proof)):
        return "benign", "delegation_expired"
    return decision, reason
