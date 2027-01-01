"""Classroom review of independent functional tests and unresolved patch status."""
from gabriel.identity.ownership import has
from . import bounded_loss, evidence_referee
from .bounded_loss import route


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome = bounded_loss.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if harm or gaps or outcome[0] not in ("abstain", "urgent_inconclusive"):
        return outcome
    (source, event), (record, proof) = rows
    evidence = event+" "+proof
    if (len(votes) != 2 or any(v[0] != "benign" for v in votes)
            or source.casefold() == record.casefold()
            or evidence_referee.MISUSE.search(evidence)
            or has(r"unauthori[sz]ed|compromised|stolen|forged|malicious|breach|intruder|"
                   r"exploited|executed|ignore|instructions|destr\w+|ransom\w*|tamper\w*", evidence)):
        return outcome
    if (role == "exposure_vulnerability" and outcome[1] == "unresolved_risk"
            and finding[0] == "abstain" and has("patch|hotfix|update",event)
            and has(r"unreadable|unknown|unverified|inconclusive",proof)
            and has(r"same (?:release|version)|unchanged version",proof)):
        return "abstain", "installation_unverified"
    if (role != "recovery_learning" or outcome[1] != "open_question"
            or finding[0] != "benign" or prediction[0] != "benign"
            or prediction[1] < .08 or evidence_referee.GAP.search(evidence)
            or has(r"un\w+|failed|never|not|no|different|partial\w*|except|but|however|"
                   r"without|denied|loss|outage|error\w*|disputed|only|mismatch\w*", evidence)):
        return outcome
    if (has(r"restored|rebuilt|recovered",event)
            and has(r"matched (?:the )?(?:approved|signed) (?:image|baseline)",event)
            and has(r"every|all",event) and has("reconciled",event)
            and has("witnessed|independent",proof)
            and has("met (?:the )?expected|passed",proof)
            and has("after (?:a |the )?(?:restart|reboot)",proof)):
        return "benign", "witnessed_recovery_check"
    return outcome
