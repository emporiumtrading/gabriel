"""Held-out validation for temporary entitlements and execution provenance."""
import argparse
from pathlib import Path
import sys
from unittest.mock import patch

from gabriel.identity.ownership import has
from . import control_exam, control_review, ownership_exam
from .blind_series import fingerprint


def route(team, prediction, rows):
    lead, peer = control_review.route(team, prediction, rows)
    source, event = rows[0]
    proof = rows[1][1]
    if (has(r"memory|volatile|dump|runtime", source+" "+event)
            and has(r"code|executable|module|block|pages|bytes|instructions", event)
            and has(r"comparison|reproduced|matched|identical|reference|implant|binary", proof)):
        owner = "malware_memory_exploit"
    elif (has(r"unlisted|unapproved|unauthori[sz]ed|unknown|unusual|unexpected", event)
          and has(r"program|application|software|utility|process", event)
          and has(r"ran|executed|appeared|started|installed", event)
          and not has(r"malware|implant|tamper\w*|memory|credential|account|quarantine|containment", event+" "+proof)):
        owner = "threat_hunting"
    else:
        return lead, peer
    return (lead, peer) if lead == owner else (owner, lead)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    prior = control_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role != "identity_access" or prior[0] != "abstain" or gaps or harm
            or prediction[0] != "benign" or len(votes) != 2
            or not all(tuple(v)==("benign",1) for v in [*votes,finding])):
        return prior
    event, proof = (text for _,text in rows)
    bounded = has(r"temporary|limited|shift|for one|time.bound|fixed.term", event)
    matches = has(r"matched (?:the )?(?:signed|approved)|approved (?:the )?(?:exact|same|specific)|"
                  r"authori[sz]ed (?:the )?(?:exact|same|specific)", proof)
    ended = has(r"expired|terminated|ended|revoked|removed", proof) and has(
        r"closing|scheduled|agreed|shift end|as authori[sz]ed|end of (?:the |that )?(?:assignment|shift|contract|term)", proof)
    adverse = has(r"after|late|beyond|additional|renewed|other|extended|unapproved|denied|excess|exceeded|"
                  r"unverified|unauthori[sz]ed|before approval|different|not|never|unknown|pending|unavailable|"
                  r"forged|however|but|except|outside|disputed|still|retained|active|continued|stolen|unrelated|"
                  r"missing|failed|overdue|reused|overran|ignore|revoked early|incomplete|unexpected|bypassed|"
                  r"compromised|also|despite|misuse|suspicious|backdated|retroactive\w*", event+" "+proof)
    if bounded and matches and ended and not adverse:
        return "benign", "bounded_entitlement_verified"
    return prior


def seal(image):
    data = control_exam.seal(image)
    data["files"][Path(__file__).name] = fingerprint(Path(__file__))
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge77", "challenge78"])
    args = parser.parse_args()
    with patch.object(ownership_exam, "ownership_review", sys.modules[__name__]), patch.object(ownership_exam, "seal", seal):
        ownership_exam.run(args.image, args.model, args.name)
