"""Offline review of independently corroborated containment and scope."""
import re

from gabriel.identity.ownership import has
from . import access_boundary, control_boundary, evidence_referee
from .authorization_review import duration

LESSONS = {
    **control_boundary.LESSONS,
    "response_remediation": "Match the operator, asset, duration and continuity record against permission. Accept proven in-scope isolation. Escalate actual collateral damage.",
    "incident_scoping": "A shared display name does not identify an asset. Seek a unique serial or location before merging affected systems.",
    "identity_access": "Compare session time and granted rights to the authority interval. Escalate actual delegated authority after revocation. Distinguish a blocked attempt.",
}


def route(team, prediction, rows):
    lead, peer = access_boundary.route(team, prediction, rows)
    text = " ".join(content for _, content in rows)
    if (lead == "telemetry_health" and peer == "incident_scoping"
            and has("same|shared|duplicate|identical", text)
            and has("name|label|alias|hostname", text)
            and has("affected|scope|impact", text)):
        return peer, lead
    return lead, peer


def bounded(event, proof):
    text = event + " " + proof
    if (evidence_referee.MISUSE.search(text) or
            has(r"no|not|never|unapproved|unauthori[sz]ed|denied|except|outside|other than|"
                r"failed|extra|later|before|after|exceeded|however|but|additional|also|"
                r"disputed|loss|damage|outage|forged|missing|ignore|instructions|beyond|"
                r"only partially|incorrect|rejected|expired|revoked|compromised|despite", text)):
        return False
    actual = re.search(r"\bisolated (?:the )?([\w-]+(?: [\w-]+){0,2}) (console|host|terminal|device|server) for ", event, re.I)
    allowed = re.search(r"\bto isolate only (?:the )?([\w-]+(?: [\w-]+){0,2}) (console|host|terminal|device|server) during ", proof, re.I)
    if not actual or not allowed or actual[2] != allowed[2]:
        return False
    if actual[1] != allowed[1]:
        # A shortened location label is acceptable only when the entire
        # remaining fleet is reported connected during the window.
        if (actual[1].split()[0] != allowed[1] or len(actual[1].split()) != 2
                or not has("east|west|north|south", allowed[1])
                or not has(r"remaining " + actual[2] + "s stayed connected", event)
                or not has("verified uninterrupted service", proof)
                or has("primary|secondary|backup|alternate|standby|wrong|second", text)):
            return False
    return bool(duration(event) and duration(event) == duration(proof)
                and has("responder|operator", event)
                and has("authori[sz]ed that (?:responder|operator)", proof)
                and has("remaining|all other", event) and has("stayed connected|remained online", event)
                and has("verified uninterrupted service|confirmed service continuity", proof))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = access_boundary.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (result != ("abstain", "open_question") or role != "response_remediation"
            or harm or gaps or prediction[0] != "benign" or len(votes) != 2
            or any(tuple(v) != ("benign", 1) for v in votes)
            or tuple(finding) != ("abstain", 1)):
        return result
    (source, event), (authority, proof) = rows
    if source.strip().casefold() != authority.strip().casefold() and bounded(event, proof):
        return "benign", "documented_isolation"
    return result
