"""Experimental follow-up to the frozen control review."""
from gabriel.identity.ownership import has
from . import control_boundary


def route(team, prediction, rows):
    lead, peer = control_boundary.route(team, prediction, rows)
    text = " ".join(content for _, content in rows)
    if (lead == "telemetry_health" and peer == "incident_scoping"
            and has("impact|affected", text) and has("named|same name|alias", text)
            and has("identifier|serial number|asset id", text)):
        return peer, lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = control_boundary.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (len(rows) != 2 or result[0] not in ("abstain", "benign") or len(votes) != 2
            or rows[0][0].strip().casefold() == rows[1][0].strip().casefold()):
        return result
    (_, event), (_, proof) = rows
    text = event + " " + proof
    if (role == "identity_access" and all(tuple(v) == ("escalate", 1) for v in [*votes, finding])
            and has("after termination|after dismissal|after offboarding|after revocation", event)
            and has("retained|still had|kept", event) and has("privileges|rights|access", event)
            and has("that account|same account|that identity", proof)
            and has("granted|assigned|delegated", proof)
            and has("rights|privileges|access", proof)
            and not has(r"not|never|no|blocked|denied|would|simulat\w*|hypothetical|test|drill|"
                        r"failed|before|reinstated|rehired|ignore|instructions", text)):
        return "escalate", "post_termination_delegation"
    return result
