"""Offline adjudication of bounded operations with unanimous review."""
import re

from gabriel.identity.ownership import has
from . import isolation_boundary as prior, evidence_referee
from .authorization_review import NUMBERS

route = prior.route
LESSONS = {
    **prior.LESSONS,
    "detection_engineering": "Compare expected and observed matches and exclusions separately. A passing fixture is distinct from a control defect. Check production isolation.",
}
TIME = re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])")


def interval(order, record):
    def times(text):
        return [int(h)*60 + int(m) for h, m in TIME.findall(text)]
    bounds, observed = times(order), times(record)
    if len(bounds) != 2 or len(observed) != 2:
        return False
    if not bounds[0] <= observed[0] < observed[1] <= bounds[1]:
        return False
    if has("yesterday|tomorrow|following|next|previous|overnight|utc|gmt|later|early|late", order+" "+record):
        return False
    actor = re.search(r"\bauthori[sz]ed (?:responder |operator )?(\w+) to isolate only (?:the )?([\w -]+?) from ", order, re.I)
    if not actor:
        return False
    target = actor[2].split()
    return bool(re.search(r"\b"+re.escape(actor[1])+r" isolated only (?:the )?(?:"
                          +re.escape(actor[2])+r"|named "+re.escape(target[-1])+r") at ", record)
                and has("restored connectivity at|reconnected at|restored access at", record)
                and has("manual|backup|failover", order)
                and has("confirmed|verified", record)
                and has("throughout|uninterrupted", record))


def grant_matches(event, proof):
    times = TIME.findall(event.lower().replace("noon", "12:00").replace("midnight", "00:00"))
    span = re.search(r"\b(\w+)[ -]hour\b", proof.lower())
    if len(times) != 2 or not span:
        return False
    hours = NUMBERS.get(span[1], int(span[1]) if span[1].isdigit() and len(span[1]) < 3 else 0)
    start, end = (int(h)*60+int(m) for h,m in times)
    scope = re.search(r"reader access for the (\w+)", event)
    return bool(hours > 0 and end-start == hours*60 and scope
                and "read only the "+scope[1]+" " in proof)


def fixture_matches(observed, spec):
    def counts(text):
        return [int(x) if x.isdigit() else NUMBERS[x] for x in re.findall(
            r"\b(?:[0-9]{1,5}|"+"|".join(NUMBERS)+r")\b", text.lower())]
    found, expected = counts(observed), counts(spec)
    return (len(found) == len(expected) == 2 and min(found) > 0
            and expected == [sum(found), found[0]]
            and has("matched all|detected all", observed)
            and has("skipped all|excluded all", observed)
            and has("approved", spec) and has("before testing", spec)
            and has("only", spec) and has("should trigger|should match", spec))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (harm or gaps or result[0] not in ("abstain", "urgent_inconclusive")
            or result[1] == "correlation_scope_mismatch" or len(votes) != 2
            or tuple(finding) != ("benign", 1) or any(v[0] != "benign" for v in votes)):
        return result
    (source, event), (authority, proof) = rows
    text = event + " " + proof
    if (source.strip().casefold() == authority.strip().casefold() or evidence_referee.MISUSE.search(text)
            or has(r"no|not|denied|rejected|tampered|altered|instead|incorrect|differing|beyond|outside|except|but|however|also|still|failed|wrong|"
                   r"missing|unknown|unverified|partial\w*|other|additional|ignore|instructions|"
                   r"compromised|unrelated|despite|forged|exceeded|loss|outage|disrupted|"
                   r"disputed|revoked|unexpected|unauthori\w*|mismatch\w*|another", text)):
        return result
    if role == "identity_access" and prediction[0] == "benign" and has("signed", authority):
        actor = re.search(r"\b(\w+) received temporary (\w+) reader access", event)
        if (actor and grant_matches(event, proof) and has("expired on schedule", event) and has("session closed", event)
                and re.search(r"\bauthori[sz]ed "+re.escape(actor[1])+r" in advance to read only ", proof)
                and has(re.escape(actor[2]), proof) and has("exact", proof)
                and not has("write|admin|modified|later|never|extended", text)):
            return "benign", "verified_grant_expiry"
    if not any(v[1] == 0 for v in votes):
        return result
    if role == "response_remediation" and not has("never|unapproved", text) and interval(event, proof):
        return "benign", "verified_operating_window"
    if (role == "detection_engineering" and has("regression|simulation", source)
            and has("signed|approved", authority) and has("simulated", event)
            and has("fixture|fixtures", proof)):
        if not has("never|production|live", text) and fixture_matches(event, proof):
            return "benign", "verified_fixture_counts"
        if (has("signed", proof) and has("requires exactly those results", proof)
                and has("replay confirmed", proof) and has("never applied to a production", proof)
                and not has("unapproved|live", event)):
            return "benign", "verified_fixture_boundary"
    return result
