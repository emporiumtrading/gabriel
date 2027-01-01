"""A classroom cross-check of observed, time-bound viewer permissions."""
import re

from gabriel.identity.ownership import has
from . import scope_clock as previous

route = previous.route
LESSONS = {
    **previous.LESSONS,
    "identity_access": previous.LESSONS["identity_access"] +
        " A denied request following confirmed expiry supports enforcement. Distinguish it from a successful post-expiry action.",
}

CLOCK = r"(?:noon|midnight|(?:[01]?\d|2[0-3]):[0-5]\d)"
ORDER = re.compile(
    r"(?:[\w'-]+ ){1,6}(?:signed|approved|authorized) (?:a )?(?:temporary )?"
    r"(?:read[- ]only|viewer) (?:grant|permission|access) for "
    r"(?:[\w'-]+ ){0,3}(?P<actor>[\w'-]+) to (?:view|read) (?:the )?"
    r"(?P<object>[\w'-]+(?: [\w'-]+){0,4}) from "
    rf"(?P<start>{CLOCK}) (?:to|until|through) (?P<end>{CLOCK})"
    r"(?: on [\w'-]+ day)?[.]?", re.I)
EVENT = re.compile(
    r"(?P<actor>[\w'-]+) (?:received|was granted) (?:viewer|read[- ]only) (?:rights|access) "
    r"(?:on|to) (?:the |that )?(?P<object>[\w'-]+(?: [\w'-]+){0,4}?)"
    rf"(?P<limited> alone| only)? at (?P<start>{CLOCK})[.] "
    rf"(?:The )?(?:grant|access|permission) expired (?:automatically )?at (?P<end>{CLOCK})"
    r"(?: and |[.] )(?:the |her |his |their )?(?:next|subsequent) (?:access )?"
    r"(?:request|attempt|check) (?:was denied|was blocked|confirmed removal)[.]?", re.I)


def minutes(value):
    value = value.lower()
    if value in ("noon", "midnight"):
        return 720 if value == "noon" else 0
    hours, minute = map(int, value.split(":"))
    return hours*60 + minute


def corroborated(order, event):
    grant, actual = ORDER.fullmatch(order.strip()), EVENT.fullmatch(event.strip())
    if not grant or not actual or grant["actor"] != actual["actor"]:
        return False
    if has(r"not|never|wrong|failed|forged|invalid|fake|different|other|unsigned|"
           r"denied|ignore|unapproved|unverified|disputed|untrusted|no|instead|"
           r"additional|also|or|and|outside|another|unauthori[sz]ed|rejected|next|following", order):
        return False
    target = grant["object"].casefold()
    observed = actual["object"].casefold()
    if target != observed and not (actual["limited"] and " that " in event.casefold()
                                    and observed == target.split()[-1]):
        return False
    start, end = minutes(grant["start"]), minutes(grant["end"])
    return start <= minutes(actual["start"]) < minutes(actual["end"]) <= end


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (role == "identity_access" and result == ("abstain", "open_question")
            and not harm and not gaps and prediction[0] == "benign" and len(votes) == 2
            and all(v[0] == "benign" for v in (*votes, finding))
            and {v[1] for v in (*votes, finding)} == {0, 1}
            and rows[0][0].strip().casefold() != rows[1][0].strip().casefold()
            and any(corroborated(a[1], b[1]) for a, b in (rows, rows[::-1]))):
        return "benign", "observed_expiry_enforced"
    return result
