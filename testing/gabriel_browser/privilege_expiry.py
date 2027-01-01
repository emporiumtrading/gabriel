"""Check a temporary named role against actual expiry and subsequent reduced rights."""
import re

from gabriel.identity.ownership import has
from . import negative_control as previous, evidence_referee
from .read_grant import CLOCK, minutes

route = previous.route
LESSONS = previous.LESSONS


def reduced(order, audit):
    text = order + " " + audit
    if (evidence_referee.MISUSE.search(text) or evidence_referee.base.BLOCK.search(text)
            or has(r"not|no|never|forged|revoked|instead|still|unapproved|wrong|another|"
                   r"extended|additional|new|separate|other|also|different|unverified|failed|"
                   r"exception|except|retained|disputed|invalid|admin\w*|altered|reopened|"
                   r"denied|suspected|unconfirmed|missing|unaudited|changed|fake", text)):
        return False
    auth = re.fullmatch(
        r"(?:[\w-]+ ){1,5}(?:approved|authorized) temporary (?:[\w-]+ ){0,2}"
        r"(editor|reviewer|publisher|operator) (?:privileges|rights|access) for "
        r"(?:[\w-]+ ){0,3}([\w-]+) on (?:the )?([\w-]+(?: [\w-]+){0,3}) from "
        rf"({CLOCK}) (?:to|until) ({CLOCK})[.]?", order)
    if not auth:
        return False
    role, actor, resource, start, end = auth.groups()
    logged = re.fullmatch(
        re.escape(actor)+r"(?:'s (?:enrolled |verified )?account)? (?:received|was granted) only (?:the )?"
        r"([\w-]+(?: [\w-]+){0,3}) "+role+r" (?:grant|rights|permission) at "
        rf"({CLOCK})[.] (?:It|The grant|Access) expired (?:automatically )?at ({CLOCK})"
        r" and the (?:next|following|subsequent) session had (?:read access only|read-only access)[.]?", audit)
    if not logged:
        return False
    name, opened, closed = logged.groups()
    if name != resource and not (resource == name+" register" or resource == name+" registry"):
        return False
    return minutes(start) <= minutes(opened) < minutes(closed) <= minutes(end)


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = previous.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (result == ("abstain", "unresolved_exception") and role == "identity_access"
            and prediction[0] == "benign" and not gaps and not harm and len(votes) == 2
            and all(v[0] == "benign" for v in (*votes, finding))
            and rows[0][0].strip().casefold() != rows[1][0].strip().casefold()
            and any(reduced(a[1], b[1]) for a,b in (rows, rows[::-1]))):
        return "benign", "temporary_privilege_removed"
    return result
