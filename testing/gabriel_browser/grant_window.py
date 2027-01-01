"""Experimental review of expiring read grants. Accept either source order."""
import re
from gabriel.identity.ownership import has
from . import interval_boundary as prior, evidence_referee

route = prior.route
LESSONS = prior.LESSONS


def corroborates(order, audit):
    """Require an exact actor, object, permission, window and closure."""
    text = order + " " + audit
    if evidence_referee.MISUSE.search(text) or has(
            r"not|no|never|outside|reopened|admin|write|edit|modified|changed|continued|"
            r"extra|only partially|other|also|another|extended|overrun|failed|but|despite|"
            r"except|different|wrong|before|after|next day|overnight|ignore|instructions|"
            r"forged|expired early|revoked|missing|uncertain|unapproved|additional|denied", text):
        return False
    approval = re.search(r"\bapproved a temporary [\w -]+ grant for ([\w-]+)(?:'s account)? "
                         r"on the ([\w -]+) from ", order)
    if not approval or not has("reading|read-only|read only", order):
        return False
    actor, resource = approval.groups()
    action = re.match(re.escape(actor)+r" received read-only access to (?:the "
                      +re.escape(resource)+r"|that "+re.escape(resource.split()[-1])+r") at ", audit)
    times = prior.TIME.findall(order)
    return bool(action and len(times) == 2 and times == prior.TIME.findall(audit)
                and tuple(map(int,times[0])) < tuple(map(int,times[1]))
                and has("expired automatically at|expired at", audit)
                and has("confirmed removal|verified removal", audit))


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    answer = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if (answer != ("abstain", "open_question") or harm or gaps or role != "identity_access"
            or prediction[0] != "benign" or len(votes) != 2 or finding[0] != "benign"
            or any(v[0] != "benign" for v in votes) or {v[1] for v in votes} != {0, 1}
            or rows[0][0].strip().casefold() == rows[1][0].strip().casefold()):
        return answer
    for (_, order), (_, audit) in (rows, rows[::-1]):
        if corroborates(order, audit):
            return "benign", "matched_read_window"
    return answer
