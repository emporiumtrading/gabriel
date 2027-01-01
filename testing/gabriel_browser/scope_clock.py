"""Bind read grants and containment to a comparable observed service interval."""
import re
from gabriel.identity.ownership import has
from . import grant_window as prior
from .interval_boundary import TIME

route = prior.route
LESSONS = {
    **prior.LESSONS,
    "identity_access": "Compare the named account, resource, permitted actions, time bounds and actual closure. A scheduled expiry is normal when the audit independently confirms the approved grant ended and access stayed within scope.",
    "response_remediation": "Compare the approved containment target and period to actual isolation and restoration. Verified fallback service supports a legitimate change. Check for impact on unrelated assets.",
    "detection_engineering": "For a test, compare expected positives AND expected exclusions with actual results. A passing isolated simulation is routine. A missed match, extra suppression or real side effect is a separate issue.",
}


def clock_conflict(left, right):
    """Return a conflict only for a clear policy/action pair on the same clock."""
    for order, event in ((left, right), (right, left)):
        if not (has("approved|authorized|authorised|permitted", order)
                and has("isolated|granted|received|connected|accessed", event)):
            continue
        bounds = TIME.findall(order)
        observed = TIME.findall(event)
        if len(bounds) != 2 or len(observed) != 2:
            continue
        start, end, first, last = [60*int(h)+int(m) for h,m in bounds+observed]
        return (start >= end or first >= last or first < start or last > end
                or has("next day|previous day|different time zones|overnight", order+" "+event))
    return False


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    answer = prior.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if answer[0] != "benign" or role not in ("identity_access", "response_remediation"):
        return answer
    (_, left), (_, right) = rows
    if clock_conflict(left, right):
        return "abstain", "unreconciled_clock"
    if answer[1] == "matched_read_window" and has(
            r"unapproved|disputed|still active|outside|revoked|additional|mismatch|"
            r"unverified|unconfirmed|incorrect|pending|suspended|incomplete", left+" "+right):
        return "abstain", "disputed_read_window"
    return answer
