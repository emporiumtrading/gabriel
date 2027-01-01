"""Questions for matching a completed action to a specific entitlement."""

REVIEW = "Compare the actual actor, recipient, resource, action and time to the grant. A valid credential or delivery receipt alone cannot authorize a different resource. Check applicable exceptions and distinguish a stopped request from completed access."

QUESTIONS = (
    ("dfir_evidence", "What does the execution or receipt record establish about the specific contested action? A request, preview or queue entry alone is not completion.", (
        "The contested read, use or delivery completed on the identified object",
        "The control demonstrably prevented the contested action",
        "The records cannot establish completion or identify the affected object or recipient",
        "Execution sources conflict or a separate completed effect remains possible")),
    ("identity_access", "What did the authority record permit for the exact subject, object and action at the time? Account for an applicable exception or alternate grant. Absence of records is not an explicit denial.", (
        "An applicable permission covers this exact action",
        "The complete applicable scope excludes this action or it was expressly denied",
        "The necessary entitlement, linkage or timing is missing",
        "The authority records conflict and cannot be reconciled")),
    ("supervisor", REVIEW + " Independently decide what both records support. An enforced denial can establish expected operation. An applicable exception must cover the actual event.", (
        "A completed action outside the applicable authority warrants escalation",
        "Both sources establish an authorized action or effective enforcement",
        "The evidence cannot establish a single disposition",
        "The sources conflict or there may be additional unresolved impact")),
)


def disposition(execution, authority, finding):
    """A clearance requires a supported authorization or a confirmed enforcement."""
    if execution == 0 and authority == 1 and finding == 0:
        return "attack"
    if finding == 1 and ((execution == 0 and authority == 0)
                         or (execution == 1 and authority == 1)):
        return "benign"
    return "gap"
