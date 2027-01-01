"""Shared field verification vocabulary for local routing."""

# Offer independent sources for a tentative interpretation. Only normalized
# role and state names can enter the supervisor queue.
MAPPING_ROLES = ("dfir_evidence", "threat_hunting", "telemetry_health")
MAPPING_GUIDANCE = {
    "unverified": "The column meanings are tentative. Seek labeled original events or a source schema.",
    "partial": "Only some inferred events matched. Seek another labeled record for the remaining steps.",
    "conflict": "An original record contradicts the tentative interpretation. Seek the source schema or original records to reconcile the disagreement.",
}


# Persist only the open question. A later grant must rediscover the
# destinations, event identifiers and source records independently.
RESUME_FIELDS = {
    "activitySchema": ("telemetry_health", "source schema", "column meaning"),
    "activityRecord": ("dfir_evidence", "original activity record", "event outcome"),
    "activityLog": ("threat_hunting", "event log", "event sequence"),
}


def open_fields(report):
    groups = (report.get("incident_brief") or {}).get("sequences", ())
    if (any(g.get("mapping_check") in MAPPING_GUIDANCE for g in groups)
            or any(q.get("anonymous_mapping") for q in report.get("event_questions", ()))):
        return RESUME_FIELDS
    return {}


PEER_CHECKS = {
    "destination": ("Look for destination sign-in records to test the source network report.",
                    ("identity_access", "dfir_evidence", "telemetry_health")),
    "source": ("Look for the source connection record to test the destination sign-in.",
               ("threat_hunting", "dfir_evidence", "telemetry_health")),
    "candidate": ("Compare the two endpoint reports against authorized automation and account ownership.",
                  ("incident_scoping", "identity_access", "threat_hunting")),
    "disputed": ("Resolve missing, ambiguous or inconsistent endpoint observations before linking systems.",
                 ("telemetry_health", "dfir_evidence", "identity_access")),
}


# Static vocabulary only. No identifiers, text, or observed times enter this prompt.
PEER_TESTS = {
    "threat_hunting": "other destinations contacted from the same source under this account",
    "identity_access": "other sources signing in to this destination with this account",
    "incident_scoping": "other accounts connecting from this source to the same destination and port",
}
PEER_CONTEXT = {
    "pair": "Only the connection and sign-in are linked.",
    "before": "Local process or file activity preceded the connection on the source.",
    "after": "Local process or file activity followed the sign-in on the destination.",
    "both": "Local activity preceded the connection and followed the sign-in on their respective systems.",
}


def peer_prompt(context):
    duties = " ".join(f"{role.replace('_', ' ').title()} checks {test}."
                      for role, test in PEER_TESTS.items())
    return ("Investigation brief. Two tabs report a successful connection followed by a successful sign-in "
            "within a minute under the same account label and service port. "
            + PEER_CONTEXT[context] + " Shared session, cause and authorization are unverified. "
            "Consider routine automation and unexpected access. Choose the comparison that best challenges "
            "your hypothesis using retained records within fifteen minutes. " + duties)
