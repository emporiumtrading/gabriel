"""Lead and peer review for evidence about multiple controls."""
import re


LESSONS = {
    "alert_triage": "Compare shared identifiers, retained tickets and priority. Distinguish grouping from suppression or lost escalation.",
    "exposure_vulnerability": "Check the installed build against the affected range. A verified exclusion differs from a proposed update.",
    "identity_access": "An account mention alone does not establish a permission problem. Identify the control that actually failed.",
    "response_remediation": "Compare the impact of isolation and shutdown with the authorized scope and service continuity.",
    "malware_memory_exploit": "Distinguish observed runtime tampering from a component inventory or a release verification question.",
    "cloud_supply_chain": "Verify provenance against the approved release and independent signature or inventory.",
    "threat_intelligence": "Check whether the indicator still belongs to the original operator at the time of the observation.",
}


def has(pattern, text):
    return bool(re.search(r"\b(?:"+pattern+r")\b", text, re.I))


# Require both the subject of the review and evidence distinguishing it
# from other roles. Ambiguous matches retain the original order.
CONTRASTS = {
    "cloud_supply_chain": (r"manifest|release|dependency|supplier|package", r"signature|signed|inventory|publisher|provenance"),
    "malware_memory_exploit": (r"process|running inside|memory|executable|runtime|implant", r"overwrit\w*|tamper\w*|destroy\w*|corrupt\w*|injected|rogue"),
    "response_remediation": (r"containment|isolation|shutdown|disconnect\w*|quarantin\w*", r"scope|limited to|response|failover|disruption|outage|unavailable"),
    "threat_intelligence": (r"listing|watchlist|indicator|reputation|bulletin|advisory", r"reassigned|ownership|former|retracted|withdrawn|expired|old"),
    "identity_access": (r"account|role|privilege\w*|access", r"expired|granted|revoked|permission\w*|entitlement\w*"),
    "exposure_vulnerability": (r"firmware|version|revision|patch", r"affected|advisory|recall|supported|vulnerable"),
    "alert_triage": (r"alert\w*|notification\w*|notices|ticket\w*", r"merged|grouped|duplicate\w*|priority|suppressed"),
}


def prefer(pair, rows):
    lead, peer = pair
    text = " ".join(part for row in rows for part in row)
    matches = [role for role in pair if role in CONTRASTS
               and all(has(pattern, text) for pattern in CONTRASTS[role])]
    if matches == [peer]:
        return peer, lead
    return pair
