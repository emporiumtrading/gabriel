"""Preserve cloud ownership when access is one field in a migration review."""
from .ownership import has, prefer


def contextual_pair(pair, rows):
    text = " ".join(text for _, text in rows)
    if (set(pair) == {"cloud_supply_chain", "identity_access"}
            and has(r"cloud|tenant|platform", text)
            and has(r"migration|migrated|deployment|provisioning", text)
            and has(r"packages?|storage|dependencies|configuration|workloads?", text)
            and not has(r"stolen|unauthori[sz]ed|privilege escalation|revoked|compromised|"
                        r"access denied|excess privileges|token theft|unapproved grant", text)):
        return "cloud_supply_chain", "identity_access"
    return prefer(pair, rows)


def rank(pair, rows):
    text = " ".join(text for _, text in rows)
    if ("exposure_vulnerability" in pair
            and has(r"builds?|revisions?|versions?|release", text)
            and has(r"patch|vendor fix|affected|supported|recall", text)
            and not has(r"tampered|forged|unsigned|compromised supplier|stolen", text)):
        return ("exposure_vulnerability", next(r for r in pair if r != "exposure_vulnerability"))
    return contextual_pair(pair, rows)
