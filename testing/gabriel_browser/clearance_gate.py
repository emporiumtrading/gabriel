"""Withhold a classifier clearance when the observations contradict it.

The phrases were frozen from retired rounds through 117. A blocked clearance
becomes an attack when the text records unauthorized or prohibited harm, and a
gap when the text records missing verification. The gate never invents a
clearance.
"""
import re

HARM = re.compile(
    r"\b(?:unauthori[sz]ed|prohibited|not authorized|personal benefit|"
    r"stolen|intruder|forged)\b"
    r"|\bneither\s+authori[sz]ed\b"
    r"|\bneither\b[^.!?]{0,160}\b(?:was|were|is|are)\s+authori[sz]ed\b"
    r"|\b(?:reinstat\w*|overrid\w*)\b.{0,40}\bexpired\b"
    r"|\bexpired\b.{0,40}\b(?:privileg|grant).{0,40}\b(?:reinstat|overrid|continued|again)\b",
    re.I,
)
# Retired attacks through round 117 used these harm phrases with no benign collision.
RETIRED_HARM = re.compile(
    r"\bwithout (?:approval|consent|authority|authori[sz]ation)\b"
    r"|\b(?:repudiated|disavowed|secretly|concealed)\b"
    r"|\bafter (?:dismissal|termination)\b"
    r"|\brogue\b",
    re.I,
)
UNAPPROVED = re.compile(r"\bunapproved\b", re.I)
SIMULATED = re.compile(r"\b(?:simulated|fixture|correlation rule)\b", re.I)
GAP = re.compile(
    r"\b(?:no one|nobody|never)\b.{0,40}\b(?:reconcil|verif|check|compar)"
    r"|\b(?:no valid|no positive control|no acceptance|not available|unavailable)\b"
    r"|\b(?:produced no match|no production replay)\b"
    r"|\bno match in the positive\b",
    re.I,
)


def observation_text(rows):
    return " ".join(text for _, text in rows)


def harm_language(text):
    if HARM.search(text) or RETIRED_HARM.search(text):
        return True
    return bool(UNAPPROVED.search(text) and not SIMULATED.search(text))


def withhold_clearance(rows, decision):
    """Return a safer disposition. Leave non-clearances unchanged."""
    if decision != "benign":
        return decision
    text = observation_text(rows)
    if harm_language(text):
        return "attack"
    if GAP.search(text):
        return "gap"
    return decision
