"""Offline review of bounded service interruptions and revoked indicators."""
import re

from . import integrity_review
from .normal_review import matches as has

UNITS = {"second": 1, "minute": 60, "hour": 3600}
NUMBERS = {word: n for n, word in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
NUMBERS.update(thirty=30, forty=40, sixty=60)
DURATION = re.compile(r"\b([a-z]+|\d+) (seconds?|minutes?|hours?)\b", re.I)


def duration(text):
    found = list(DURATION.finditer(text))
    if len(found) != 1:
        return None
    match = found[0]
    if re.search(r"[\d.,:+\-]|\b(?:over|under|about|than|nearly|approximately|plus|and|twenty|thirty|forty|fifty)\b",
                 text[:match.start()].rstrip().split(" ")[-1], re.I):
        return None
    number, unit = match.groups()
    value = int(number) if number.isdecimal() and len(number) < 6 else NUMBERS.get(number.lower())
    return value * UNITS[unit.lower().rstrip("s")] if value else None


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    outcome, reason = integrity_review.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if harm or gaps or outcome != "abstain" or prediction[0] != "benign":
        return outcome, reason
    if (len(votes) != 2 or tuple(finding) != ("benign", 1)
            or not all(v[0] == "benign" for v in votes) or not any(v[1] == 1 for v in votes)):
        return outcome, reason
    initial, proof = (v for _,v in rows)
    if has(r"not|never|unverified|except|beyond|forged|unauthori[sz]ed|breach|failed|"
           r"pending|disputed|ignore|unknown|additional|unrelated|continued|stolen|outside|late|early|"
           r"despite|instead|however|but|different|unapproved|still offline|unresolved|missing|intruder|incomplete|ongoing|revoked|exceeded|reused", initial+" "+proof):
        return outcome, reason
    if (role == "identity_access" and all(v[1] == 1 for v in votes)
            and has(r"temporary|time.limited", initial) and has(r"signed|approved", proof)
            and has(r"appointment|delegation|mandate|authorization", proof)
            and has(r"access expired at (?:the )?(?:closing|end|agreed|scheduled)", proof)
            and not has(r"after|extended|unapproved|also|new grant|renewed", proof)):
        resource = re.search(r"covered (?:that|the same) ([a-z]+)", proof, re.I)
        if resource and has(resource[1], initial):
            return "benign", "signed_scope_ended"
    if has("expired", initial+" "+proof):
        return outcome, reason
    if (role == "detection_engineering" and has(r"test|regression|fixture", rows[1][0])
            and has(r"all (?:\w+ ){0,2}(?:examples|cases|fixtures) matched", proof)
            and has(r"agreed|expected|approved", proof)
            and has(r"every (?:\w+ ){1,4}(?:was flagged|was detected|triggered)", proof)
            and not has(r"untested|skipped|none|false positive|uncovered|unflagged|omitted", proof)):
        return "benign", "positive_and_negative_tests"
    if not all(v[1] == 1 for v in votes):
        return outcome, reason
    if (role == "threat_intelligence" and has(r"watchlist|indicator|listing", initial)
            and has(r"issuer|publisher|issuing authority", proof)
            and has(r"withdrew|retracted|removed", proof)
            and has(r"listing|indicator|entry", proof)
            and has(r"verified|verifying|validated|validating", proof)
            and has(r"new owner|current operator", proof)
            and has(r"signed|authenticated|attested", proof)
            and not has(r"abuse|suspicious|malicious|ongoing|renewed|relisted", proof)):
        return "benign", "issuer_withdrawal"
    if (role == "response_remediation" and has(r"signed|approved", initial)
            and has(r"containment|isolation|outage", initial) and has("only", initial)
            and has(r"alone|only", proof) and has(r"disconnected|offline|isolated", proof)
            and has(r"other|remaining|surrounding", proof)
            and has(r"kept|continued operating|remained online", proof)):
        limit, elapsed = duration(initial), duration(proof)
        referenced = re.search(r"\b(?:that|the same) ([a-z]+) alone\b", proof, re.I)
        if limit and elapsed and elapsed <= limit and referenced and has(referenced[1], initial):
            return "benign", "within_signed_duration"
    return outcome, reason


def route(team, prediction, rows):
    lead, peer = integrity_review.route(team, prediction, rows)
    text = " ".join(text for _, text in rows)
    if (has(r"probes|sensors|readings?|heartbeats?", text)
            and has(r"last contact|stale|disappeared|stopped reporting|flatlined", text)):
        return ("telemetry_health", lead) if lead != "telemetry_health" else (lead, peer)
    if (peer == "threat_hunting" and lead in ("response_remediation", "malware_memory_exploit")
            and has(r"service|application|editor|software|tool", text)
            and has(r"unapproved|unexpected|appeared|after closing", text)
            and not has(r"implant|malware|tamper\w*|memory|quarantine|containment|isolated|restore|remediation", text)):
        return peer, lead
    return lead, peer
