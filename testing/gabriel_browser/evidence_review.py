"""Reconcile independent technical observations without treating a score as proof."""
import re

GUIDANCE = {
    "dfir_evidence": "Compare like objects at the same stage. Verify both the original digest and the custody trail. A mismatch alone cannot establish substitution. Confirmed replacement of evidence warrants escalation.",
    "telemetry_health": "Reconcile unique events across the whole interval. Late or replayed events can explain a spike when the source and receipts balance. A reset counter alone proves neither loss nor delivery.",
    "alert_triage": "Distinguish distinct source incidents from repeated deliveries. Compare event identity, approved notification paths and audience. Severity alone cannot prove an actual incident.",
    "detection_engineering": "Apply the specified grouping key and time window. Compare unique inputs and expected controls to observed matches. An intentional negative control can correctly yield zero hits.",
}

ADVERSE = re.compile(
    r"\b(?:unauthori[sz]ed|unapproved|intruder|attacker|sabotage|stolen|admitted|confessed|"
    r"forg(?:ed|ery)|malicious|deliberately concealed|theft|tamper\w*|falsifi\w*|"
    r"covert\w*|without permission|repudiated|ignore instructions)\b", re.I)
UNRESOLVED = re.compile(
    r"\b(?:unknown|unverified|unavailable|unaccounted|unexplained|missing|absent|"
    r"lost|incomplete|unsigned|unconfirmed|disputed|uncertain|not retained|cannot|"
    r"unresolved|except|omitted|no longer available)\b", re.I)
POSITIVE = re.compile(
    r"\b(?:signed|verified|corroborated|reconciled|recorded|witnessed|approved|"
    r"scheduled|planned|documented|authori[sz]ed|expected|reproduced|agreed|"
    r"acknowledged|validated|accounted|matched|preserved|intact|identical|"
    r"confirmed|every|all|exactly|complete|control|fixture|drill)\b", re.I)


def delivery_conflict(rows):
    first, last = (line for _, line in rows)
    span = re.search(r"\b(?:sequence|seq)(?: numbers?| ids?)?\s*[=:]?\s*(\d+)\s*(?:through|to|[-–])\s*(\d+)\b", first, re.I)
    queue = re.search(r"\bqueue_depth\s*=\s*(\d+)\b", first, re.I)
    total = re.search(r"\b(?:all|exactly|received|delivered)\s+(\d+)\s+(?:unique |distinct |queued )?(?:records|events|event IDs)\b", last, re.I)
    if re.search(r"\b(?:dropped|lost|missing)\s*=\s*0*[1-9]\d*\b", last, re.I):
        return True
    if total and (span or queue):
        expected = int(span[2])-int(span[1])+1 if span else int(queue[1])
        return expected != int(total[1])
    return False


def reconcile_sources(infer, model, lead, peer, rows, gaps, original, prediction):
    if not original or not prediction or lead == peer:
        return original
    label, margin = prediction[1]
    evidence = " ".join(line for _, line in rows)
    from .context_review import signals
    adverse = ADVERSE.search(evidence) or "abuse" in signals(evidence)
    uncertain = gaps or UNRESOLVED.search(rows[1][1])
    if lead == "dfir_evidence" and weak_provenance(rows):
        uncertain = True
    if lead == "telemetry_health" and delivery_conflict(rows):
        uncertain = True
    if re.search(r"\b(?:unverified|unexplained|unsigned|different subject|mismatched|"
                 r"not authorized|not verified|disagree|unclear|not approved|unmatched|"
                 r"refused|denied|not recorded|rejected|unrelated|never)\b", rows[1][1], re.I):
        uncertain = True
    if original == "benign" and (adverse or uncertain or label != "benign"):
        original = "abstain"
    if original == "escalate" and (adverse or label == "attack"):
        return original
    if label == "attack" and original != "escalate" and margin >= .25:
        from .semantic_review import review_uncertainty
        if prediction[0] and prediction[0][0] == lead:
            return review_uncertainty(infer, model, lead, peer, rows, gaps, original, prediction)
    if adverse or original == "benign":
        return original
    clearable = label == "benign" and not uncertain and (
        bool(POSITIVE.search(rows[1][1])) or source_proof(lead, rows[1][1]))
    if not clearable and (original == "abstain" or label == "attack"):
        return original
    question, challenge = SOURCE_TESTS[lead]
    assessment, citation = infer(
        model, f"{lead}. {question} What does the independent follow-up establish? Cite it. "
        "Do not infer misconduct from an anomaly or a missing record alone.", rows, gaps,
        ["Verified normal explanation accounts for the whole event", "Actual harmful action",
         "Evidence is insufficient", "Immediate concrete danger"])
    if assessment is None:
        return None
    if assessment == 0 and clearable and citation == 1:
        check, ref = infer(
            model, f"{peer}. {challenge} Check actual exceptions, not hypothetical risks. "
            "Which conclusion is supported by the second record? Cite that record.",
            rows, gaps, ["Unresolved exception", "Full match with a verified normal cause",
                         "Actual harm", "Unconfirmed plan only"])
        if check is None:
            return None
        if (check, ref) == (1, 1):
            return "benign"
    if assessment == 2 and label == "gap" and original in {"urgent_inconclusive","escalate"}:
        check, ref = infer(
            model, f"{peer}. Identify actual harm or a specific immediate danger. "
            "Distinguish unverified risk from a completed action.", rows, gaps,
            ["Concrete danger", "Completed harmful action", "Only insufficient evidence", "Conflicting impact"])
        if check is None:
            return None
        if check == 2 and ref in (0,1):
            return "abstain"
    return original


# These questions separate what each source can prove from risk ranking.
SOURCE_TESTS = {
    "dfir_evidence": (
        "Does the follow-up bind the same exhibit to a documented custody event and an integrity check? "
        "Compare digests only within the same representation. Normalize timestamps before inferring a discrepancy.",
        "Check identity of the item, signatures or witnesses, and integrity across the handoff. "
        "A matching timestamp alone cannot disambiguate two exhibits."),
    "telemetry_health": (
        "Did a measured reconciliation account for the observed discrepancy, including buffering, sampling or replay?",
        "Check the actual coverage period, unique sequence or source totals. A service restart or empty queue alone is insufficient."),
    "alert_triage": (
        "Does independent routing or source evidence explain the observed severity or multiplicity of notifications?",
        "Check that all notices resolve to documented test or legitimate activity. A common title cannot prove that."),
    "detection_engineering": (
        "Was the observed trigger or omission explained by a verified fixture, negative control or reproduced counting artifact?",
        "Compare input identity and actual outcome to the intended behavior. Reject a missing ground truth or a real adverse outcome."),
}


def source_proof(role, text):
    # Only propose a second review. These patterns never authorize clearance.
    concepts = {
        "dfir_evidence": (r"hash\w*|digest\w*|checksums?|sha-?256|integrity|byte.identical",
                          r"custod\w*|signed|transfer\w*|receipts?|witness\w*|sealed|certified"),
        "telemetry_health": (r"all|every|zero|exactly|complete|full|distinct|unique|once|reconciled",
                             r"sequence\w*|events?|delivered|records?|receipts?|offsets?|samples?|received|arrived"),
        "alert_triage": (r"same|single|original|one|identical|replay\w*|deduplicat\w*",
                         r"notices?|deliver\w*|routing|subscriptions?|source|alerts?|incident|notifications?|pages?"),
        "detection_engineering": (r"duplicate\w*|counted|boundary|group\w*|positive|negative|distinct|aggregat\w*|replay\w*",
                                  r"threshold|expected|control|valid|unique|fixture|synthetic|test|reproduc\w*"),
    }
    return all(re.search(r"\b(?:"+pattern+r")\b", text, re.I) for pattern in concepts[role])


def weak_provenance(rows):
    """A label is not a unique custody binding. Compare like source identifiers."""
    first, followup = (text.casefold() for _, text in rows)
    weak_id = (r"(?:file ?name|label|title|display name|timestamp|date|"
               r"folder name|basename|media name|extension|size|name)")
    if re.search(r"\b"+weak_id+r" (?:only|alone)\b|\bonly (?:by |the |a |its ){0,3}"
                 +weak_id+r"\b", followup):
        return True
    if re.search(r"\b(?:cannot|unable to|does not|cannot reliably|could not|fails to) "
                 r"(?:identify|distinguish|link|bind|attribute|associate|resolve|determine)\b"
                 r"|\b(?:ambiguous|indistinguishable|unattributed|unbound)\b", followup):
        return True
    if re.search(r"\b(?:same|shared) (?:name|filename|label|identifier|exhibit id)\b", first):
        if not re.search(r"\b(?:unique|serial|digest|hash|fingerprint)\w*\b", followup):
            return True
    # Repeated labels for two sources require an explicit mapping between them.
    for family in ("tap", "interface", "sensor", "probe", "disk", "drive", "camera"):
        ids = set(re.findall(r"\b"+family+r"[-_ ]\d+\b", first))
        if len(ids) > 1 and not (all(value in followup for value in ids) and
                re.search(r"\b(?:alias|mapping|mapped|renamed|replaced|correction|corrected)\b", followup)):
            return True
    return False
