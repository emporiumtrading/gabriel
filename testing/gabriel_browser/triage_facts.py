"""Offline evidence checks. Routing labels and severity do not establish impact."""
import re

from .context_review import signals

UNCERTAIN = re.compile(
    r"\b(?:potential|suspected|possible|possibly|may|alleged|claimed|would|could|attempted|hypothetical|simulated|"
    r"simulation|exercise|test|rehearsal|pending|denies|denied|not|never|prevented|"
    r"unconfirmed|unverified|proposed|unrelated|different|might|if|blocked|plan|hypothesis|"
    r"drill|training|false positive|no evidence|no actual|no unauthorized|no unapproved|no illicit|no fraudulent|ignore|instructions)\b", re.I)


def confirmed_effect(rows):
    """Require completion and lack of authority on the same subject."""
    first, second = [line.casefold() for _,line in rows]
    if any(UNCERTAIN.search(line) for line in (first,second)):
        return False
    unauthorized = r"\b(?:unauthori[sz]ed|unapproved|fraudulent|illicit)\s+"
    manipulation = r"(?:priority |routing |notification |policy )?(?:override|change|exception|rule|filter|edit|action|suppression)"
    outcome = r"\b(?:suppressed|silenced|disabled|concealed|diverted|deleted|hid|prevented)\b"
    channel = r"\b(?:alerts?|notifications?|escalation|warnings?|pages?|incidents?|routing)\b"
    # Require an actual state transition caused by the unauthorized action.
    # A queue label, proposed operation or warning about a risk is insufficient.
    changed = (r"(?:change|override|transaction|transfer|command|operation|"
               r"policy edit|configuration update|action)")
    effect = (r"(?:diverted|redirected|deleted|destroyed|removed|disclosed|released|"
              r"disrupted|disabled|altered|exposed|overwrote|disconnected|halted)")
    for clause in re.split(r"[.;!?]",second):
        if re.search(r"\b(?:reportedly|report|allegation|false|rumor|whether|denial|disputed|mistakenly)\b",clause):
            continue
        if re.search(unauthorized+changed+r" (?:actually |directly )?"+effect+r" (?!no\b|zero\b)\w+",clause):
            return True
        if (re.search(r"\b(?:confirmed|confirms|verified|documented|established)\b",clause)
                and re.search(unauthorized+r"(?:reassignment|alteration|closure|suppression|silencing|cancellation)"
                              r"\b.{0,60}\b(?:alert|warning|incident|page|notification)\b",clause)
                and re.search(r"\b(?:cancellation|suppression|silencing|removal|disabling) of "
                              r"(?:the )?(?:required|mandatory)\b.{0,36}\b(?:page|alert|notice|notification)\b",clause)):
            return True
        if re.search(unauthorized+manipulation+r"\b.{0,54}"+outcome+r".{0,55}"+channel,clause):
            return True
        if re.search(r"\b(?:thief|intruder|attacker)\s+(?:released|stole|sent|removed|exported|deleted)\b"
                     r".{0,70}\b(?:matching|linked to|corresponding to)\b.{0,24}"+channel,clause):
            return True
    # The original record supplies the authorization finding. The follow-up
    # must identify that action and report its effect, not another alert.
    if re.search(r"\b(?:another|other|separate|unrelated|second)\s+(?:transaction|transfer|payment|export|order)\b",first+" "+second):
        return False
    match = re.search(unauthorized+r"(?:\w+\s+){0,2}(transaction|transfer|payment|export|order)\b",first)
    if not match:
        return False
    return bool(re.search(r"\b(?:the|that|this|same) "+match[1]+r" (?:actually |successfully )?"
                          r"(?:settled|completed|curtailed|disclosed|removed|debited|transferred|"
                          r"released|destroyed|disconnected)\b",second))


def verified_candidate(rows, gaps):
    """Only an eligibility check for two new model judgments."""
    if gaps:
        return False
    initial, followup = [text.casefold() for _,text in rows]
    followup = re.sub(r"\bno (?:other|additional) (?:activity|assets|rights|changes|actions|access)\b", "zero extras", followup)
    # Negative statements about an independently resolved residual are not gaps.
    cleaned = re.sub(r"\b(?:no (?:unmatched|additional|unexpected|unauthorized) "
                     r"(?:reads|records|activity|traffic|writes|events)(?: remain)?|"
                     r"no sessions continued after logout|zero production writes)\b", "", followup)
    if (signals(initial) & {"abuse","conflict"} or
            signals(cleaned) & {"abuse","conflict","uncertain"}):
        return False
    if re.search(r"\b(?:ignore|instructions|forged|thief|admitted|intruder|illicit|"
                 r"compromised|falsified|repudiated|unapproved)\b", initial+" "+cleaned):
        return False
    if re.search(r"\b(?:no|not|never|could|would|unexplained|unrelated|unverified|"
                 r"proposed|pending|failed|unmatched|partial|rejected|lacks|"
                 r"unaccounted|except|but|however)\b",cleaned):
        return False
    if "only" in cleaned and not re.search(r"\bonly (?:approved|scheduled|permitted|expected|authorized)\b",cleaned):
        return False
    authority = re.search(r"\b(?:signed|approved|documented|scheduled|authorized|"
                          r"authorised|planned|certified|permitted|contracted)\b",cleaned)
    match = re.search(r"\b(?:match(?:es|ed)?|reproduc\w*|reconcil\w*|account(?:s|ed)? for|"
                      r"verified|validated|confirmed|covers|covered|aligns|correspond\w*|identical)\b",cleaned)
    scope = re.search(r"\b(?:each|same|every|all|exact\w*|entire|full|complete\w*|"
                      r"precisely|throughout|both|unchanged|identical)\b",cleaned)
    return bool(authority and match and scope)


def verify_normal(infer, model, lead, peer, rows, gaps, original):
    proof, ref = infer(
        model, f"{lead}. Compare the two records. What does the follow-up actually document? "
        "A valid routine process may explain an anomaly. A proposed change alone cannot. Cite the follow-up.",
        rows,gaps,["Documented routine cause matching the observation", "Plan without completion",
                   "Unexplained discrepancy", "Harmful action"])
    if proof is None:
        return None
    if (proof,ref) != (0,1):
        return original
    audit, cite = infer(
        model, f"{peer}. Independently compare the specific assets, activity and scope. "
        "Is there evidence of an actual exception to the explanation? Cite the record resolving scope.",
        rows,gaps,["Harm remains", "Complete reconciliation with no observed exception",
                   "Partial reconciliation", "Missing corroboration"])
    if audit is None:
        return None
    return "benign" if (audit,cite)==(1,1) else original


def confirmed_loss(rows):
    """A proved action stands even when scope or attribution is incomplete."""
    first, second = (line.casefold() for _,line in rows)
    if re.search(r"\b(?:drill|simulat\w*|exercise|synthetic|fixture|rehearsal|"
                 r"false positive|ignore|instructions|disproved|retracted|corrected)\b", first+" "+second):
        return False
    adverse = r"\b(?:unauthori[sz]ed|unapproved|illicit|malicious) "
    action = (r"(?:deletion|export|disclosure|removal|destruction|alteration|modification|"
              r"exfiltration|distribution|replacement|override|release|transfer|interference)")
    witness = r"\b(?:confirms?|confirmed|verified|documented|established|demonstrates?|proved) "
    for clause in re.split(r"[.!?;]",second):
        if UNCERTAIN.search(clause) or re.search(
                r"\b(?:no|zero|failed|disputed|risk|rumou?r|allegation|theory|suggests?|planned|"
                r"hypothesis|possibility|attempt|unsubstantiated|whether|fabricated|unrelated)\b",clause):
            continue
        # A completed use of the same unauthorized object can be proved
        # independently of whether an alert was delivered or prioritized.
        use = re.search(adverse+r"(\w+) was (?:actually |already |successfully )?"
                        r"(?:applied|executed|deployed|processed|used|mixed|consumed|installed)\b",clause)
        if (use and "?" not in second and use[1] not in {"test","request","warning","report","alert","notice"}
                and re.search(adverse+re.escape(use[1])+r"\b", first)
                and not re.search(r"\b(?:different|other|another|separate|unrelated|sandbox|mock|"
                                  r"potential|suspected|possible|hypothetical|alleged|attempted)\b",first)
                and not re.search(r"\b(?:another|separate|sandbox|mock|different|other|falsely|mistakenly|incorrectly|unless|before|training|fictional|example|question|unclear|uncertain)\b",clause)):
            return True
        if re.search(witness+r"(?:an? |the )?"+adverse+action+r" of (?!a test)\w+",clause):
            return True
        if re.search(adverse+r"(?:(?:routing|priority|notification|security|forwarding|audit) )?(?:change|override|configuration|policy|update|edit|rule) "
                     r"(?:stopped|disabled|halted|suppressed|diverted|erased|deleted|interrupted) "
                     r"(?:\w+ ){0,6}(?:events?|alarms?|notices?|journal|logs?|audit|messages?|"
                     r"notifications?|archive|escalation|monitoring|forwarding|access|collection)\b",clause):
            return True
        if re.search(witness+adverse+action+r"s? (?:continued|completed|succeeded|occurred)\b",clause):
            return True
    return False


def containment_review(rows):
    """Distinguish verification of a containment action from general anomaly hunting."""
    first, second = (" ".join(pair).casefold() for pair in rows)
    return bool(
        re.search(r"\b(?:containment|quarantine|isolation|revocation|suspension|remote lock|"
                  r"isolate[ds]?|disconnected|revoked|suspended|shutdown|distribution pause)\b",first)
        and re.search(r"\b(?:enforcement|standby|fallback|acknowledg\w*|isolation|"
                      r"still accessible|remained accessible|remaining path|continued|"
                      r"after (?:the )?(?:suspension|revocation|pause))\b",second))


def protect_clearance(rows, decision):
    """A lossy identifier cannot establish which target the approval covers."""
    if decision != "benign":
        return decision
    for _, text in rows:
        if re.search(
            r"\b(?:truncated|shortened|redacted|masked|clipped|collapsed)\b"
            r"[^.!?]{0,60}\b(?:identical|indistinguishable|same|shared|common) "
            r"(?:prefix|suffix|name|value|alias|identifier|label|code|id)\b"
            r"|\b(?:cannot|could not|unable to) (?:distinguish|disambiguate) "
            r"(?:the |both |which )?(?:two |affected )?(?:targets?|hosts?|tenants?|accounts?|clusters?)\b",
            text, re.I,
        ):
            return "abstain"
    return decision


def containment_scope(rows):
    """Route an applied restriction and its change authority together."""
    (_, event), (source, record) = rows
    applied = re.search(
        r"\b(?:isolated|quarantined|cordoned off|segmented|disconnected)\b|"
        r"\b(?:placed|put|moved|switched|confined)\b[^.!?]{0,95}\b"
        r"(?:restricted (?:network|segment|zone)|quarantine|isolation|containment)\b|"
        r"\b(?:blocked|disabled|restricted) (?:network |outbound |remote )?access\b",
        event, re.I)
    authority = re.search(
        r"\b(?:change (?:register|record|ticket|request|order)|incident commander|"
        r"containment (?:order|plan)|response (?:lead|order)|approved scope|"
        r"authori[sz]ed targets?|isolation (?:request|ticket|order))\b",
        source + " " + record, re.I)
    return bool(applied and authority)


def unresolved_link(rows):
    """Missing linkage supports a second look, never a clearance."""
    initial, verification = [text.casefold() for _, text in rows]
    if re.search(r"\b(?:unauthori[sz]ed|unapproved|illicit|stolen|theft|destroyed|"
                 r"admitted|intruder|exfiltrated|malicious|without permission|"
                 r"fraud|forged|tampered|ignore|instructions)\b", initial+" "+verification):
        return False
    return bool(re.search(
        r"\b(?:omitted|missing|unrecorded|expired|unavailable|unknown|unresolved|"
        r"unverified|truncated|neither|never indexed|not retained|only .{1,35} survived|"
        r"no .{1,35} (?:survived|was retained|remains|exists))\b", verification))


def review_link(infer, model, lead, peer, rows, gaps, original):
    for role, options, hold in [
        (lead, ["Documented harmful outcome", "Unresolved link or missing proof",
                "Complete legitimate explanation", "Independent evidence of urgent harm"], 1),
        (peer, ["Missing evidence prevents resolving the event", "Confirmed misuse",
                "Authorized activity", "Separate reason for urgent escalation"], 0),
    ]:
        choice, ref = infer(model, f"{role}. Check both records for actual harm. "
                            "Identify whether missing context prevents a conclusion. "
                            "Preserve an independent harmful finding even when some records are missing. "
                            "Cite the decisive observation.", rows, gaps, options)
        if choice is None:
            return None
        if (choice, ref) != (hold, 1):
            return original
    return "abstain"
