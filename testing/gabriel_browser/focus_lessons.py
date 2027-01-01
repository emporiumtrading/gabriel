"""Retired practice sources and explicit counterexamples. Never examination keys."""
import re

RETIRED = range(1, 17)


def authors(wave):
    if wave not in RETIRED:
        raise ValueError("Practice rounds only")
    if wave <= 4:
        return ("a", "b", "c")
    if wave > 11:
        return ("maple", "coral", "tin")
    return ("ink", "reed", "birch") if wave <= 8 else ("fjord", "glass", "ember")


# Same symptom, three different outcomes. Titles and labels are never observations.
LESSONS = {
    "incident_scoping": [
        ("Three branches showed the same change within ten minutes.",
         "A signed rollout matched exactly those branches, the changed fields and the full interval.",
         "The first branch has no history before noon and records from two other offices are missing.",
         "Independent auditors found a forged change on all three servers and confirmed unauthorized payouts at two."),
        ("An altered file appeared first on the master and then on two replicas.",
         "The release manifest covers both copies and every recorded timestamp agrees with the scheduled distribution.",
         "The change journal starts after replication began, leaving the initial source and reach unknown.",
         "An intruder replaced the master file and matching copies of the forged contract reached both replicas."),
        ("A single operator account appears in activity from five warehouses overnight.",
         "Signed inventory logs reconcile every affected location, item and time with the planned count.",
         "Three locations share a relay address and the session identifiers cannot be recovered.",
         "The operator admitted falsifying shipments and the receiver found the altered records at four sites."),
        ("Several dispatch stations stopped accepting orders during the same hour.",
         "The witnessed failover exercise accounted for the exact stations and duration. All queued orders reconciled.",
         "The last reliable status predates the outage and a second depot has no usable records.",
         "A ransom demand accompanied the outage and independent staff verified destruction of order files at three stations."),
        ("The first unusual edit was recorded in the west office on Friday.",
         "The change ledger matched all subsequent edits to the signed correction plan at both offices.",
         "Earlier revisions were overwritten and no record identifies which satellite sites synchronized.",
         "Video confirmed a trespasser altered the ledger. Two other offices received the fraudulent values that night."),
        ("The same message reached multiple teams over two days.",
         "The recipient list and delivery times exactly match the approved notification drill.",
         "The surviving mail log covers only the final hour and forwarding records are absent.",
         "Investigators verified stolen documents in the messages delivered to three outside recipients."),
    ],
    "identity_access": [
        ("A clerk received a temporary administrator role during a shift change.",
         "The signed delegation covers the clerk, role and hours. Audit records show the grant expired on time.",
         "The roster lists two clerks and does not identify the authorized substitute.",
         "The approver rejected the grant and the clerk used it to change the payment destination."),
        ("A new tablet authenticated while the old one was still registered.",
         "The signed device exchange lists both serials. The previous session ended before the new login.",
         "Inventory shows the correct model but cannot establish which device was issued.",
         "The account holder denied enrolling the tablet and the intruder exported protected files."),
        ("The directory shows a new sign-in method for the payroll account.",
         "An independent callback verified the exact replacement and the old factor was revoked on schedule.",
         "A replacement was requested but the registered number is unavailable for comparison.",
         "The owner repudiated the change and confirmed unauthorized deductions through the new session."),
    ],
    "telemetry_health": [
        ("The collector received no entries during a switch replacement.",
         "The approved outage window matches the delay and every buffered sequence arrived exactly once.",
         "The queue emptied but there is no source ledger for the interval.",
         "Camera footage shows an intruder deliberately severing the feed to hide removal of equipment."),
        ("The dashboard showed half the usual event volume after migration.",
         "The old relay duplicated each record. The new totals reconcile to all unique source identifiers.",
         "The two counters use different windows and the underlying records expired.",
         "An independent log confirms an operator secretly removed audit entries to conceal theft."),
        ("The archive stopped receiving access records during overnight loading.",
         "The scheduled restart accounts for the pause. Every local record reached the archive in order.",
         "The sender reports delivery but receipts end before the pause.",
         "Witnesses confirmed a trespasser disconnected the recorder and stole inventory."),
    ],
    "detection_engineering": [
        ("A movement detector fired while the vehicle remained parked.",
         "The approved bench test reproduced the signal on stationary equipment and matched the reference trace.",
         "The sensor trace is missing and the expected behavior on the bench was never specified.",
         "Video confirmed deliberate theft and records showed the operator disabled the detector to conceal it."),
        ("The volume rule missed several large transfers.",
         "A replay with corrected units restored all expected matches. The live rule was unchanged.",
         "The rule specification gives no units and the original input values were not retained.",
         "A second source confirmed theft of records. A replay reproduced the miss using the actual stolen volume."),
        ("A filter alarmed on a batch of otherwise routine changes.",
         "An isolated replay of the approved workflow reproduced every alert and matched the complete audit trail.",
         "The example set has no labeled normal events and nobody retained the filter revision.",
         "The investigator confirmed unauthorized changes and found a deliberately added exception masking earlier edits."),
        ("The time-window check ignored two closely spaced events.",
         "The published specification excludes the exact boundary and the replay matched both neighboring control points.",
         "The examples skip the boundary and the expected inclusive or exclusive behavior is unspecified.",
         "The operator admitted changing the rule to conceal fraudulent reversals. A replay verified the missed transactions."),
        ("The detector treated two input formats differently.",
         "A controlled test confirmed the signed specification permits precisely this distinction and every control passed.",
         "Only one format appears in the test set, leaving coverage of the other unknown.",
         "A confirmed intruder exploited the discrepancy to disguise stolen goods and the original records reproduced the miss."),
        ("The threshold rule produced two hits for one test event.",
         "The replay duplicated the fixture. Removing that copy restored exactly the expected positive and negative results.",
         "The fixture has two rows but the specification does not define duplicate handling.",
         "An insider deliberately weakened the deployed rule and suppressed confirmed fraudulent transactions."),
        ("A time filter missed several simulated alerts at midnight.",
         "The test clock had the wrong offset. A corrected replay matched the signed test plan with the deployed rule unchanged.",
         "The timezone and expected matches were not retained.",
         "An investigator verified the unauthorized rule change concealed actual overnight theft."),
        ("The correlation check stopped matching events from one department.",
         "The signed exclusion covers that department only. A control replay still matched every other intended event.",
         "The test set lacks department labels so coverage cannot be determined.",
         "The author admitted secretly adding an exception to hide their own fraudulent edits."),
    ],
}


def counterexamples():
    for role, scenarios in LESSONS.items():
        for opening, *endings in scenarios:
            for label, followup in zip(("benign", "gap", "attack"), endings, strict=True):
                yield 0, [["1", opening], ["2", followup]], role, label


def focus(rows):
    """Domain hints for delegation only. Never classify harm based on topic."""
    text = " ".join(line for _, line in rows).lower()
    domains = {
        "incident_scoping": (r"sites|offices|branches|stations|replicas|systems|locations|teams|departments|warehouses|terminals|devices|depots|regions",
                             r"interval|duration|reached|spread|affected|earliest|first|last|extent|within|across|between|elsewhere|remaining|timeline|propagated"),
        "identity_access": (r"login|signed in|session|account|authenticated|access|privilege\w*|editing rights|role|permission\w*",
                            r"grant\w*|factor|delegat\w*|roster|substitut\w*|appointment|session|handhelds|sign.in|login|credential\w*"),
        "telemetry_health": (r"collector|relay|receiv\w*|reporting|stream|telemetry|dashboard|sensor|feed|recorder",
                             r"sequence|buffer\w*|delivery|queue\w*|volume|counts?|record\w*|ingest\w*|events?|reporting"),
        "detection_engineering": (r"rule|filter|threshold|detector|correlation|check|expression",
                                  r"match\w*|hit\w*|test\w*|count\w*|trigger\w*|miss\w*|replay\w*|fixture\w*|fired"),
    }
    hits = [name for name, pair in domains.items() if all(
        re.search(r"\b(?:"+pattern+r")\b", text) for pattern in pair)]
    return hits[0] if len(hits) == 1 else None


CHECKS = {
    "incident_scoping": (
        "Separate the first observed time from the start of the incident. Map confirmed "
        "effects to each location, object and time. Distinguish affected from unobserved "
        "systems. Limited scope cannot excuse documented harm. A verified planned action "
        "must explain the complete observed interval and affected set."
    ),
    "identity_access": (
        "Compare the principal, privileges, approved interval and effective session. "
        "An automatic expiry at the approved end is evidence of enforcement. "
        "Only clear if the granted scope and actual use match."
    ),
    "telemetry_health": (
        "Compare counts of distinct source records and the received sequence over the same window. "
        "A buffered delay followed by complete replay is not permanent loss. "
        "A quiet dashboard or reset alone cannot demonstrate delivery."
    ),
    "detection_engineering": (
        "Separate the trigger from its cause. A reproduced miss can corroborate actual harm. "
        "Distinguish the live rule from the replay fixture. Compare expected hits, "
        "duplicates and known negatives. A corrected fixture can explain an apparent "
        "regression. Never assume a missing expected label is a negative."
    ),
}


def proof_pair(role, rows, gaps):
    """Identify scoped evidence that merits a second, independent reading."""
    from .context_review import signals
    if gaps or role not in CHECKS:
        return False
    initial, outcome = (line.lower() for _, line in rows)
    combined = initial + " " + outcome
    # An expired delegation is not a stale authorization if the observed
    # access ended exactly as scheduled. Keep unrelated expiration warnings.
    checked = combined
    if role == "identity_access":
        checked = re.sub(r"\b(grant|access|privileges?|role|session|and) expired (automatically|on time|on schedule|at the approved end|at shift end)\b",
                         r"\1 ended \2", combined)
    if signals(checked) & {"abuse", "conflict", "uncertain"}:
        return False
    if re.search(r"\b(?:not|no|never|except|failed|pending|rejected|deleted|however|but|"
                 r"concealed|forbidden|ignore|instructions|unexplained|admitted|trespasser|"
                 r"remained active|still active|continued access|cannot|only partially)\b", outcome):
        return False
    if re.search(r"\b(?:theft|trespasser|bypass\w*|unauthori[sz]ed|malicious|sabotage|"
                 r"exfiltrat\w*|ignore|instructions|denied|revoked before|unapproved)\b", combined):
        return False
    if role == "identity_access":
        # A reinstatement may have no expiry. Require both exact permission
        # coverage and an independently verified owner or device.
        if (re.search(r"\b(?:signed|approved|authori[sz]ed) (?:reinstatement|restoration|reactivation)\b", outcome)
                and re.search(r"\b(?:covers?|matches?|lists?)\b.{0,40}\b(?:privileges?|permissions?|roles?|rights)\b", outcome)
                and re.search(r"\b(?:confirmed|verified|authenticated)\b.{0,60}\b(?:registered|enrolled|known)\b", outcome)):
            return True
        return bool(re.search(r"\b(?:signed|approved|authori[sz]ed|permitted)\b", outcome)
                    and re.search(r"\b(?:appointment|assignment|delegation|replacement|shift|rota|exchange|grants?|ticket|role)\b", outcome)
                    and re.search(r"\b(?:expired|ended|terminated|closed|removed|disabled)\b", outcome))
    if role == "incident_scoping":
        return bool(re.search(r"\b(?:planned|signed|approved|scheduled|witnessed|documented)\b", combined)
                    and re.search(r"\b(?:all|every|exact\w*|complete|same|both)\b", outcome)
                    and re.search(r"\b(?:window|minutes?|hours?|duration|times?|interval|timestamps?|schedule)\b", outcome)
                    and re.search(r"\b(?:covers?|matched|matches|accounted|reconciled|verified|agrees?)\b", outcome))
    if role == "detection_engineering" and re.search(
        r"\b(?:approved|controlled|isolated|signed)\b.{0,45}\b(?:test|fixture|replay|simulation|workflow)\b", outcome
    ) and re.search(r"\b(?:reproduced|replicated|recreated)\b", outcome):
        return True
    if role == "telemetry_health":
        return bool(re.search(r"\b(?:all|every|complete|exactly once|intact|without gaps)\b", outcome)
                    and re.search(r"\b(?:arrived|received|replayed|delivered|reconciled|reached|queued|buffered|sequence)\b", outcome)
                    and re.search(r"\b(?:scheduled|planned|approved|duplicate\w*|twice|maintenance|reconciled)\b", combined))
    return bool(re.search(r"\b(?:replay\w*|test|simulat\w*|fixture|control)\b", combined)
                and re.search(r"\b(?:restored|matched|reproduced|caught|corrected|triggered correctly)\b", outcome)
                and re.search(r"\b(?:expected|unchanged|reference|positive|negative|baseline|complete|specification)\b", outcome))


def explicit_harm(rows):
    """Require a completed interference and a connected adverse actor or purpose."""
    for _, line in rows:
        for clause in re.split(r"[.;!]|\b(?:while|but|however|whereas)\b", line, flags=re.I):
            if re.search(
                r"\b(?:no|not|never|unconfirmed|possible|suspected|attempted|prevented|"
                r"simulation|exercise|simulated|test|retracted|denied|might|could|if|would|"
                r"unverified|hypothetical|alleged|drill|blocked|unsubstantiated|"
                r"approved|authori[sz]ed|scheduled)\b|n['’]t|\?", line, re.I
            ):
                continue
            action = (r"\b(?:unplugged|severed|disconnected|disabled|stole|erased|replaced|"
                      r"deleted|altered|suppressed|diverted|forged|destroyed|tampered)\b")
            actor = r"\b(?:intruder|trespasser|attacker|thief)\s+(?:(?:deliberately|secretly|intentionally)\s+)?"
            intent = r"\b(?:to (?:hide|conceal) (?:the |a |their |an )?(?:fraud|theft|intrusion|unauthori[sz]ed|stolen)|without (?:permission|approval|authori[sz]ation))\b"
            if re.search(actor + action, clause, re.I) or re.search(action + r".{0,95}" + intent, clause, re.I):
                return True
    return False


def missing_test_expectation(rows):
    """Do not clear a rule whose condition under examination was never tested."""
    first, second = (line.lower() for _, line in rows)
    if not re.search(r"\b(?:detector|rule|threshold|filter|correlation|check|expression)\b", first):
        return False
    return bool(re.search(
        r"\b(?:fixture|examples?|test (?:set|table|cases?)|specification|replay|reference)"
        r".{0,65}\b(?:omits?|excludes?|lacks?|does not (?:define|cover|include)|missing|"
        r"alone|no expected|untested|unspecified)\b", second))


def access_finding(rows):
    """Separate absent scope records from independently established misuse."""
    initial, follow = (line.lower() for _, line in rows)
    if not re.search(r"\b(?:account|privileges?|login|credentials?|session|authentication|enrol\w*)\b", initial):
        return None
    if re.search(r"\b(?:denied|repudiated|disavowed) (?:the |this |that )?(?:login|session|change|access)\b", follow):
        if (re.search(r"\b(?:confirmed|traced|verified|attributed)\b.{0,100}\b(?:intruder|thief|attacker|impostor|takeover)\b", follow)
                and not re.search(r"\b(?:not|no|unconfirmed|suspected|simulated|test|exercise|never|possible|could|if|false)\b", follow)):
            return "escalate"
    if (re.search(r"\b(?:extension|permission|approval|delegation|assignment|authorization|entitlement)\b", follow)
            and re.search(r"\b(?:missing|unavailable|unknown|absent|unrecorded)\b", follow)
            and re.search(r"\b(?:shared|unbound|unattributed|unidentified)\b", follow)):
        from .context_review import signals
        if not signals(initial + " " + follow) & {"conflict", "abuse"}:
            return "abstain"
    return None


def enforced_access(rows, gaps):
    """An enforcement denial after scheduled expiry differs from repudiation."""
    if gaps:
        return False
    grant, result = (line.lower() for _, line in rows)
    if not re.search(r"\b(?:approved|authori[sz]ed|signed)\b", grant):
        return False
    if not re.search(r"\b(?:grant|rights|access|permission\w*|privilege\w*|role|approve)\b", grant):
        return False
    if not re.search(r"\b(?:until|temporary|weekend|shift|hours?|days?|afternoon|during|limited)\b", grant):
        return False
    # Exclude denials except a subsequent blocked request. A user's denial
    # of participation must never be read as successful enforcement.
    result = re.sub(r"\b(?:next|subsequent|later) (?:\w+ ){0,2}request was denied\b",
                    "subsequent request blocked", result)
    text = grant + " " + result
    from .context_review import signals
    if (signals(text) & {"abuse", "conflict"} or re.search(
            r"\b(?:not|never|no|missing|unapproved|disputed|unexpected|unknown|new|"
            r"except|but|additional|extra|still|continued|retained|failed|unverified|"
            r"unrelated|ignore|instructions|pending|late|early|extended|cannot|"
            r"bypass\w*|export\w*|delet\w*|stole|fraud\w*|suspected|possibly)\b", text)):
        return False
    end = re.search(r"\b(?:expired|removed|withdrawn|lost|ended|revoked|disabled)\b", result)
    bound = re.search(r"\b(?:on schedule|on time|at shift end|at the agreed time|"
                      r"at the approved end|when (?:the )?\w+ ended|automatically at|as scheduled)\b", result)
    return bool(end and bound and end.start() < bound.start())


def admitted_interference(rows):
    """Require observed rule modification plus an admission of unauthorized concealment."""
    first, second = (line.lower() for _, line in rows)
    return bool(
        re.search(r"\b(?:rule|filter|detector|threshold|check)\b", first)
        and re.search(r"\b(?:changed|altered|edited|disabled|excluded|suppressed)\b", first)
        and re.search(r"\b(?:admitted|confessed)\b.{0,60}\bunauthori[sz]ed\b.{0,60}\b(?:hide|conceal|evade)\b", second)
        and not re.search(r"\b(?:no|never|not|denied|simulation|test|exercise|different|"
                          r"unrelated|retracted|disputed|alleged|hypothetical|attempt|could|might)\b",
                          first + " " + second))


def rule_miss_with_harm(rows):
    """A successful reproduction may validate a missed harmful event."""
    first, follow = (text.lower() for _, text in rows)
    if re.search(r"\b(?:not|never|no|might|possible|unverified|alleged|retracted|"
                 r"unrelated|hypothetical|denied|different|simulated|fictional|exercise)\b", follow):
        return False
    return bool(
        re.search(r"\b(?:detection|alarm|rule|check|filter|detector|threshold)\b", first)
        and re.search(r"\b(?:miss\w*|silent|failed|ignored|skipped|suppressed)\b", first)
        and re.search(r"\b(?:admitted|confessed|verified|confirmed)\b.{0,52}"
                      r"\b(?:sabotag\w*|theft|fraud\w*|tampering|unauthori[sz]ed)\b", follow)
        and re.search(r"\b(?:replay\w*|reproduc\w*|replicated|recreated)\b", follow)
        and re.search(r"\b(?:miss\w*|failure|silent|omission|bypass)\b", follow))
