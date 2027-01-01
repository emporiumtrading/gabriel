"""Synthetic teacher examples for local defensive assignment. No case content."""
# Each role receives a dedicated decision boundary and a benign counterexample.
LESSONS = {
    "telemetry_health": (
        "sensor log source ingestion coverage collector heartbeat outage clock delay",
        "Separate a gap in monitoring from silence in a healthy stream. Check approved maintenance scope and replay continuity before declaring loss. A green dashboard alone cannot rule out a gap. Check sampling and filtering before comparing totals. Count differences alone cannot establish deliberate loss. Test whether independent reconciliation after replay accounts for the whole interval.",
    ),
    "alert_triage": (
        "alert suppression grouping repeated alarms exception severity notification",
        "Group mirrored notifications. Check the underlying event and routing separately. Escalate proven unauthorized impact even if the alert was downgraded. Clear only an exact authorized match. Hold unresolved routing when records are missing.",
    ),
    "incident_scoping": (
        "incident boundary initial access timeline reach affected systems duration",
        "Check clock alignment and session bindings before inferring simultaneous use. Unresolved time order alone is an evidence gap. Similar names alone cannot establish lateral movement.",
    ),
    "threat_intelligence": (
        "external reputation indicator feed domain infrastructure attribution",
        "Verify indicator source, ownership and validity at event time. Distinguish copied reports from independent evidence. Confirm local impact separately. Clear only a correction explaining the exact contact. Shared infrastructure alone cannot establish attribution.",
    ),
    "threat_hunting": (
        "process execution task service endpoint unusual behavior network connection transfer archive",
        "Compare observed behavior with a baseline and a competing legitimate explanation. Verify the same actor, time, affected objects and effect independently. Escalate proven misuse even with ordinary tools. Hold unmatched activity for corroboration.",
    ),
    "dfir_evidence": (
        "forensic collection custody integrity disk capture timestamp source preservation",
        "Verify origin, collection and preservation. Missing custody records prevent verification. Abstain on tampering unless evidence shows an adverse act. Preserve urgency for contradictory hashes or confirmed alterations.",
    ),
    "detection_engineering": (
        "detection rule match regression expected test fixture correlation precision",
        "Check expected against observed outcomes. A positive control should trigger and a negative control should stay silent. A verified test plan matching both outcomes supports a benign result within that exercise. Never apply the exercise approval to separate operational alerts.",
    ),
    "exposure_vulnerability": (
        "patch component vendor lifecycle vulnerability support mitigation affected version",
        "Compare the installed build against vendor fixes including backports. Check reachability and remediation evidence. A vulnerable component alone does not demonstrate exploitation.",
    ),
    "identity_access": (
        "user login privilege account credential token session password authentication sign-in role",
        "Compare the principal, device and time with access approvals. Distinguish completed unauthorized transactions from pending or rejected requests. A new device supported by matching enrollment records can be routine. Network exit locations cannot locate a person. Seek device and session evidence before inferring impossible travel.",
    ),
    "cloud_supply_chain": (
        "cloud workload service storage build pipeline library dependency image bucket deployment",
        "Compare workload identity and artifact provenance with intended deployment. A matching signed release can explain a change. Distinguish missing provenance from a publisher disowning software already distributed to customers. Escalate confirmed distribution of a repudiated release.",
    ),
    "response_remediation": (
        "containment isolation authorization rollback response action dependencies",
        "Distinguish a proposal from a completed action. Confirm authority, dependencies and rollback before recommending intervention.",
    ),
    "recovery_learning": (
        "restore backup recovery recurrence acceptance verification improvement",
        "Require recovery checks on the affected service. A completed copy alone cannot establish restoration. Missing checks after recovery leave a gap unless active disruption or loss is documented.",
    ),
    "malware_memory_exploit": (
        "memory malware binary unsigned executable suspicious sample artifact persistence",
        "Preserve the sample digest and consider legitimate software. Permissions and names alone cannot establish malicious behavior. Incomplete acquisition without observed execution or impact calls for more evidence.",
    ),
}


# Use the object of the decision to separate similar assignments. These
# descriptions contain neither incident identifiers nor expected dispositions.
QUESTIONS = {
    "telemetry_health": "Which observations reached storage intact? Check sensor counts, gaps and delay.",
    "alert_triage": "Is this incoming page, ticket or notification real, repeated or already explained?",
    "incident_scoping": "How many people, sites or records were affected and over what interval?",
    "threat_intelligence": "Does a third-party claim, bulletin or watchlist apply here? Check source independence.",
    "threat_hunting": "What does a proactive search or unexplained pattern of behavior reveal?",
    "dfir_evidence": "Is the evidence intact? Verify acquisition, custody, timestamps and hashes.",
    "detection_engineering": "Did a rule, filter or threshold detect the right events on a replay?",
    "exposure_vulnerability": "Is a flaw reachable or fixed for this product, build and configuration?",
    "identity_access": "Who owns the account and was the access, delegation or permission valid?",
    "cloud_supply_chain": "Can we trust a package, deployment, signing source or hosted resource policy?",
    "response_remediation": "Did containment or remediation work? Check approval, isolation and rollback.",
    "recovery_learning": "Was service restored and validated? Check backups and continuity rehearsals.",
    "malware_memory_exploit": "What did a binary, loaded module or memory artifact do on this host?",
}


def select_team(observations, proposed):
    """Prefer a specific affected control over a general model assignment."""
    import re
    from collections import Counter
    from gabriel.identity.role_lessons import CHARTERS

    # Canonicalize common incident vocabulary before comparing role charters.
    aliases = {
        "alarm": "alert",
        "alarms": "alert",
        "vulnerable": "vulnerability",
        "restored": "restore",
        "restoring": "restore",
        "restoration": "restore",
        "recovered": "recovery",
        "recovering": "recovery",
        "quarantine": "isolation",
        "quarantined": "isolation",
        "isolated": "isolation",
        "contain": "containment",
        "contained": "containment",
        "correlator": "correlation",
        "filter": "rule",
        "filtering": "rule",
        "execution": "process",
        "processes": "process",
        "collectors": "collector",
        "executed": "process",
        "executing": "process",
    }

    def terms(text):
        return {
            aliases.get(
                word, word.removesuffix("s") if not word.endswith("ss") else word
            )
            for word in re.findall("[a-z]{4,}", text.lower())
            if word
            not in {
                "with",
                "from",
                "and",
                "system",
                "systems",
                "point",  # Shared by restore point, entry point and access point.
                "other",
                "this",
                "that",
                "when",
                "over",
                "into",
                "their",
                "before",
                "after",
            }
        }

    profiles = {
        r: terms(LESSONS[r][0] + " " + charter) for r, charter in CHARTERS.items()
    }
    frequency = Counter(t for words in profiles.values() for t in words)
    # The opening event defines the work. Later details can change urgency
    # without transferring ownership to whoever recorded the approval.
    opening = terms(observations[0][1])
    context = terms(" ".join(line for _, line in observations[1:])) - opening

    # A process lead, an impact spanning several locations, and a return
    # to service can all mention a service or session. Route by work phase.
    first = observations[0][1].lower()
    if re.search(
        r"\b(?:across|multiple|several|two|three|four|both|many|\d{2,}|[2-9]) "
        r"(?:[a-z-]+ ){0,2}(?:branches|offices|sites|departments|regions|tenants|facilities)\b",
        first,
    ) and re.search(
        r"\b(?:loss|damage|affected|spread|impact|unauthori[sz]ed|compromised|disruption)\b",
        first,
    ):
        opening.add("boundary")
        opening.add("reach")
    # Route by the control being examined even when its failure produces
    # generic symptoms (lost data, transfers, or an unfamiliar application).
    combined = opening | context
    if (opening & {"acquisition", "forensic", "custody"}
            and combined & {"checksum", "digest", "manifest", "handover", "hash"}
            and not combined & {"publisher", "pipeline", "release"}):
        opening.update({"custody", "forensic", "preservation", "integrity"})
    # Separate a question about executable contents from one about custody.
    if (opening & {"memory", "volatile", "heap"} and combined & {"module", "executable", "code", "binary"}
            and not combined & {"custody", "manifest", "acquisition", "preservation"}):
        opening.update({"malware", "volatile", "sample", "executable"})
    # Version applicability concerns the installed system, even if a
    # package inventory supplies the evidence.
    if (combined & {"patch", "backport", "unsupported", "unpatched"}
            and combined & {"installed", "firmware", "appliance", "banner"}
            and not combined & {"pipeline", "publisher", "attestation"}):
        opening.update({"vulnerability", "lifecycle", "mitigation", "patch", "version"})
    if re.search(
        r"\b(?:blast radius|scope of impact|extent of (?:spread|impact))\b", first
    ):
        opening.update({"boundary", "reach", "affected", "duration"})
    if opening & {"advisory", "cve"} and combined & {
        "component",
        "package",
        "library",
        "version",
        "firmware",
    }:
        opening.update({"vulnerability", "patch", "mitigation", "lifecycle"})
    if opening & {"threshold", "tuning", "precision"} and combined & {
        "rule",
        "correlation",
        "validation",
        "regression",
    }:
        opening.update({"detection", "rule", "regression", "precision"})
    if (
        opening & {"scanner", "antivirus", "malware"}
        and combined & {"sample", "binary", "executable"}
        and not combined & {"custody", "forensic", "acquisition"}
    ):
        opening.update({"malware", "binary", "sample", "executable"})
    if opening & {"publisher", "signer", "signature"} and combined & {
        "pipeline",
        "deployment",
        "distribution",
        "release",
    }:
        opening.update({"pipeline", "deployment", "dependency", "build"})
    if ("sampling" in combined and opening & {"telemetry", "collector", "forwarder", "ingestion"}
            and combined & {"rate", "count", "coverage", "volume"}):
        opening.update({"telemetry", "collector", "ingestion", "heartbeat", "coverage"})
    if opening & {"relay", "forwarder", "pipeline"} and re.search(
        r"\b(?:logs?|events?|telemetry|audit|monitoring)\b", first
    ):
        opening.update({"collector", "telemetry", "ingestion"})
    if (
        opening & {"gateway", "broker", "receiver", "aggregator"}
        and combined & {"sampling", "ingestion", "telemetry", "forwarding"}
        and combined & {"event", "count", "record", "rate", "message"}
    ):
        opening.update({"collector", "telemetry", "ingestion", "coverage"})
    if opening & {"sensor", "collector", "forwarder"} and opening & {
        "reporting",
        "delivery",
        "silence",
        "heartbeat",
        "offline",
        "intake",
    }:
        opening.update({"telemetry", "ingestion", "heartbeat"})
    if opening & {"isolation", "containment"} and combined & {
        "endpoint",
        "device",
        "host",
        "network",
        "containment",
    }:
        opening.update({"containment", "response", "remediation", "rollback"})
    if (
        opening & {"image", "copy", "dump"}
        and combined & {"checksum", "custody", "acquisition", "collection"}
        and not combined & {"release", "deployment", "container", "memory"}
    ):
        opening.update({"forensic", "custody", "preservation", "collection"})
    if opening & {"release", "distribution", "publisher"} and combined & {
        "digest",
        "signer",
        "package",
        "artifact",
        "signature",
    }:
        opening.update({"deployment", "pipeline", "dependency", "build"})
    if combined & {"backport", "backported", "patched"} and combined & {
        "build",
        "version",
        "library",
        "component",
        "vendor",
    }:
        opening.update({"vulnerability", "patch", "mitigation", "lifecycle"})
    if opening & {"advisory", "bulletin", "report", "feed"} and opening & {
        "reputation",
        "relay",
        "nameserver",
        "indicator",
        "external",
        "threat",
        "address",
        "domain",
        "expired",
        "stale",
    }:
        opening.update({"reputation", "indicator", "feed"})
    if "isolation" in opening and combined & {"outage", "disruption", "containment", "disconnect"}:
        opening.update({"containment", "response", "action"})
    if "response" in opening and opening & {
        "order",
        "disconnect",
        "disconnected",
        "isolate",
        "rollback",
        "containment",
    }:
        opening.update({"containment", "response", "action"})
    # Changes in what a principal may do belong to access review even
    # when the second observation describes downstream business impact.
    if opening & {"account", "user", "principal", "employee", "member"} and re.search(
        r"\b(?:gained|granted|received|assigned|acquired|lost)\b.{0,30}"
        r"\b(?:ability|permission|right|access|privilege|entitlement|role)s?\b",
        first,
    ):
        opening.update({"privilege", "account", "role"})
    if "process" in opening and opening & {"chain", "tree", "sequence", "parent"}:
        opening.update({"behavioral", "process", "execution"})
    if "collector" in opening and opening & {
        "log",
        "logs",
        "audit",
        "delivery",
        "archive",
        "ingestion",
        "volume",
        "sequence",
        "replay",
    }:
        opening.update({"telemetry", "ingestion", "retention"})
    # Artifact collection and preservation own the evidence handoff,
    # even when image, manifest and storage also match release engineering.
    if (
        "memory" in opening
        and opening & {"image", "dump", "sample", "driver", "executable"}
        and not opening & {"custody", "acquisition", "preservation", "restore"}
    ):
        # Acquiring a program from volatile storage is not service recovery.
        opening.discard("recovery")
        opening.update({"volatile", "memory", "sample", "artifact"})
    if "forensic" in opening and (opening | context) & {
        "custody",
        "signed",
        "preservation",
        "acquisition",
        "digest",
        "courier",
    }:
        opening.update({"custody", "preservation", "integrity"})
    if opening & {"vulnerability", "patch"} and (opening | context) & {
        "edition",
        "version",
        "lifecycle",
        "bulletin",
        "affected",
    }:
        opening.update({"patch", "version", "vulnerability", "lifecycle"})
    if opening & {"restore", "recovery"} and (opening | context) & {
        "baseline",
        "reconciliation",
        "validation",
        "acceptance",
        "verification",
        "integrity",
        "replay",
    }:
        opening.add("acceptance")
        opening.add("verification")

    if (
        opening & {"process", "executable", "library", "binary"}
        and "memory" in combined
        and combined & {"loaded", "mapped", "injected", "malicious", "payload"}
    ):
        opening.update({"malware", "memory", "binary", "executable", "sample"})
    if "vulnerability" in opening and combined & {
        "release",
        "component",
        "version",
        "build",
    }:
        opening.update({"patch", "version", "component", "mitigation", "lifecycle"})

    if (
        "alert" in opening
        and opening & {"critical", "opened", "fired"}
        and "rule" not in opening
    ):
        opening.update({"triage", "severity", "notification"})
    if (
        "rule" in opening
        and opening & {"monitoring", "correlation", "detection"}
        and combined & {"exception", "threshold", "suppressed"}
    ):
        opening.update({"detection", "precision", "tuning", "regression"})
    if (
        opening & {"registry", "repository"}
        and combined & {"package", "plugin", "publisher"}
        and combined & {"update", "release", "delivered"}
    ):
        opening.update({"pipeline", "deployment", "dependency", "build"})
    if (
        combined & {"affected", "impact"}
        and combined & {"asset", "device"}
        and combined & {"unique", "overlap", "distinguish"}
    ):
        opening.update({"boundary", "reach", "affected", "duration"})

    # Distinguish the investigation task from the object named in a log.
    # Cross-source evidence can clarify an ambiguous initial observation.
    whole = " ".join(line.casefold() for _, line in observations)
    if (opening & {"retrospective", "proactive", "hypothesis", "fleet"}
            and combined & {"search", "pattern", "recurring", "repeated", "hunt"}):
        opening.update({"hunt", "hypothesis", "unusual", "behavioral", "process"})
    if (combined & {"containment", "isolation", "quarantine"}
            and combined & {"request", "order", "exercise", "commander", "proposal", "rollback", "dependency"}):
        opening.update({"containment", "isolation", "rollback", "response", "remediation"})
    if (combined & {"restored", "restore", "rebuilt", "failover"}
            and combined & {"rehearsal", "continuity", "drill", "recovery", "baseline"}):
        opening.update({"recovery", "restore", "recurrence", "backup"})
    if opening & {"bulletin", "watchlist", "reputation", "indicator"} and not opening & {"advisory", "patch", "vulnerability"}:
        opening.update({"reputation", "indicator", "intelligence", "campaign"})
    if (combined & {"firmware", "patch", "version"}
            and combined & {"defect", "applicability", "affected", "vulnerable", "vulnerability"}):
        opening.update({"patch", "lifecycle", "mitigation", "vulnerability"})
    if combined & {"rule", "correlation", "detector"} and combined & {"regression", "fixture", "replay", "precision"}:
        opening.update({"detection", "regression", "precision", "rule"})
    if ("memory" in opening and combined & {"region", "module", "binary", "executable"}
            and not combined & {"custody", "handover", "preservation"}):
        opening.update({"malware", "executable", "volatile", "sample"})
    if (re.search(r"\b(?:same|stolen|compromised) (?:session|credential|account|token)\b", whole)
            and re.search(r"\b(?:further|additional|across|elsewhere|another|multiple|other locations?)\b", whole)
            and not combined & {"grant", "entitlement", "factor", "permissioned"}):
        opening.update({"boundary", "reach", "scope", "duration", "incident", "affected"})
    if (re.search(r"\b\d+ (?:\w+ ){0,2}(?:messages|events|records)\b", first)
            and combined & {"interval", "archive", "collector", "gateway", "scheduler"}
            and not combined & {"alert", "malicious", "denied", "transfer"}):
        opening.update({"coverage", "telemetry", "ingestion", "collector"})

    # Decide which question the sources can answer, independent of product names.
    if re.search(r"\b(?:estimating|determine|confirm|measure|assess|requested|calculate)\b.{0,30}\b(?:reach|extent|scope|how many|count of)\b", first):
        opening.update({"boundary", "reach", "duration", "affected", "incident"})
    if ("directory" in opening and combined & {"account", "permission", "employee", "entitlement", "affiliation"}):
        opening.update({"account", "privilege", "authentication", "login", "identity"})
    if ("log" in opening or "event" in opening) and combined & {"collector", "dashboard", "forwarder", "relay", "ingestion"}:
        opening.update({"telemetry", "collector", "ingestion", "coverage"})
    if (combined & {"memory", "dump"} and combined & {"fault", "crash", "instruction"}
            and not combined & {"custody", "chain", "provenance"}):
        opening.update({"memory", "malware", "binary", "volatile", "sample"})
    if combined & {"rule", "detector"} and combined & {"evaluation", "validation", "sample", "condition"}:
        opening.update({"detection", "regression", "precision", "correlation"})
    if ("tenant" in combined and combined & {"policy", "cloud", "hosted", "storage"}):
        opening.update({"cloud", "configuration", "platform", "dependency"})
    if ("isolation" in opening and combined & {"enforcement", "firewall", "block", "containment"}):
        opening.update({"containment", "rollback", "isolation", "response", "remediation"})
    if (opening & {"sampled", "search", "reviewed", "retrospective"}
            and combined & {"recurring", "periodic", "hunt", "unflagged", "pattern"}):
        opening.update({"hunt", "hypothesis", "unusual", "behavioral"})
    if re.search(r"\b(?:low|high|medium)[ -](?:severity|confidence|priority) (?:page|alarm|alert|notice|notification)\b", first):
        opening.update({"triage", "severity", "notification", "alert"})

    # Source labels are useful when terse records omit a full investigation question.
    if re.match(r"^(?:alert|ticket|page|alarm|notification)\s+(?:#?\d+|[a-z]+-\d+)\b", first):
        opening.update({"alert", "notification", "triage", "severity"})
    if (combined & {"module", "binary", "executable", "payload"}
            and combined & {"process", "snapshot", "loaded", "memory", "runtime", "injected"}):
        opening.update({"malware", "sample", "executable", "volatile", "binary"})
    if re.search(r"\b(?:sector|partner|external|industry|regional) (?:exchange|tip|advisory|bulletin|report|warning)\b", first) and not combined & {"defect", "firmware", "patch"}:
        opening.update({"attribution", "reputation", "campaign", "indicator", "intelligence"})
    if ("defect" in combined and combined & {"exposed", "build", "version", "unpatched", "vendor"}):
        opening.update({"vulnerability", "patch", "lifecycle", "mitigation"})
    if (combined & {"deployment", "release", "package"}
            and combined & {"publisher", "signing", "dependency", "registry"}):
        opening.update({"pipeline", "build", "deployment", "dependency"})
    if (combined & {"delegation", "rights", "entitlement", "enrollment", "factor"}
            and combined & {"permission", "account", "granted", "directory", "access", "grant"}):
        opening.update({"authentication", "identity", "privilege", "account"})
    if (combined & {"custodian", "intake", "custody", "handover"}
            and combined & {"timestamp", "digest", "signature", "checksum", "zone", "evidence"}):
        opening.update({"custody", "forensic", "integrity", "preservation"})
    if combined & {"rehearsal", "drill", "exercise"} and combined & {"disaster", "restore", "rebuilt", "backup"}:
        opening.update({"recurrence", "recovery", "restore", "verification"})

    def relevance(role):
        return sum(
            (2 if t in opening else 1) / frequency[t]
            for t in sorted(profiles[role] & (opening | context))
        )

    ranked = sorted(profiles, key=relevance, reverse=True)
    best = ranked[0]
    if (
        relevance(best) >= 2
        and relevance(best) > relevance(proposed) + 1
        and relevance(best) > relevance(ranked[1])
    ):
        return best, proposed
    peer = next(r for r in ranked if r != proposed)
    if not relevance(peer):
        peer = next(r for r in ("telemetry_health", "dfir_evidence") if r != proposed)
    return proposed, peer
