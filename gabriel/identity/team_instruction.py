"""Synthetic teacher examples for local defensive assignment. No case content."""
# Each role receives a dedicated decision boundary and a benign counterexample.
LESSONS = {
    "telemetry_health": (
        "sensor log source ingestion coverage collector heartbeat outage clock delay",
        "Separate a gap in monitoring from silence in a healthy stream. Check approved maintenance scope and replay continuity before declaring loss. A green dashboard alone cannot rule out a gap. Check sampling and filtering before comparing totals. Count differences alone cannot establish deliberate loss. Test whether independent reconciliation after replay accounts for the whole interval.",
    ),
    "alert_triage": (
        "alert suppression grouping repeated alarms exception severity notification",
        "Group mirrored notifications before prioritizing. A maintenance alert matching an authorized change does not prove intrusion.",
    ),
    "incident_scoping": (
        "incident boundary initial access timeline reach affected systems duration",
        "Check clock alignment and session bindings before inferring simultaneous use. Unresolved time order alone is an evidence gap. Similar names alone cannot establish lateral movement.",
    ),
    "threat_intelligence": (
        "external reputation indicator feed domain infrastructure attribution",
        "Verify indicator source and validity. Repeated claims from a single stale report need independent local evidence before escalation. A shared hosting address by itself cannot identify an actor.",
    ),
    "threat_hunting": (
        "process execution task service endpoint unusual behavior network connection transfer archive",
        "Compare observed behaviors with expected administration. An unusual sequence plus failed authorization is more important than an isolated tool name.",
    ),
    "dfir_evidence": (
        "forensic collection custody integrity disk capture timestamp source preservation",
        "Verify origin, collection and preservation. An unverified copy is a lead rather than a second source.",
    ),
    "detection_engineering": (
        "detection rule match regression expected test fixture correlation precision",
        "Check expected against observed outcomes. A simulated missed match is a rule issue, not proof of a live incident.",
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
