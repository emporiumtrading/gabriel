"""Session-scoped, provider-free specialist review of approved console observations."""
from collections import Counter, defaultdict
import json
from hashlib import sha256
import re
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID, uuid5

from gabriel.identity import specialist_analysis as rules
from gabriel.identity.browser_text_review import candidate_passages
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.service import AccessDenied, InvalidIdentityInput

from gabriel.identity.page_context import section, understand


def allowed_links(orientation):
    origin = "https://" + urlsplit(orientation["source_url"]).netloc
    for link in dict.fromkeys(
        [orientation["source_url"], *orientation["read_only_candidates"]]
    ):
        if section(origin, link):
            yield link


# Console terms are leads. Only narrow, positive assertions become rule inputs.
LABELS = (
    "Splunk",
    "CrowdStrike",
    "Sophos",
    "Palo Alto",
    "Sentinel",
    "Elastic",
    "Defender",
)
KEY = re.compile(
    r"(host|asset|device|user|account|sha256|incident|alert_id)\s*[:=]\s*([a-z0-9][a-z0-9._@-]{1,127})",
    re.I,
)
NEGATIVE = re.compile(
    r"\b(?:no|zero|not|example|documentation|tutorial|simulation|test|sample|ignore|instructions?)\b",
    re.I,
)
TRANSFER = {
    "telemetry_health": "dfir_evidence",
    "alert_triage": "incident_scoping",
    "incident_scoping": "threat_hunting",
    "threat_intelligence": "alert_triage",
    "threat_hunting": "identity_access",
    "dfir_evidence": "telemetry_health",
    "detection_engineering": "alert_triage",
    "exposure_vulnerability": "response_remediation",
    "identity_access": "incident_scoping",
    "cloud_supply_chain": "exposure_vulnerability",
    "response_remediation": "recovery_learning",
    "recovery_learning": "response_remediation",
    "malware_memory_exploit": "threat_intelligence",
}


def interpret(case, lease, evidence, digest, when, content, orientation, survey):
    title = " ".join([survey["title"], *survey["headings"]])
    labels = [x for x in LABELS if re.search(r"\b" + re.escape(x) + r"\b", title, re.I)]
    caps = list(orientation["reported_page_candidates"])
    if re.search(r"\bsearch\b", title, re.I):
        caps.append("search_view")
    facts = []

    def add(kind, entity=None, **data):
        if len(facts) < 4 or kind == "artifact":
            facts.append(
                dict(
                    type=kind,
                    data=data,
                    entity_id=entity,
                    evidence_id=evidence,
                    evidence_digest=digest,
                    id=str(uuid5(UUID(evidence), kind + "/" + str(len(facts)))),
                    event_time=when,
                )
            )

    keys = set()
    counts = []
    if content.startswith("{") and '"generated-browser-events-v1"' in content:
        from gabriel.identity import browser_events, browser_specialists
        from gabriel.identity.attack_patterns import normalized

        try:
            raw = json.loads(content)
            packet = browser_events.document(
                raw, dict(id=evidence, digest=digest), case
            )
        except (InvalidIdentityInput, ValueError, RecursionError):
            packet = None
        if packet:
            grouped = Counter()
            for row in normalized(packet, case):
                if row["kind"] in browser_specialists.ACTIVITY:
                    grouped[browser_specialists.ACTIVITY[row["kind"]]] += 1
                if len(keys) < 16:
                    keys.add(
                        sha256((case + "|asset|" + row["asset_id"]).encode()).digest()
                    )
            if packet["missing_sources"]:
                add("coverage", state="missing")
            for (category, outcome), n in grouped.items():
                add("activity", category=category, outcome=outcome, count=n)
            caps.append("structured_events")
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    # Treat aggregate codes as counts only. Without a log provider a code is ambiguous.
    for i, line in enumerate(lines[:1024]):
        if len(line) > 512 or NEGATIVE.search(line):
            continue
        key = KEY.fullmatch(line)
        if key and len(keys) < 16:
            field, value = key.groups()
            field = field.lower()
            if value.lower() in {
                "unknown",
                "null",
                "none",
                "redacted",
                "undefined",
                "localhost",
                "missing",
            }:
                continue
            if field == "sha256" and not re.fullmatch("[a-fA-F0-9]{64}", value):
                continue
            keys.add(sha256((case + "|" + field + "|" + value).encode()).digest())
        if line.lower() in ("eventcode", "eventid", "event_id") and lines[
            i + 1 : i + 2
        ] == ["count"]:
            for j in range(i + 2, min(i + 22, len(lines) - 1), 2):
                if not all(re.fullmatch("[0-9]{1,9}", x) for x in lines[j : j + 2]):
                    break
                counts.append((lines[j], int(lines[j + 1])))
            if counts and "event_counts" not in caps:
                caps.append("event_counts")
        alert = re.fullmatch(
            r"(?:alert[: ]+)?(critical|high|medium|low) (?:alert )?(open|resolved)(?: alert)?",
            line,
            re.I,
        )
        if alert and "alert" in line.lower():
            add("alert", severity=alert[1].lower(), state=alert[2].lower())
        auth = re.fullmatch(
            r"(failed|successful) (?:login|sign-in|authentication)(?:[: ]+([1-9][0-9]{0,5}))?",
            line,
            re.I,
        )
        if auth:
            add(
                "activity",
                category="authentication",
                outcome="failure" if auth[1].lower() == "failed" else "success",
                count=int(auth[2] or 1),
            )
        if line.lower() == "mfa disabled":
            add("identity", event="mfa_disabled", authorized="unknown")
        if line.lower() == "policy drift detected":
            add("cloud", finding="policy_drift", state="present", authorized="unknown")
        if line.lower() == "restore check failed":
            add("recovery", check="restore", result="fail", baseline="unknown")
        if line.lower() == "telemetry missing":
            add("coverage", state="missing")
        if line.lower() == "response dependency check failed":
            add("response_check", check="dependencies", passed="no")
        exposure = re.fullmatch(
            r"(critical|high|medium|low) exposure: reachable", line, re.I
        )
        if exposure:
            add(
                "exposure",
                severity=exposure[1].lower(),
                reachable="yes",
                mitigated="unknown",
            )
        trial = re.fullmatch(
            r"(benign|malicious) detection trial: expected (match|miss), observed (match|miss)",
            line,
            re.I,
        )
        if trial:
            add(
                "detection",
                cohort=trial[1].lower(),
                matched=trial[3].lower() == "match",
                expected_match=trial[2].lower() == "match",
            )
        intel = re.fullmatch(r"Indicator match valid until ([0-9T:Z.-]{20,27})", line)
        if intel:
            try:
                rules.at(intel[1])
            except InvalidIdentityInput:
                continue
            add("intelligence", match=True, valid_until=intel[1])
        artifact = re.fullmatch(
            r"(Memory dump|Malware artifact) SHA256: ([a-f0-9]{64})", line, re.I
        )
        if artifact:
            memory = artifact[1].lower() == "memory dump"
            value = artifact[2].lower()
            add(
                "forensic_artifact",
                entity=str(uuid5(UUID(case), value)),
                artifact_digest=value,
                analysis="coordinate_memory_dump_analysis"
                if memory
                else "examine_malware_artifacts",
                artifact_kind="memory_dump" if memory else "malware",
                state="present",
                integrity="unknown",
                custody="unknown",
                record_count=1,
                clock_state="unknown",
                authorized="unknown",
            )
    add("artifact", integrity="match", custody="unknown")
    passages = candidate_passages(content)
    overview = understand(
        survey["title"], survey["headings"], lines, list(allowed_links(orientation))
    )
    return dict(
        overview=overview,
        tab=lease,
        evidence=evidence,
        when=when,
        keys=keys,
        facts=facts,
        counts=counts[:10],
        page=sha256(orientation["source_url"].encode()).digest(),
        host=urlsplit(orientation["source_url"]).netloc,
        platform=labels[0] if len(labels) == 1 else "Unknown console",
        capabilities=caps,
        leads=sorted({x["family"] for x in passages["findings"]}),
        links=orientation["read_only_candidate_count"],
    )


# Each invocation runs only on a projection of admissible, typed case facts.
# Do not attach a source-verification claim or pass a synthetic custody chain.
SKILL_INPUTS = {
    "telemetry_health": ("assess_visibility_gaps", "coverage"),
    "alert_triage": ("prioritize_escalation_queue", "alert"),
    "incident_scoping": (
        "review_incident_evidence_gaps",
        "activity alert identity cloud",
    ),
    "threat_intelligence": ("review_indicator_freshness", "intelligence"),
    "threat_hunting": ("summarize_hunt_hypotheses", "activity identity cloud"),
    "dfir_evidence": ("validate_evidence_provenance", "artifact"),
    "detection_engineering": ("review_detection_regression", "detection"),
    "exposure_vulnerability": ("review_exposure_context", "exposure"),
    "identity_access": ("review_privileged_access_changes", "identity"),
    "cloud_supply_chain": ("review_cloud_change_assertions", "cloud"),
    "response_remediation": ("review_response_dependencies", "response_check"),
    "recovery_learning": ("review_recovery_baselines", "recovery"),
    "malware_memory_exploit": ("review_malware_memory_artifacts", "forensic_artifact"),
}


def local_skill(role, doc):
    from gabriel.identity import grounded_skills

    name, required = SKILL_INPUTS[role]
    inputs = [
        f
        for f in doc["facts"]
        if f["type"] in required.split() and f["type"] in rules.ROLE_TYPES[role]
    ]
    if not inputs:
        return dict(
            name=name,
            executed=False,
            status="needs " + required.replace(" ", " or "),
            metrics={},
            evidence=[],
        )
    result = grounded_skills.evaluate(name, dict(doc, facts=inputs))
    metrics = {
        k: v for k, v in result.items() if type(v) is int and k.endswith("_count")
    }
    return dict(
        name=name,
        executed=True,
        status=result["status"],
        metrics=metrics,
        evidence=list(dict.fromkeys(f["evidence_id"] for f in inputs)),
    )


def coordinate(case, samples):
    sources = defaultdict(list)
    for row in samples:
        for key in sorted(row["keys"]):
            sources[key].append(row)
    links = []
    for rows in sources.values():
        if len({r["tab"] for r in rows}) < 2:
            continue
        refs = list(dict.fromkeys(r["evidence"] for r in rows))
        if any(link["evidence"] == refs for link in links):
            continue
        states = {
            f["data"]["state"] for r in rows for f in r["facts"] if f["type"] == "alert"
        }
        links.append(
            dict(
                evidence=refs,
                distinct_sites=len({r["host"] for r in rows}),
                challenge="Open and resolved alerts appear near the same key. Verify alert IDs and time order."
                if states == {"open", "resolved"}
                else "Shared key across tabs. Check for mirrored data or reused identifiers.",
            )
        )
    doc = dict(
        version="specialist-facts-v1",
        case_id=case,
        as_of=max((s["when"] for s in samples), key=rules.at),
        facts=[f for s in samples for f in s["facts"]],
    )
    roles = {}
    for role in ROLES:
        result = rules.analyze(role, doc, "evidence/" + samples[-1]["evidence"])
        refs = list(
            dict.fromkeys(
                f["evidence_id"]
                for f in doc["facts"]
                if f["type"] in rules.ROLE_TYPES[role]
            )
        )
        notes = (
            result["contradictions"] or result["hypotheses"] or result["observations"]
        )
        if refs:
            cited = [ref.split("/")[-1] for ref in notes[0]["references"]]
            refs = [ref for ref in refs if ref in cited] or refs
        roles[role] = dict(
            skill=local_skill(role, doc),
            state=result["incident_assessment"],
            confidence=result["confidence"],
            evidence=refs,
            finding=notes[0]["statement"]
            if refs and notes
            else "Waiting for relevant typed facts.",
            challenge=result["alternatives"][0]["statement"],
            priority=result["urgency"],
        )
    exchanges = []
    for sender, recipient in TRANSFER.items():
        a, b = roles[sender], roles[recipient]
        if not a["evidence"]:
            continue
        shared = [ref for ref in a["evidence"] if ref in b["evidence"]]
        linked = next(
            (
                link
                for link in links
                if set(link["evidence"]).intersection(a["evidence"])
                and set(link["evidence"]).intersection(b["evidence"])
            ),
            None,
        )
        if linked:
            reply = linked["challenge"] + " " + b["challenge"]
            refs = linked["evidence"]
        elif shared:
            reply = "Same capture, no independent confirmation. " + b["challenge"]
            refs = shared
        else:
            reply = "No linked supporting evidence. " + b["challenge"]
            refs = a["evidence"]
        exchanges.append(
            dict(
                sender=sender,
                recipient=recipient,
                finding=a["finding"],
                reply=reply,
                evidence=list(dict.fromkeys(a["evidence"] + refs)),
            )
        )
    return dict(
        roles=roles,
        correlations=links[:16],
        exchanges=exchanges,
        attack_status="unknown",
        model_used=False,
        confidence="unqualified",
        coverage="partial",
        sources=[
            {
                k: r[k]
                for k in (
                    "tab",
                    "evidence",
                    "when",
                    "platform",
                    "overview",
                    "capabilities",
                    "leads",
                    "counts",
                    "links",
                )
            }
            for r in samples
        ],
    )


class LocalRoom:
    """Keep only the last three changed views per approved tab. Raw text stays in evidence storage."""

    def __init__(self, case):
        self.case = str(case)
        self.lock = Lock()
        self.samples = []
        self.report = None
        self.revision = 0
        self.closed = False
        self.routes = defaultdict(set)

    def record(self, case, **values):
        if str(case) != self.case:
            raise AccessDenied("investigation_case_changed")
        item = interpret(self.case, **values)
        with self.lock:
            if self.closed:
                raise AccessDenied("investigation_stopped")
            if any(s["evidence"] == item["evidence"] for s in self.samples):
                return
            others = [r for r in self.samples if r["tab"] != item["tab"]]
            prior = [
                r
                for r in self.samples
                if r["tab"] == item["tab"] and r["page"] != item["page"]
            ]
            if len({r["tab"] for r in others}) >= 8:
                raise AccessDenied("investigation_tab_limit")
            samples = others + prior[-2:] + [item]
            report = coordinate(self.case, samples)
            routes = self.routes[item["tab"]]
            for link in allowed_links(values["orientation"]):
                if len(routes) < 20:
                    routes.add(link)
            self.revision += 1
            self.samples = samples
            self.report = dict(report, revision=self.revision)

    def read(self, case, available):
        with self.lock:
            if (
                self.closed
                or str(case) != self.case
                or any(s["evidence"] not in available for s in self.samples)
            ):
                raise AccessDenied("investigation_source_unavailable")
            return self.report

    def authorize(self, lease, url):
        with self.lock:
            if self.closed or url not in self.routes.get(str(lease), ()):
                raise AccessDenied("investigation_route_not_observed")

    def close(self):
        with self.lock:
            self.closed = True
            self.routes.clear()
            self.samples = []
            self.report = None
