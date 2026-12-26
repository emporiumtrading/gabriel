"""Follow observations through a normalized activity model. No target-specific constants."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address
import re


def external(value):
    try:
        return ip_address(value).is_global
    except ValueError:
        return False


def select_lead(rows, ranks):
    prevalence = Counter(r["program"].lower() for r in rows)
    return max(
        rows,
        key=lambda r: (
            ranks[r["signal"]],
            -prevalence[r["program"].lower()],
            -r["count"],
        ),
    )


def choose_anchor(rows, lead):
    candidates = [
        r
        for r in rows
        if external(r["peer"]) and r["direction"].lower() not in {"false", "0", "no"}
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda x: (x["device"] == lead["device"], x["count"]))


def moment(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )


def summarize(groups):
    facts = []

    def note(stage, r, text):
        facts.append(
            dict(
                ref=groups[stage]["ref"],
                time=r["starttime"],
                device=r["device"],
                description=text,
            )
        )

    connections = groups.get("connections", {}).get("rows", [])
    for r in connections:
        if external(r["peer"]):
            note(
                "connections",
                r,
                f"{r['program']} · {r['peer']}:{r['port']} · {r['count']} network events to {moment(r['endtime'])}. Connection metadata does not establish payload or bytes.",
            )
    lineage = groups.get("lineage", {}).get("rows", [])
    resources = groups.get("resources", {}).get("rows", [])
    logons = groups.get("access", {}).get("rows", [])
    for r in groups.get("edges", {}).get("rows", []):
        if external(r["peer"]):
            note(
                "edges",
                r,
                f"{r['actor']} · {r['program']} · {r['peer']}:{r['port']} ({r['count']}, may overlap connection groups)",
            )
    for r in lineage:
        if r["hint"] != "ordinary" or any(
            r["program"] == c["program"]
            and r["device"] == c["device"]
            and external(c["peer"])
            for c in connections
        ):
            note(
                "lineage",
                r,
                f"{r['actor']} · {r['parent']} → {r['program']} · {r['hint']} · process key {r['pid']}",
            )
    for r in resources:
        if r["category"] != "routine":
            note(
                "resources",
                r,
                f"{r['actor']} · {r['program']} · {r['category']} · {r['object']} ({r['count']})",
            )
    for r in logons:
        if r["access"] != "local":
            note(
                "access",
                r,
                f"{r['actor']} · {r['access']} · source {r['sourcehost']} · target {r['destination']} ({r['count']})",
            )
    for r in groups.get("window", {}).get("rows", []):
        note(
            "window",
            r,
            f"{r['eventclass']} · {r['actor']} · {r['program']} ({r['count']})",
        )
    for stage, receipt in groups.items():
        if stage.startswith("follow_"):
            for index, r in enumerate(receipt["rows"], 1):
                if "pairkey" in r:
                    note(
                        stage,
                        r,
                        f"Row {index} · {r['counter']} · {r['count']} positive counters, peak band {r['band']}.",
                    )
                    continue
                if "matched" in r:
                    note(
                        stage,
                        r,
                        f"Row {index} · {r['program']} · {r['matched']} of {r['count']} events matched the candidate destination and direction.",
                    )
                    continue
                note(
                    stage,
                    r,
                    f"Row {index} · {r['eventclass']} · {r['actor']} · {r['program']} ({r['count']}, may overlap other windows)",
                )
    facts.sort(key=lambda f: f["time"])
    return facts


def role_review(groups, review):
    """Independent checks against the same receipts. A counter-check may reject an inference."""
    get = lambda stage: groups.get(stage, {}).get("rows", [])
    checks = {}

    def say(role, stages, finding, challenge):
        refs = [groups[k]["ref"] for k in stages if get(k)]
        if not refs:
            return
        checks[role] = dict(
            skill=review["roles"][role]["skill"],
            additional_skills=review["roles"][role].get("additional_skills", []),
            evidence=refs,
            finding=finding,
            challenge=challenge,
            state="bounded_rule_review",
            priority="review",
            confidence="unqualified",
        )

    inventory = get("inventory")
    if inventory:
        say(
            "telemetry_health",
            ["inventory"],
            f"{len(inventory)} returned source/device groups. Verify provider coverage and time bounds.",
            "Top groups omit low-volume sources. Missing telemetry can hide activity.",
        )
    lead = get("signals")
    distinct = {r["program"] for r in lead if r["signal"] == "process_review"}
    if distinct:
        say(
            "alert_triage",
            ["signals"],
            f"{len(distinct)} program names with URL, temporary-path or encoding signals.",
            "Installer and management processes often produce these signals. Check independent events.",
        )
    public = [r for r in get("connections") if external(r["peer"])]
    devices = {r["device"] for r in public}
    peers = {r["peer"] for r in public}
    if peers:
        say(
            "threat_intelligence",
            ["connections"],
            "Observed public peer candidates: " + ", ".join(sorted(peers)) + ".",
            "No supplied reputation or ownership evidence. A public IP is not a confirmed malicious indicator.",
        )
        say(
            "incident_scoping",
            ["connections", "access"],
            "External peer activity was observed on "
            + ", ".join(sorted(devices))
            + ". Other devices require independent evidence.",
            "A related account or a connection attempt does not demonstrate successful execution on a second device.",
        )
    auth = get("access")
    if auth:
        say(
            "identity_access",
            ["access"],
            "Observed access classes: "
            + ", ".join(sorted({r["access"] for r in auth}))
            + ".",
            "Explicit credentials, failed logons and share checks must be separated from successful sessions.",
        )
    window = get("window")
    if window:
        networks = [r for r in window if r["eventclass"] == "network"]
        labels = sum(
            r["actor"].strip().lower()
            not in {"unknown", "redacted", "null", "none", "-", ""}
            for r in networks
        )
        signins = sum(r["eventclass"] == "authentication" for r in window)
        prior = checks.get("identity_access", {}).get("finding", "")
        say(
            "identity_access",
            ["access", "window"],
            (prior + " " if prior else "")
            + f"In the follow-up window, {labels} of {len(networks)} network groups contain account labels, alongside {signins} authentication groups.",
            "The window has no shared session identifier. Nearby account labels cannot establish who initiated a connection.",
        )
    lineage = get("lineage")
    if lineage:
        say(
            "malware_memory_exploit",
            ["lineage", "resources"],
            f"{len(lineage)} process groups examined. Review non-routine lineage before classifying executables.",
            "Names do not authenticate binaries. No binary contents, signature verification or memory evidence.",
        )
        say(
            "detection_engineering",
            ["lineage", "signals"],
            "Review rare parent/child combinations alongside execution context.",
            "No labeled baseline or false-positive validation. Do not deploy an automated rule.",
        )
    links = []
    for c in public:
        for r in lineage:
            if (
                r["device"] != c["device"]
                or r["program"].lower() != c["program"].lower()
            ):
                continue
            if not r["starttime"] - 60 <= c["starttime"] <= r["endtime"] + 900:
                continue
            links.append(
                r["device"]
                + " · "
                + r["parent"]
                + " → "
                + r["program"]
                + " · "
                + c["peer"]
            )
    if links:
        say(
            "threat_hunting",
            ["lineage", "connections"],
            "Time and executable overlap: " + "; ".join(dict.fromkeys(links))[:420],
            "Check GUIDs and clock alignment. A name/time match is suggestive, not a unique process binding.",
        )
    matches = {
        (e["device"], e["actor"], e["program"], e["peer"])
        for e in get("edges")
        for c in public
        if e["actor"].lower() not in {"unknown", "redacted", "-", ""}
        and e["program"].lower() not in {"unknown", "redacted", "-", ""}
        and all(e[k] == c[k] for k in ("device", "program", "peer", "port"))
        and max(e["starttime"], c["starttime"]) <= min(e["endtime"], c["endtime"])
    }
    if matches and not links:
        say(
            "threat_hunting",
            ["connections", "edges"],
            "Overlapping device, account, program and public endpoint groups: "
            + "; ".join(" · ".join(m) for m in sorted(matches))[:420],
            "Account labels come from the endpoint groups. Overlap does not prove identity, transfer or intent.",
        )
    if public and not links and not matches:
        # Unknown accounts do not invalidate a network tuple. Never infer the actor.
        for c in public:
            related = [
                e
                for e in get("edges")
                if all(e[k] == c[k] for k in ("device", "program", "peer", "port"))
                and c["program"].lower() not in {"unknown", "redacted", "-", ""}
                and c["starttime"] <= e["starttime"] <= e["endtime"] <= c["endtime"]
            ]
            if related:
                total = sum(e["count"] for e in related)
                say(
                    "threat_hunting",
                    ["connections", "edges"],
                    f"{c['device']} · {c['program']} · {c['peer']}:{c['port']} · {len(related)} endpoint groups account for {total} events against {c['count']} in the connection summary. Actor unresolved.",
                    "The two projections may describe the same records. Do not add counts or infer transfer from network events.",
                )
                break
    if public and lineage:
        say(
            "response_remediation",
            ["connections", "lineage"],
            "Preserve session, process and connection evidence for analyst validation. No response action performed.",
            "Validate system ownership and service dependencies before containment.",
        )
    sequence = compare_access_sequences(groups)
    if sequence:
        skill, detail = sequence
        identity = checks["identity_access"]
        identity["additional_skills"] = [*identity["additional_skills"], skill]
        identity["finding"] += " " + detail
        identity[
            "challenge"
        ] += " Check domain, session identifiers and clock alignment. Labels and grouped timestamps cannot prove movement or authorization."
    review["roles"].update(checks)
    return checks


def valid(value):
    return re.fullmatch(r"[a-zA-Z0-9_.@\\$-]{1,80}", value) and value.lower() not in {
        "-",
        "unknown",
        "redacted",
        "none",
        "null",
        "anonymous",
        "system",
    }


def actor(row):
    return (
        row["actor"].lower() if valid(row["actor"]) and valid(row["device"]) else None
    )


def follows(first, second):
    return 0 < second["starttime"] - first["endtime"] <= 900


def named_destinations(rows):
    """Keep account labels local. Require a device match independent of the clock."""
    candidates = []
    for origin in rows:
        if origin["access"] != "explicit_credentials" or not actor(origin):
            continue
        for arrival in rows:
            if (
                arrival["access"] == "remote_login"
                and actor(origin) == actor(arrival)
                and origin["device"].lower() != arrival["device"].lower()
                and origin.get("destination", "").lower() == arrival["device"].lower()
                and follows(origin, arrival)
            ):
                candidates.append((origin, arrival))
    return sorted(
        candidates,
        key=lambda pair: (
            pair[1]["starttime"] - pair[0]["endtime"],
            pair[1]["starttime"],
            pair[1]["device"],
            pair[0]["device"],
        ),
    )


def arrival_context(rows):
    """Preserve clock ties as competing explanations, never ordered steps."""
    credentials = [
        r for r in rows if r["access"] == "explicit_credentials" and actor(r)
    ]
    shares = [r for r in rows if r["access"] == "share_event" and actor(r)]
    for login in rows:
        if login["access"] != "remote_login" or not actor(login):
            continue
        at = login["starttime"]
        target = login["device"].lower()
        origins = [
            r
            for r in credentials
            if actor(r) == actor(login)
            and r["device"].lower() != target
            and r.get("destination", "").lower() == target
            and 0 <= at - r["endtime"] <= 900
        ]
        related = [
            r
            for r in shares
            if actor(r) == actor(login)
            and r["device"].lower() == target
            and 0 <= r["starttime"] - at <= 900
        ]
        if origins:
            yield login, origins, related


def login_observers(groups):
    """Compare reported endpoints, never treat an observer as an address owner."""
    access, edges = groups.get("access"), groups.get("edges")
    if not access or not edges or not edges["rows"]:
        return None

    def address(value):
        try:
            ip = ip_address(value)
        except ValueError:
            return None
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            ip.is_loopback
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_link_local
            or getattr(ip, "scope_id", None)
        ):
            return None
        return ip

    contexts = list(arrival_context(access["rows"]))
    if not contexts:
        return None
    refs = {id(r): f"{access['ref']} row {i}" for i, r in enumerate(access["rows"], 1)}
    links, examples = [], []
    comparable = repeated = 0
    for login, origins, _ in contexts:
        source = address(login["sourcehost"])
        if not source:
            continue
        comparable += 1
        at = login["starttime"]
        observations = defaultdict(list)
        for i, edge in enumerate(edges["rows"], 1):
            if not valid(edge["device"]) or address(edge["sourcehost"]) != source:
                continue
            peer = address(edge["peer"])
            if (
                not peer
                or peer == source
                or not re.fullmatch("[0-9]{1,5}", edge["port"])
                or not 1 <= int(edge["port"]) <= 65535
            ):
                continue
            # No interpolation within a long group. Compare observed boundaries only.
            for moment in {edge["starttime"], edge["endtime"]}:
                if abs(moment - at) <= 120:
                    observations[peer, int(edge["port"]), moment].append(
                        (edge["device"].lower(), f"{edges['ref']} row {i}")
                    )
        if not observations:
            continue
        target = login["device"].lower()
        candidates = {r["device"].lower() for r in origins}

        def rank(key):
            devices = {d for d, _ in observations[key]}
            return (
                not (target in devices and len(devices) > 1),
                target not in devices,
                abs(key[2] - at),
                key[2],
                str(key[0]),
                key[1],
            )

        best = min(observations, key=rank)
        devices = {d for d, _ in observations[best]}
        repeated += target in devices and len(devices) > 1
        path = [refs[id(login)], *[ref for _, ref in observations[best]]]
        links.append(path)
        examples.append(
            f"{path[0]} · {len(devices)} devices reported the same network tuple at a boundary {best[2]-at:+d} s from login. Destination observed it: {'yes' if target in devices else 'no'}. Credential-origin observers: {len(candidates & devices)}. Other observers: {len(devices - candidates - {target})}. "
            + ", ".join(path[1:6])
            + "."
        )
    return dict(
        role="incident_scoping",
        name="compare_login_network_observers",
        evidence=[access["ref"], edges["ref"]],
        links=links,
        question="Do network records near the login report its source address on the destination and another device?",
        finding=f"{len(links)} of {comparable} address-bearing login groups have nearby source matches. {repeated} have a common tuple and timestamp on the destination and another observer. "
        + " ".join(examples[:5]),
        challenge="A source address can be shared or translated. Observers may record incoming traffic. Verify direction, clock alignment and session identifiers before assigning origin or linking a login to a connection.",
        metrics=dict(
            named_logins=len(contexts),
            comparable_logins=comparable,
            nearby_sources=len(links),
            multiple_observers=repeated,
        ),
    )


def access_challenge(group):
    rows = group["rows"]
    contexts = list(arrival_context(rows))
    if not contexts:
        return None
    refs = {id(r): f"{group['ref']} row {i}" for i, r in enumerate(rows, 1)}
    ties = ambiguous = share_matches = 0
    examples = []
    links = []
    for login, origins, shares in contexts:
        at = login["starttime"]
        simultaneous = [r for r in origins if r["endtime"] == at]
        candidates = {r["device"].lower() for r in origins}
        ties += bool(simultaneous)
        ambiguous += len(candidates) > 1
        share_matches += bool(shares)
        if origins:
            links.append([refs[id(r)] for r in [login, *origins, *shares]])
            examples.append(
                f"{login['device']} ({refs[id(login)]}) · {len(candidates)} possible source devices, "
                f"{len(simultaneous)} credential groups ending at login time and {len(shares)} nearby share groups. "
                + "Related rows: "
                + ", ".join(links[-1][1:])
                + "."
            )
    return dict(
        role="identity_access",
        name="check_competing_login_sources",
        evidence=[group["ref"]],
        links=links,
        metrics=dict(
            named_logins=len(contexts),
            tied_logins=ties,
            ambiguous_logins=ambiguous,
            share_matches=share_matches,
        ),
        question="Could the same account label point to more than one source device?",
        finding=f"{ambiguous} of {len(contexts)} matched login groups have competing sources. "
        + " ".join(examples[:5]),
        challenge="A shared label is not a session. Equal timestamps cannot establish order. A share event does not prove that a file was read.",
    )


def challenge_arrival(pair, rows):
    origin, arrival = pair
    when = arrival["starttime"]
    labeled = [
        r
        for r in rows
        if r["device"] == arrival["device"]
        and actor(arrival)
        and actor(r) == actor(arrival)
    ]
    # Authentication in both projections can be the very same event.
    repeats = sum(
        r["eventclass"] == "authentication" and abs(r["starttime"] - when) <= 1
        for r in labeled
    )
    later = [
        r
        for r in labeled
        if r["eventclass"] != "authentication"
        and arrival["endtime"] < r["starttime"] <= when + 900
    ]
    kinds = sorted({r["eventclass"] for r in later})
    # Keep simultaneous events visible without inferring a direction or
    # treating the second projection of a share event as another access.
    simultaneous = [
        dict(row=index, kind=row["eventclass"], count=row["count"])
        for index, row in enumerate(rows, 1)
        if row in labeled
        and row["eventclass"] != "authentication"
        and row["starttime"] == when == row["endtime"]
    ]
    return dict(
        simultaneous=simultaneous,
        repeated_authentication_groups=repeats,
        later_matching_groups=len(later),
        later_classes=kinds,
        missing_labels=sum(not actor(r) for r in rows),
        absent_labels=sum(r["actor"].lower() == "unknown" for r in rows),
        excluded_labels=sum(
            not actor(r) and r["actor"].lower() != "unknown" for r in rows
        ),
        tied=origin["endtime"] == when,
        origin=origin["device"],
        destination=arrival["device"],
        explicit_time=origin["endtime"],
        login_time=when,
    )


def compare_access_sequences(groups):
    """Compare observed endpoints only, never fill in gaps in a grouped time span."""
    access = groups.get("access", {}).get("rows", [])
    window = groups.get("window", {}).get("rows", [])
    events = {
        "failure",
        "remote_login",
        "explicit_credentials",
        "share_event",
        "task_event",
    }
    rows = [r for r in access if r["access"] in events]
    nearby = [r for r in window if r["eventclass"] == "authentication"]
    if not rows and not nearby:
        return None

    def endpoints(row):
        return (row["starttime"], row["endtime"])

    labeled = [r for r in rows if actor(r)]
    logins = [r for r in labeled if r["access"] == "remote_login"]
    matched = set()
    counts = Counter()
    for login in logins:
        for other in labeled:
            if actor(login) != actor(other):
                continue
            same = login["device"].lower() == other["device"].lower()
            kind = other["access"]
            if (
                same
                and kind == "failure"
                and follows(other, login)
                and valid(login["sourcehost"])
                and login["sourcehost"] == other["sourcehost"]
            ):
                counts["failure_then_login"] += 1
            elif (
                same and kind in {"share_event", "task_event"} and follows(login, other)
            ):
                counts["login_then_share_or_task"] += 1
            elif not same and kind == "explicit_credentials" and follows(other, login):
                counts["cross_device_label"] += 1
                matched.add((other["device"], login["device"]))
    overlaps = {
        actor(w)
        for w in nearby
        for r in labeled
        if actor(w) == actor(r)
        and w["device"].lower() == r["device"].lower()
        and any(abs(a - b) <= 60 for a in endpoints(w) for b in endpoints(r))
    }
    metrics = dict(
        remote_login_groups=len(logins),
        missing_labels=sum(not actor(r) for r in rows + nearby),
        failure_then_login=counts["failure_then_login"],
        login_then_share_or_task=counts["login_then_share_or_task"],
        cross_device_label=counts["cross_device_label"],
        named_destination_pairs=len(named_destinations(rows)),
        nearby_label_count=len(overlaps),
    )
    refs = [
        groups[k]["ref"] for k, data in (("access", rows), ("window", nearby)) if data
    ]
    finding = (
        f"Within 15 minutes by reported time, {metrics['failure_then_login']} failure/login pairs from matching sources, "
        f"{metrics['login_then_share_or_task']} remote login/share or task pairs and "
        f"{metrics['cross_device_label']} explicit credential/remote login pairs on different devices shared an account label."
    )
    if matched:
        finding += f" The explicit destination matched the remote login device in {metrics['named_destination_pairs']} pairs."
        finding += (
            " Candidate device pairs: "
            + ", ".join(a + " → " + b for a, b in sorted(matched)[:4])
            + "."
        )
    if nearby and rows:
        finding += f" {len(overlaps)} labels also matched the same device within 60 seconds of a follow-up authentication timestamp."
    return (
        dict(
            name="compare_access_sequences",
            executed=True,
            status="candidate_pairs_only",
            evidence=refs,
            metrics=metrics,
        ),
        finding,
    )


def field_coverage(group):
    if not group or not group["rows"] or "outrows" not in group["rows"][0]:
        return None
    rows = group["rows"]
    names = {
        "mailrows": "message and recipient fields",
        "webrows": "web request fields",
        "zonerows": "download zone markers",
        "auditrows": "object or share audit fields",
        "outrows": "positive outbound byte counters with destinations",
    }
    metrics = {key: sum(row[key] for row in rows) for key in names}
    links = [
        [f"{group['ref']} row {index}"]
        for index, row in enumerate(rows, 1)
        if any(row[k] for k in names)
    ]
    present = [
        f"{text} ({metrics[key]} records)"
        for key, text in names.items()
        if metrics[key]
    ]
    missing = [text for key, text in names.items() if not metrics[key]]
    finding = f"Reviewed {sum(row['count'] for row in rows)} records across {len(rows)} device and source groups."
    if present:
        finding += " Observed " + ", ".join(present) + "."
    if missing:
        finding += " No recognized " + ", ".join(missing) + " in the returned sample."
    if len(rows) == 50:
        finding += " Group limit reached."
    return dict(
        role="telemetry_health",
        name="check_evidence_field_coverage",
        evidence=[group["ref"]],
        question="Which records can help test delivery, object access or outbound transfer?",
        metrics=metrics,
        links=links,
        finding=finding,
        challenge="Field names and coverage vary by source. Counts can overlap. Markers cannot establish origin, and byte counters cannot establish which content was sent.",
    )


def arrival_resources(groups):
    """Test alternative label explanations for resource activity after a login."""
    access, resources = groups.get("access"), groups.get("resources")
    if not access or not resources or not resources["rows"]:
        return None
    rows = access["rows"]
    labels = Counter()
    examples, links = [], []
    referenced = set()
    origins = defaultdict(list)
    for origin, login in named_destinations(rows):
        origins[id(login)].append(origin)
    if not origins:
        return None
    for i, login in enumerate(rows, 1):
        if id(login) not in origins:
            continue
        ref = f"{access['ref']} row {i}"
        for j, resource in enumerate(resources["rows"], 1):
            if (
                resource["device"].lower() != login["device"].lower()
                or not follows(login, resource)
                or resource["endtime"] > login["endtime"] + 900
            ):
                continue
            label = actor(resource)
            relation = (
                "unavailable"
                if not label
                else "same"
                if label == actor(login)
                else "different"
            )
            labels[relation] += 1
            item = f"{resources['ref']} row {j}"
            referenced.add(item)
            links.append([ref, item])
            if len(examples) < 5:
                seconds = resource["starttime"] - login["endtime"]
                examples.append(
                    f"{ref} → {item} · {resource['category']} after {seconds}s · account label {relation}."
                )
    return dict(
        role="incident_scoping",
        name="challenge_login_resource_attribution",
        question="Do later resource groups on the destination carry the login account label?",
        evidence=[access["ref"], resources["ref"]],
        links=links,
        finding=f"{len(referenced)} distinct resource groups within 15 minutes. Across {len(links)} comparisons, {labels['same']} labels matched, {labels['different']} differed and {labels['unavailable']} were unavailable. "
        + " ".join(examples),
        challenge="Background services and other users may generate activity on this device. Even matching labels do not bind a session. A DNS query does not establish a connection or transfer.",
        metrics=dict(
            resource_groups=len(referenced),
            comparisons=len(links),
            same_label=labels["same"],
            different_label=labels["different"],
            unavailable_label=labels["unavailable"],
        ),
    )
