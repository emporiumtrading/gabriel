"""Choose unresolved defensive comparisons from previously accepted tables."""
from datetime import datetime
from gabriel.identity import hunt_pivots as pivots
from gabriel.identity.hunt_challenges import known

MAX_SEARCHES = 12
PREFIX = "follow_"


def options(hunt, token):
    if "window" in hunt.blocked or not hunt.adaptive or not hunt.hypothesis:
        return {}
    groups = {q["stage"]: q for q in hunt.receipts}
    if ("edges" not in groups and not hunt.open_review) or (
        not hunt.open_review and len(hunt.receipts) >= MAX_SEARCHES
    ):
        return {}
    if (
        not hunt.open_review
        and len(hunt.follow_checks) >= 2
        and not any(r["metrics"]["new_matches"] for r in hunt.follow_checks[-2:])
    ):
        return {}
    result = {}
    for proposal in context_candidates(hunt, token):
        if not any(
            d.lower() == proposal["device"].lower() and abs(proposal["at"] - t) <= 900
            for d, t in hunt.windows
        ):
            result.setdefault(proposal["request"]["stage"], proposal)
    if (
        not result
        and hunt.open_review
        and PEER_STAGE not in hunt.blocked
        and "follow_threat_intelligence" not in hunt.blocked
        and "connections" not in hunt.blocked
    ):
        target = next(peer_questions(hunt, token), None)
        if target:
            result[PEER_STAGE] = target
    if target := next(flow_questions(hunt, token), None):
        result[FLOW_STAGE] = target
    return result


def context_candidates(hunt, token):
    """Derive questions independently from permission to issue a new search."""
    groups = {q["stage"]: q for q in hunt.receipts}
    if (
        "window" in hunt.blocked
        or not hunt.hypothesis
        or ("edges" not in groups and not hunt.open_review)
    ):
        return
    prefix = "follow_open_" if hunt.open_review else PREFIX
    used = list(hunt.windows)
    proposals = []

    def propose(stage, index, role, sender, field, priority, question):
        if stage in hunt.blocked:
            return
        receipt = groups[stage]
        row = receipt["rows"][index]
        device, at = row["device"], row["starttime"]
        if (
            not token(device)
            or not token(row[field])
            and field == "program"
            or field == "actor"
            and not pivots.actor(row)
            or at
            > datetime.fromisoformat(receipt["at"].replace("Z", "+00:00")).timestamp()
        ):
            return
        # First revisit devices with unresolved observations, then distinct periods.
        seen = sum(d.lower() == device.lower() for d, _ in used)
        proposals.append(
            (
                (seen, priority, row["count"], at, index),
                role,
                dict(
                    device=device,
                    at=at,
                    anchor=row,
                    field=field,
                    role=role,
                    source=f"{receipt['ref']} row {index+1}",
                    request=dict(
                        sender=sender,
                        recipient=role,
                        stage=prefix + role,
                        skill="compare_context_labels",
                        evidence=[receipt["ref"]],
                        question=f"{receipt['ref']} row {index+1} · " + question,
                        answer=None,
                    ),
                ),
            )
        )

    access = groups.get("access", {}).get("rows", [])
    for first, last in pivots.named_destinations(access):
        propose(
            "access",
            access.index(first),
            "identity_access",
            "incident_scoping",
            "actor",
            0,
            "Does the account label recur on the originating device before explicit credential use?",
        )
        propose(
            "access",
            access.index(last),
            "incident_scoping",
            "identity_access",
            "actor",
            1,
            "Which distinct activities follow the remote login under the same account label?",
        )
    for i, row in enumerate(groups.get("connections", {}).get("rows", [])):
        if pivots.external(row["peer"]) and row["direction"].lower() in {
            "1",
            "true",
            "yes",
        }:
            propose(
                "connections",
                i,
                "threat_hunting",
                "threat_intelligence",
                "program",
                2,
                "Does file or DNS activity by this program precede the initiated public connection?",
            )
    for i, row in enumerate(groups.get("resources", {}).get("rows", [])):
        if row["category"] in {
            "archive",
            "download_path",
            "autorun_path",
            "executable_or_script",
        }:
            propose(
                "resources",
                i,
                "malware_memory_exploit",
                "threat_hunting",
                "program",
                3,
                "Does a later network group carry the same program label as this resource observation?",
            )
    for i, row in enumerate(groups.get("signals", {}).get("rows", [])):
        if row["signal"] == "process_review":
            propose(
                "signals",
                i,
                "alert_triage",
                "detection_engineering",
                "program",
                4,
                "Is there later file or network activity under the reviewed program label?",
            )
        # The inventory/timeline route has no edge table. It can still
        # support independent program comparisons at observed times.
        elif hunt.open_review and "edges" not in groups:
            if row["signal"] in {"process", "process_access", "registry"}:
                propose(
                    "signals",
                    i,
                    "alert_triage",
                    "threat_hunting",
                    "program",
                    5,
                    "Does the observed program label recur in later file or network groups?",
                )
            elif row["signal"] == "file":
                propose(
                    "signals",
                    i,
                    "malware_memory_exploit",
                    "incident_scoping",
                    "program",
                    6,
                    "Does the file activity share its program label with a later network group?",
                )
            elif row["signal"] == "network":
                propose(
                    "signals",
                    i,
                    "threat_hunting",
                    "incident_scoping",
                    "program",
                    7,
                    "Was this network group preceded by file or DNS activity with the same program label?",
                )
    for _, role, proposal in sorted(proposals, key=lambda x: x[0]):
        if not {PREFIX + role, "follow_open_" + role}.intersection(hunt.blocked):
            yield proposal


def compare(proposal, rows, ref, seen):
    role = proposal["role"]
    field = proposal["field"]
    anchor = proposal["anchor"]
    classes = {
        "identity_access": {"file", "network", "dns", "task", "share"},
        "incident_scoping": {"file", "network", "dns", "task", "share"},
        "threat_hunting": {"file", "dns"},
        "malware_memory_exploit": {"network"},
        "alert_triage": {"file", "network"},
    }[role]
    before = role in {"identity_access", "threat_hunting"}
    matching = []
    unknown = different = 0
    for i, row in enumerate(rows, 1):
        if row["eventclass"] not in classes:
            continue
        gap = (
            anchor["starttime"] - row["endtime"]
            if before
            else row["starttime"] - anchor["endtime"]
        )
        if not 0 < gap <= 900:
            continue
        if (field == "actor" and not pivots.actor(row)) or not known(row[field]):
            unknown += 1
        elif row[field].lower() != anchor[field].lower():
            different += 1
        else:
            key = (
                row["device"].lower(),
                field,
                row[field].lower(),
                row["eventclass"],
                row["starttime"],
                row["endtime"],
            )
            if key not in seen:
                matching.append((i, row["eventclass"], gap))
                seen.add(key)
    evidence = [*proposal["request"]["evidence"], ref]
    examples = " ".join(
        f"{ref} row {i} · {kind} {gap}s {'before' if before else 'after'}."
        for i, kind, gap in matching[:5]
    )
    return dict(
        role=role,
        name="compare_context_labels",
        question=proposal["request"]["question"],
        evidence=evidence,
        links=[[proposal["source"], f"{ref} row {i}"] for i, _, _ in matching],
        metrics=dict(
            new_matches=len(matching),
            missing_labels=unknown,
            different_labels=different,
        ),
        finding=f"{proposal['source']} · {len(matching)} new {field} label matches on this device. {unknown} eligible groups lacked a usable label and {different} had another label. "
        + examples,
        challenge="Recurring names can describe separate sessions or processes. Background activity and clock differences remain plausible. A missing match in a capped window cannot exclude activity.",
    )


def reuse_context(hunt, token):
    """Answer other specialists' questions from overlapping verified windows."""
    if not hunt.windows:
        return
    windows = [
        q
        for q in hunt.receipts
        if q["stage"] == "window"
        or (
            q["stage"].startswith(PREFIX) and q["stage"] not in {PEER_STAGE, FLOW_STAGE}
        )
    ]
    by_role = {}
    asked = {r["question"] for r in hunt.follow_requests}
    for proposal in context_candidates(hunt, token):
        request = proposal["request"]
        if request["question"] in asked:
            continue
        seen = set()
        for (device, center), q in zip(hunt.windows, windows, strict=True):
            if (
                device.lower() != proposal["device"].lower()
                or abs(center - proposal["at"]) > 900
                or not q["rows"]
            ):
                continue
            check = compare(proposal, q["rows"], q["ref"], seen)
            role = proposal["role"]
            group = by_role.setdefault(
                role,
                dict(
                    question=request["question"].split(" · ", 1)[1],
                    sources=set(),
                    evidence={},
                    links=[],
                    windows=set(),
                ),
            )
            group["sources"].add(proposal["source"])
            group["evidence"].update(dict.fromkeys(check["evidence"]))
            group["windows"].add(q["ref"])
            group["links"].extend(check["links"])
    for role, group in by_role.items():
        links = group["links"]
        matched = len({pair[0] for pair in links})
        total = len(group["sources"])
        examples = " ".join(f"{a} → {b}." for a, b in links[:5])
        yield dict(
            role=role,
            name="reuse_verified_context",
            question=group["question"],
            evidence=list(group["evidence"]),
            links=links,
            metrics=dict(
                anchors=total,
                matched_anchors=matched,
                reused_windows=len(group["windows"]),
                row_pairs=len(links),
            ),
            finding=f"Existing windows support label and time matches for {matched} of {total} additional leads. "
            + examples,
            challenge="These are comparisons of existing samples, not independent observations. "
            "Windows may cover only part of the relevant interval. Shared labels cannot establish a session or process identity.",
        )


def decision_counts(hunt, token):
    """Only numerical summaries of offered alternatives leave the planner."""
    result = {}
    for stage, option in options(hunt, token).items():
        key = option["field"]
        anchor = option["anchor"]
        neighbors = 0
        for receipt in hunt.receipts:
            if receipt["ref"] in option["request"]["evidence"]:
                continue
            if any(
                r.get("device", "").lower() == option["device"].lower()
                and r.get(key, "").lower() == anchor[key].lower()
                and min(abs(r[k] - option["at"]) for k in ("starttime", "endtime"))
                <= 900
                for r in receipt["rows"]
            ):
                neighbors += 1
        previous = [c for c in hunt.follow_checks if c["role"] == option["role"]]
        result[stage] = [
            neighbors,
            sum(d.lower() == option["device"].lower() for d, t in hunt.windows),
            len(previous),
            sum(c["metrics"]["new_matches"] for c in previous),
        ]
    return result


PEER_STAGE = "follow_open_threat_intelligence"


def peer_questions(hunt, token):
    """Use a cross-checked recurrence lead, without external indicators."""
    from gabriel.identity import hunt_challenges as checks

    receipts = hunt.receipts
    offered = set(hunt.checked_edges)
    grouped = {
        q["stage"] if not q["stage"].startswith(PREFIX) else PREFIX + q["ref"]: q
        for q in receipts
    }
    timing = checks.network_rhythm(grouped)
    if not timing:
        return None
    candidate = checks.compare_rhythm_peers(grouped, timing, pivots.external)
    if not candidate or not candidate["links"]:
        return None
    by_ref = {q["ref"]: q for q in receipts}

    def at(label):
        ref, index = label.split(" row ")
        return by_ref[ref]["rows"][int(index) - 1]

    for path in candidate["links"]:
        # An exact edge row binds one endpoint and one measured interval.
        # Multiple windows can refer to that same underlying observation.
        if path[-2] in offered:
            continue
        sequence = [at(name) for name in path[:-2]]
        edge = at(path[-2])
        if not token(edge["device"]) or not token(edge["program"]):
            continue
        if any(
            at(label)["starttime"]
            > datetime.fromisoformat(
                by_ref[label.split()[0]]["at"].replace("Z", "+00:00")
            ).timestamp()
            for label in path
        ):
            continue
        offered.add(path[-2])
        yield dict(
            anchor=edge,
            device=edge["device"],
            field="program",
            at=edge["starttime"],
            role="threat_intelligence",
            path=path,
            expected={r["starttime"]: r["count"] for r in sequence},
            request=dict(
                stage=PEER_STAGE,
                sender="detection_engineering",
                recipient="threat_intelligence",
                skill="verify_recurring_destination",
                evidence=list(dict.fromkeys(name.split()[0] for name in path)),
                question=f"{path[-2]} · Do the initiated destination counts agree at each of the five recurring seconds?",
                answer=None,
            ),
        )
    return None


def peer_plan(target, marker, program):
    from hashlib import sha256
    import re

    if not re.fullmatch("g[a-f0-9]{10}", marker):
        raise ValueError("invalid marker")
    times = sorted(target["expected"])
    if len(times) != 5 or any(type(t) != int or not 0 < t < 4102444800 for t in times):
        raise ValueError("invalid recurrence")
    edge = target["anchor"]

    def digest(value):
        return sha256(value.lower().encode()).hexdigest()

    scope = digest(edge["device"] + "~" + edge["program"])
    endpoint = digest(edge["peer"] + "~" + edge["port"])
    spl = (
        f"index=* earliest={times[0]} latest={times[-1]+1} | head 50000"
        ' | eval device=coalesce(Computer,ComputerName,host,"unknown")'
        + program
        + " | eval starttime=floor(_time) | where isnotnull(DestinationIp) AND in(starttime,"
        + ",".join(map(str, times))
        + ') AND sha256(lower(device)."~".lower(program))="'
        + scope
        + '"'
        ' | eval hit=if(in(lower(coalesce(Initiated,"unknown")),"true","yes","1") AND sha256(lower(DestinationIp)."~".DestinationPort)="'
        + endpoint
        + '",1,0)'
        " | stats count sum(hit) as matched by device program starttime | eval endtime=starttime"
        " | sort 5 +starttime | table device program starttime endtime matched count"
        " | appendpipe [ stats count as records | where records=0 | eval count=0 ] | rename count as "
        + marker
    )
    return dict(
        stage=PEER_STAGE,
        marker=marker,
        spl=spl,
        columns=["device", "program", "starttime", "endtime", "matched", marker],
        max_rows=5,
        target=target,
        request=target["request"],
    )


def check_peer_rows(target, rows):
    import re

    seen = set()
    for row in rows:
        t = row["starttime"]
        if (
            t not in target["expected"]
            or t in seen
            or t != row["endtime"]
            or any(
                row[name].lower() != target["anchor"][name].lower()
                for name in ("program", "device")
            )
            or not re.fullmatch("0|[1-9][0-9]{0,4}", row["matched"])
            or int(row["matched"]) > row["count"]
        ):
            raise ValueError("unbound recurrence result")
        seen.add(t)
    if sum(r["count"] for r in rows) > 50000:
        raise ValueError("invalid grouped count")


def peer_result(target, rows, ref):
    expected = target["expected"]
    exact = [
        i
        for i, r in enumerate(rows, 1)
        if int(r["matched"]) == r["count"] == expected[r["starttime"]]
    ]
    complete = len(exact) == 5
    path = target["path"]
    return dict(
        role=target["role"],
        name="verify_recurring_destination",
        evidence=[*target["request"]["evidence"], ref],
        question=target["request"]["question"],
        links=[[*path, *[f"{ref} row {i}" for i in exact]]] if complete else [],
        metrics=dict(
            expected_seconds=5,
            returned_seconds=len(rows),
            aligned_seconds=len(exact),
            new_matches=int(complete),
        ),
        finding=f"{len(exact)} of five observed seconds reproduce both the original count and the initiated destination count ({ref}, compared with {', '.join(path)}). "
        + (
            "This supports repeated traffic to the candidate peer."
            if complete
            else "The repeated destination remains unresolved."
        ),
        challenge="Compare expected schedules and destination ownership. Repeated connections alone cannot identify a controller, a transfer or a process instance.",
    )


FLOW_STAGE = "follow_open_dfir_evidence"


def flow_questions(hunt, token):
    """Only pivot when both counter coverage and initiated public traffic exist."""
    if not hunt.open_review or hunt.blocked.intersection(
        {"window", "connections", "inventory", FLOW_STAGE, "follow_dfir_evidence"}
    ):
        return
    groups = {r["stage"]: r for r in hunt.receipts}
    inventory, connections = groups.get("inventory"), groups.get("connections")
    if not inventory or not connections:
        return
    from ipaddress import ip_address

    seen = set(hunt.checked_flows)
    for i, row in enumerate(connections["rows"], 1):
        device = row["device"]
        start, end = row["starttime"], row["endtime"]
        peer = row["peer"]
        if (
            not token(device)
            or not pivots.external(peer)
            or ip_address(peer).is_multicast
            or row["direction"].lower() not in {"true", "yes", "1"}
            or end
            > datetime.fromisoformat(
                connections["at"].replace("Z", "+00:00")
            ).timestamp()
        ):
            continue
        coverage = [
            f"{inventory['ref']} row {j}"
            for j, item in enumerate(inventory["rows"], 1)
            if item.get("outrows", 0) > 0
            and item["device"].lower() == device.lower()
            and item["starttime"] <= end
            and item["endtime"] >= start
        ]
        # The comparison is device and destination scoped. Different programs
        # and ports for the same interval must not trigger duplicate jobs.
        key = (device.lower(), peer.lower(), start, end)
        if not coverage or key in seen:
            continue
        seen.add(key)
        source = f"{connections['ref']} row {i}"
        yield dict(
            anchor=row,
            device=device,
            at=start,
            field="peer",
            role="dfir_evidence",
            source=source,
            competing=[
                (f"{connections['ref']} row {j}", other["starttime"], other["endtime"])
                for j, other in enumerate(connections["rows"], 1)
                if j != i and other != row
                and other["device"].lower() == device.lower()
                and other["peer"].lower() == peer.lower()
                and other["starttime"] <= end and other["endtime"] >= start
            ],
            coverage=coverage,
            key=key,
            request=dict(
                sender="telemetry_health",
                recipient="dfir_evidence",
                stage=FLOW_STAGE,
                skill="compare_outbound_counters",
                evidence=[inventory["ref"], connections["ref"]],
                question=f"{source} · Do positive outbound counters appear for this device and public destination during the connection interval?",
                answer=None,
            ),
        )


def flow_plan(target, marker):
    from hashlib import sha256
    import re

    if not re.fullmatch("g[a-f0-9]{10}", marker):
        raise ValueError("invalid marker")
    device, peer, start, end = target["key"]
    digest = sha256((device + "~" + peer).encode()).hexdigest()
    # No raw host or address in SPL, and no URLs, payloads or exact volumes returned.
    spl = (
        f"index=* earliest={start} latest={end+1} | head 50000"
        ' | eval device=lower(coalesce(Computer,ComputerName,host,"unknown")), remote=coalesce(DestinationIp,dest_ip,dest)'
        ' | eval pairkey=sha256(lower(device)."~".lower(remote))'
        f' | where pairkey="{digest}"'
        ' | eval counter=case(isnotnull(bytes_out),"bytes_out",isnotnull(BytesSent),"BytesSent",isnotnull(sent_bytes),"sent_bytes"), amount=tonumber(coalesce(bytes_out,BytesSent,sent_bytes))'
        " | where amount>0"
        " | stats count max(amount) as peak min(_time) as starttime max(_time) as endtime by device pairkey counter"
        ' | eval starttime=floor(starttime), endtime=floor(endtime), band=case(peak>=1073741824,"GiB+",peak>=1048576,"MiB+",peak>=1024,"KiB+",true(),"<1KiB")'
        " | sort 3 +counter | table device pairkey counter band starttime endtime count"
        " | appendpipe [ stats count as records | where records=0 | eval count=0 ] | rename count as "
        + marker
    )
    return dict(
        stage=FLOW_STAGE,
        marker=marker,
        spl=spl,
        target=target,
        request=target["request"],
        columns=[
            "device",
            "pairkey",
            "counter",
            "band",
            "starttime",
            "endtime",
            marker,
        ],
        pairkey=digest,
        max_rows=3,
    )


def check_flow_rows(plan, rows):
    device, _, start, end = plan["target"]["key"]
    seen = set()
    for row in rows:
        if (
            row["device"].lower() != device
            or row["pairkey"] != plan["pairkey"]
            or not start <= row["starttime"] <= row["endtime"] <= end
            or row["counter"] not in {"bytes_out", "BytesSent", "sent_bytes"}
            or row["counter"] in seen
            or row["band"] not in {"<1KiB", "KiB+", "MiB+", "GiB+"}
        ):
            raise ValueError("unbound counter result")
        seen.add(row["counter"])
    if sum(r["count"] for r in rows) > 50000:
        raise ValueError("invalid counter total")


def flow_result(target, rows, ref):
    # A counter lacks a port and process identity. Another connection
    # covering the same measurement makes attribution ambiguous.
    conflicts = {}
    for i, row in enumerate(rows, 1):
        competing = [
            label for label, start, end in target.get("competing", ())
            if start <= row["endtime"] and end >= row["starttime"]
        ]
        if competing:
            conflicts[f"{ref} row {i}"] = competing
    links = [[target["source"], f"{ref} row {i}"] for i in range(1, len(rows) + 1)]
    details = " ".join(
        f"{ref} row {i} · {r['counter']} · {r['count']} positive records, highest counter band {r['band']}."
        for i, r in enumerate(rows, 1)
    )
    return dict(
        name="compare_outbound_counters",
        role="dfir_evidence",
        conflicts=conflicts,
        evidence=target["request"]["evidence"] + [ref],
        question=target["request"]["question"],
        links=links,
        metrics=dict(
            new_matches=len(rows), positive_records=sum(r["count"] for r in rows)
        ),
        finding=f"{target['source']} · "
        + (
            details
            or "No matching positive counter in this sample. Transfer remains unresolved."
        ),
        challenge=("Other connections overlap the same counter interval. " if conflicts else "")
        + "Counters may be cumulative, duplicated, or routine traffic. Device, destination and time alone cannot identify the program, account, file contents or theft. Missing fields or sample limits can hide activity.",
    )


def sources(offers):
    """Identify the exact offered question by role and immutable anchor row."""
    return {
        target["role"]: target["path"][-2] if stage == PEER_STAGE else target["source"]
        for stage, target in offers.items()
    }


def outcomes(receipts, sources_by_ref, turns):
    """Link requests only to a later completed check of the very same source."""
    completed = {}
    for receipt in receipts:
        role = receipt["stage"].removeprefix("follow_open_")
        ref = receipt["ref"]
        source = sources_by_ref.get(ref, {}).get(role)
        if source:
            completed.setdefault((role, source), []).append(ref)
    results = {}
    for turn in turns:
        size = turn["size"]
        offered = sources_by_ref.get(f"Q{size + 1}", {})
        for role in set(turn["requests"].values()):
            if role not in offered:
                continue
            source = offered[role]
            answer = next(
                (
                    ref
                    for ref in completed.get((role, source), ())
                    if int(ref[1:]) > size
                ),
                None,
            )
            results[size, role] = (source, answer)
    return results


def requesters(receipts, sources_by_ref, turns):
    """Return specialists who asked for the precise check just completed."""
    if not turns or not receipts:
        return set()
    ref = receipts[-1]["ref"]
    role = receipts[-1]["stage"].removeprefix("follow_open_")
    source = sources_by_ref.get(ref, {}).get(role)
    if not source:
        return set()
    previous = next(
        (
            i
            for i in range(len(receipts) - 2, -1, -1)
            if receipts[i]["stage"] == "follow_open_" + role
            and sources_by_ref.get(receipts[i]["ref"], {}).get(role) == source
        ),
        -1,
    )
    return {
        sender
        for turn in turns
        if previous < turn["size"] < len(receipts)
        and sources_by_ref.get(f"Q{turn['size']+1}", {}).get(role) == source
        for sender, request in turn["requests"].items()
        if request == role
    }
