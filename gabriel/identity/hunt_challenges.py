"""Competing explanations for grouped observations. No provider or browser access."""
from collections import defaultdict
import re


def known(value):
    return bool(value.strip()) and value.lower() not in {
        "unknown",
        "redacted",
        "-",
        "null",
        "none",
        "n/a",
    }


def program_key(row):
    if not known(row["device"]) or not known(row["program"]):
        return None
    return row["device"].lower(), row["program"].lower()


def nearby(first, second):
    # Use only observed endpoints. Wide min/max spans imply no activity inside.
    return any(
        0 <= second[b] - first[a] <= 600
        for a in ("starttime", "endtime")
        for b in ("starttime", "endtime")
    )


def analyze(groups, external):
    def rows(stage):
        return groups.get(stage, {}).get("rows", [])

    def cite(stage, row):
        index = next(i for i, item in enumerate(rows(stage), 1) if item is row)
        return f"{groups[stage]['ref']} row {index}"

    def result(role, name, stages, question, finding, challenge, *, links, **metrics):
        return dict(
            role=role,
            name=name,
            evidence=[groups[s]["ref"] for s in stages],
            question=question,
            finding=finding,
            challenge=challenge,
            metrics=metrics,
            links=links,
        )

    signals = [r for r in rows("signals") if program_key(r)]
    leads = [r for r in signals if r["signal"] == "process_review"]
    ordinary = [r for r in signals if r["signal"] == "process"]
    if leads and ordinary:
        names = {program_key(r)[1] for r in leads}
        collisions = names & {program_key(r)[1] for r in ordinary}
        shared = {program_key(r) for r in leads} & {program_key(r) for r in ordinary}
        yield result(
            "detection_engineering",
            "check_process_name_specificity",
            ["signals"],
            "Would a program-name rule also select other process groups?",
            f"{len(collisions)} of {len(names)} reviewed names also appear in process groups without the review flag. {len(shared)} device and program pairs occur in both sets.",
            "Unflagged groups are not labeled benign. Validate any proposed rule against independent examples and a known baseline.",
            links=[
                [cite("signals", lead), cite("signals", other)]
                for lead in leads
                for other in ordinary
                if program_key(lead)[1] == program_key(other)[1]
            ],
            reviewed_names=len(names),
            overlapping_names=len(collisions),
            overlapping_device_programs=len(shared),
        )

    public = [r for r in rows("connections") if external(r["peer"]) and program_key(r)]
    if public:
        devices = defaultdict(set)
        programs = defaultdict(set)
        for row in public:
            devices[row["peer"]].add(program_key(row)[0])
            programs[row["peer"]].add(program_key(row)[1])
        shared = sorted(k for k, v in devices.items() if len(v) > 1)
        multiple = sum(len(v) > 1 for v in programs.values())
        yield result(
            "threat_intelligence",
            "compare_public_peer_prevalence",
            ["connections"],
            "Are the observed public peers specific to one device or program?",
            f"Of {len(devices)} public peers, {len(shared)} appear on multiple devices and {multiple} with multiple program names."
            + (
                " Shared peers include " + ", ".join(shared[:3]) + "." if shared else ""
            ),
            "Common infrastructure and shared services can produce these patterns. Check independent ownership and reputation evidence before treating a peer as malicious.",
            links=[[cite("connections", row)] for row in public],
            public_peers=len(devices),
            multi_device_peers=len(shared),
            multi_program_peers=multiple,
        )

    if leads and public:
        matched = set()
        uncertain = set()
        matches = []
        for lead in leads:
            for connection in public:
                if program_key(lead) != program_key(connection) or not nearby(
                    lead, connection
                ):
                    continue
                direction = connection.get("direction", "").lower()
                if direction in {"true", "yes", "1"}:
                    matched.add(program_key(lead))
                    matches.append(
                        [cite("signals", lead), cite("connections", connection)]
                    )
                elif direction not in {"false", "no", "0"}:
                    uncertain.add(program_key(lead))
        examples = ", ".join(f"{d} / {p}" for d, p in sorted(matched)[:3])
        yield result(
            "alert_triage",
            "compare_process_and_connection_times",
            ["signals", "connections"],
            "Did a flagged program also initiate a public connection on the same device?",
            f"{len(matched)} device and program pairs had an initiated connection within ten minutes of a flagged timestamp. {len(uncertain-matched)} other pairs lack a known direction."
            + (" Matches include " + examples + "." if examples else ""),
            "Compare process identifiers, signer information and maintenance records. Program names and nearby times cannot distinguish an updater from unauthorized activity.",
            links=matches,
            initiated_matches=len(matched),
            direction_unverified=len(uncertain - matched),
        )

    files = [
        r
        for r in rows("resources")
        if r["category"] == "executable_or_script"
        and known(r["device"])
        and len(r["object"]) < 108
        and re.search(
            r"[.](exe|ps1|cmd|bat|vbs|js|dll|lnk|hta|iso)$", r["object"], re.I
        )
    ]
    if files and public:
        candidates = set()
        matches = []
        for file in files:
            name = file["object"].replace(chr(92), "/").rsplit("/", 1)[-1].lower()
            key = (file["device"].lower(), name)
            for connection in public:
                if (
                    program_key(connection) == key
                    and connection.get("direction", "").lower() in {"true", "yes", "1"}
                    and nearby(file, connection)
                ):
                    candidates.add(key)
                    matches.append(
                        [cite("resources", file), cite("connections", connection)]
                    )
        yield result(
            "malware_memory_exploit",
            "compare_file_and_network_program_names",
            ["resources", "connections"],
            "Does a reported executable or script name recur in subsequent network activity?",
            f"{len(candidates)} distinct device and file names matched initiated public connections within ten minutes across {len(files)} resource groups."
            + (
                " Matches include "
                + ", ".join(f"{d} / {n}" for d, n in sorted(candidates)[:3])
                + "."
                if candidates
                else ""
            ),
            "Resource labels may also be registry entries. A basename match cannot establish execution or identify a binary. Obtain path, hash and signature evidence before classifying a file.",
            links=matches,
            file_groups=len(files),
            candidate_matches=len(candidates),
        )

    # A network observation deserves independent scrutiny even if a process
    # did not enter the short list of flagged programs. The two network
    # projections may describe the same events and must never be added.
    resources = [
        r
        for r in rows("resources")
        if program_key(r)
        and r["category"]
        in {
            "archive",
            "user_file",
            "download_path",
            "executable_or_script",
            "autorun_path",
        }
    ]
    edges = rows("edges")
    if resources and public and edges:
        links = []
        pairs = set()
        examples = []
        for connection in public:
            if connection.get("direction", "").lower() not in {"true", "yes", "1"}:
                continue
            port = connection.get("port", "")
            if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                continue
            key = program_key(connection)
            # Require the first observed endpoint of the initiated group.
            # Later events inside its min/max envelope are not implied.
            for edge in edges:
                if (
                    program_key(edge) != key
                    or edge["peer"] != connection["peer"]
                    or edge["port"] != port
                    or edge["starttime"] != connection["starttime"]
                ):
                    continue
                for item in resources:
                    if (
                        program_key(item) != key
                        or item["endtime"] >= connection["starttime"]
                        or connection["starttime"] - item["starttime"] > 600
                    ):
                        continue
                    refs = [
                        cite("resources", item),
                        cite("connections", connection),
                        cite("edges", edge),
                    ]
                    if key not in pairs:
                        examples.append(
                            f"{key[0]} / {key[1]} · {item['category'].replace('_',' ')} before {connection['peer']}:{port} ({', '.join(refs)})."
                        )
                    pairs.add(key)
                    links.append(refs)
                # Repeated edge rows at the same endpoint are not independent support.
                break
        yield result(
            "threat_hunting",
            "compare_resource_and_public_connection",
            ["resources", "connections", "edges"],
            "Did a program appear in resource activity before an initiated public connection?",
            f"{len(pairs)} device and program pairs matched within ten minutes with the same peer, port and start time in both network views. "
            + " ".join(examples[:5]),
            "The network views can share events. An installer or updater can produce this sequence. A shared program name does not establish process identity, file access or transfer.",
            links=links,
            ordered_pairs=len(pairs),
        )

    if timing := network_rhythm(groups):
        yield timing
        if interleaved := interleaved_resources(groups, timing):
            yield interleaved
        if peer_check := compare_rhythm_peers(groups, timing, external):
            yield peer_check
    sequence = sequence_review(groups, external)
    if sequence:
        yield sequence


def assessment(challenges, requests):
    """Grade only directly tested relationships. Never infer compromise from counts."""
    leads = []
    for check in challenges:
        if not check["links"]:
            continue
        if check["name"] == "test_ordered_resource_and_network_groups":
            leads.append("flagged program, resource and network sequence")
        if check["name"] == "check_account_activity_sequence":
            leads.append("ordered activity under shared account and device labels")
        if (
            check["name"] == "compare_outbound_counters"
            and "positive outbound counters for an observed destination" not in leads
        ):
            leads.append("positive outbound counters for an observed destination")
        if check["name"] == "verify_recurring_destination":
            leads.append("matching destination counts at five recurring times")
        if check["name"] == "check_repeated_network_intervals":
            leads.append("regular timing in sampled network activity")
        if check["name"] == "compare_resource_and_public_connection":
            leads.append("resource activity before a public connection")
    if any(
        q.get("answer") and q.get("verification", {}).get("later_classes")
        for q in requests
    ):
        leads.append("account activity after remote login")
    return (
        "Observed leads · " + " · ".join(leads) + ". Compromise unconfirmed."
        if leads
        else "Unconfirmed"
    )


def scope(groups, external):
    """Index leads by observed device, keeping account labels tied to their rows."""
    devices = {}
    for stage, receipt in groups.items():
        for index, row in enumerate(receipt["rows"], 1):
            device = row.get("device", "")
            if not known(device):
                continue
            if stage == "signals" and row["signal"] in {
                "process_review",
                "explicit_auth",
                "audit_clear",
                "account_change",
                "failed_login",
            }:
                kind = row["signal"]
            elif stage == "connections" and external(row["peer"]):
                kind = "public_peer"
            elif stage == "access" and row["access"] in {
                "remote_login",
                "explicit_credentials",
                "share_event",
                "task_event",
                "failure",
            }:
                kind = row["access"]
            elif stage == "resources" and row["category"] in {
                "archive",
                "autorun_path",
                "executable_or_script",
                "download_path",
            }:
                kind = row["category"]
            elif stage == "window" or stage.startswith("follow_"):
                kind = "follow_up"
            else:
                continue
            entry = devices.setdefault(
                device, dict(device=device, observations={}, labels={})
            )
            key = f"{receipt['ref']} row {index}"
            entry["observations"].setdefault(kind, []).append(key)
            label = row.get("actor", "")
            if known(label):
                entry["labels"].setdefault(label, []).append(key)
    return sorted(
        devices.values(),
        key=lambda entry: (-len(entry["observations"]), entry["device"]),
    )


def sequence_review(groups, external):
    """Test one three-stage hypothesis using the same middle row throughout."""
    stages = ("signals", "resources", "connections")
    if not all(stage in groups for stage in stages):
        return None

    def rows(stage):
        for index, row in enumerate(groups[stage]["rows"], 1):
            key = program_key(row)
            if key and all(
                known(part.strip()) and part == part.strip() for part in key
            ):
                yield key, row, f"{groups[stage]['ref']} row {index}"

    leads = defaultdict(list)
    peers = defaultdict(list)
    for key, row, ref in rows("signals"):
        if row["signal"] == "process_review":
            leads[key].append((row, ref))
    if not leads:
        return None
    for key, row, ref in rows("connections"):
        if known(row["peer"]):
            peers[key].append((row, ref))

    ordered, resources, other = {}, set(), set()
    paths = {}
    for key, middle, resource_ref in rows("resources"):
        if middle["category"] not in {
            "archive",
            "user_file",
            "download_path",
            "executable_or_script",
        }:
            continue
        resources.add(key)
        for first, signal_ref in leads.get(key, []):
            for last, network_ref in peers.get(key, []):
                refs = (signal_ref, resource_ref, network_ref)
                # The source rounds starts down and ends up. Do not infer order
                # inside an interval or combine two different resource groups.
                if not (
                    first["endtime"] < middle["starttime"]
                    and middle["endtime"] < last["starttime"]
                    and last["endtime"] - first["starttime"] <= 600
                ):
                    continue
                elif last["direction"].lower() not in {"true", "1", "yes"}:
                    other.add(key)
                else:
                    paths.setdefault((signal_ref, network_ref), list(refs))
                    ordered.setdefault(
                        key, (refs, middle["category"], external(last["peer"]))
                    )

    examples = []
    for (device, program), (refs, category, public) in sorted(ordered.items())[:5]:
        peer = "public peer" if public else "peer of unverified scope"
        examples.append(
            f"{device} / {program} · review flag → {category.replace('_', ' ')} → initiated connection to {peer} ({' → '.join(refs)})."
        )
    direction = other - ordered.keys()
    gaps = []
    for key in sorted(leads.keys() - ordered.keys()):
        reasons = []
        if key not in resources:
            reasons.append("no matching resource group")
        if key not in peers:
            reasons.append("no matching connection with a peer")
        if not reasons:
            reasons.append(
                "initiation unverified"
                if key in direction
                else "timing incompatible or uncertain"
            )
        gaps.append(f"{key[0]} / {key[1]} ({leads[key][0][1]}) · {', '.join(reasons)}.")
    uncertain = (leads.keys() & resources & peers.keys()) - direction - ordered.keys()
    return dict(
        role="incident_scoping",
        name="test_ordered_resource_and_network_groups",
        evidence=[groups[stage]["ref"] for stage in stages],
        question="Does a reviewed program appear in resource activity and then an initiated connection?",
        finding=(
            f"{len(ordered)} of {len(leads)} reviewed device and program pairs have three strictly ordered groups within ten minutes. "
            + " ".join(examples + gaps)
        ).strip(),
        challenge="Installers and synchronization tools can produce the same pattern. Labels do not identify a process instance. Verify clock alignment, process identity and byte or content evidence before inferring transfer.",
        metrics=dict(
            reviewed_pairs=len(leads),
            ordered_pairs=len(ordered),
            missing_resource=len(leads.keys() - resources),
            missing_connection=len(leads.keys() - peers.keys()),
            timing_unresolved=len(uncertain),
            initiation_unverified=len(direction),
        ),
        links=list(paths.values()),
        examples=[list(entry[0]) for _, entry in sorted(ordered.items())[:5]],
    )


# Each side selects a key from a complete comparison. In particular, triage
# must hand over both endpoints of the same pair to the scoping specialist.
LINK_RULES = {
    ("identity_access", "incident_scoping"): (
        "check_competing_login_sources",
        (0,),
        "compare_login_network_observers",
        (0,),
        "Which of these exact login rows have a nearby network observation with the same source address?",
    ),
    ("alert_triage", "incident_scoping"): (
        "compare_process_and_connection_times",
        (0, 1),
        "test_ordered_resource_and_network_groups",
        (0, 2),
        "Did a resource group fall strictly between these same two observations?",
    ),
    ("detection_engineering", "alert_triage"): (
        "check_process_name_specificity",
        (0,),
        "compare_process_and_connection_times",
        (0,),
        "Did a reviewed name also seen in ordinary groups have a nearby initiated public connection on the reviewed device?",
    ),
    ("threat_intelligence", "alert_triage"): (
        "compare_public_peer_prevalence",
        (0,),
        "compare_process_and_connection_times",
        (1,),
        "Which public connection rows also matched a nearby reviewed program?",
    ),
    ("malware_memory_exploit", "threat_intelligence"): (
        "compare_file_and_network_program_names",
        (1,),
        "compare_public_peer_prevalence",
        (0,),
        "Which file-name leads used connection rows included in the peer review?",
    ),
}


def handoffs(roles, transfers, challenges):
    """Keep skill evidence, receipt overlap and exact comparisons distinct."""
    checks = {(check["role"], check["name"]): check for check in challenges}
    timing = checks.get(("detection_engineering", "check_repeated_network_intervals"))
    nested = checks.get(("malware_memory_exploit", "check_interleaved_resources"))
    if timing and nested and nested["links"]:
        yield dict(
            sender=timing["role"],
            recipient=nested["role"],
            status="matching rows",
            question=nested["question"],
            finding=timing["finding"],
            sender_evidence=timing["evidence"],
            recipient_evidence=nested["evidence"],
            recipient_skills=[nested["name"]],
            evidence=list(dict.fromkeys(timing["evidence"] + nested["evidence"])),
            reply=nested["finding"] + " " + nested["challenge"],
            links=nested["links"],
        )
    resources = checks.get(("threat_hunting", "compare_resource_and_public_connection"))
    peers = checks.get(("threat_intelligence", "compare_recurring_peer_groups"))
    if resources and peers and resources["links"] and peers["links"]:
        matches = []
        keys = set()
        for path in peers["links"]:
            edge, connection = path[-2:]
            preceding = [
                r for r, c, e in resources["links"] if (c, e) == (connection, edge)
            ]
            if preceding:
                keys.add((connection, edge))
                matches.append([*preceding, *path])
        yield dict(
            sender="threat_hunting",
            recipient="threat_intelligence",
            status="matching rows" if matches else "no matching rows",
            question="Do resource activity and recurring traffic share both network rows?",
            finding=resources["finding"],
            sender_evidence=resources["evidence"],
            recipient_evidence=peers["evidence"],
            recipient_skills=[peers["name"]],
            evidence=list(dict.fromkeys(resources["evidence"] + peers["evidence"])),
            reply=f"{len(keys)} shared connection and endpoint pairs. "
            + peers["challenge"],
            matched_keys=len(keys),
            links=matches[:5],
        )
    for sender, recipient in transfers.items():
        a, b = roles[sender], roles[recipient]
        if not a["evidence"]:
            continue
        runs = [
            skill
            for skill in [b["skill"], *b["additional_skills"]]
            if skill["executed"] and skill["evidence"]
        ]
        checked = list(dict.fromkeys(ref for run in runs for ref in run["evidence"]))
        item = dict(
            sender=sender,
            recipient=recipient,
            finding=a["finding"],
            sender_evidence=a["evidence"],
            recipient_evidence=checked,
            recipient_skills=[run["name"] for run in runs],
            evidence=list(dict.fromkeys(a["evidence"] + checked)),
            reply=b["challenge"],
            links=[],
        )
        rule = LINK_RULES.get((sender, recipient))
        if rule and (source := checks.get((sender, rule[0]))):
            _, left, name, right, question = rule
            target = checks.get((recipient, name))
            item.update(
                question=question,
                finding=source["finding"],
                sender_evidence=source["evidence"],
                recipient_evidence=target["evidence"] if target else [],
                recipient_skills=[name] if target else [],
                evidence=list(
                    dict.fromkeys(
                        source["evidence"] + (target["evidence"] if target else [])
                    )
                ),
            )
            if not source["links"]:
                item.update(
                    status="no candidate to send",
                    reply="The sending check found no qualifying rows for this question. No comparison of those rows was possible.",
                    recipient_skills=[],
                    recipient_evidence=[],
                    evidence=source["evidence"],
                )
            elif not target:
                item.update(
                    status="missing inputs",
                    reply="The receiving comparison could not run. " + b["challenge"],
                )
            else:
                index = {
                    tuple(path[i] for i in right): path for path in target["links"]
                }
                matches = {}
                for path in source["links"]:
                    key = tuple(path[i] for i in left)
                    if key in index:
                        matches.setdefault(key, list(dict.fromkeys(path + index[key])))
                item.update(
                    status="matching rows" if matches else "no matching rows",
                    links=list(matches.values())[:5],
                    matched_keys=len(matches),
                    reply=f"{len(matches)} distinct matching keys in the returned groups. "
                    + target["challenge"],
                )
        elif not runs:
            item.update(
                status="missing inputs",
                reply="No receiving skill ran. " + b["challenge"],
            )
        elif set(checked).intersection(a["evidence"]):
            item.update(
                status="shared receipt only",
                reply="The reviews share a sample. No row match was established. "
                + b["challenge"],
            )
        else:
            item.update(
                status="separate samples",
                reply="No direct evidence link was established. " + b["challenge"],
            )
        yield item


def network_rhythm(groups):
    """Compare consecutive observed seconds within one device, label and table."""
    from statistics import median

    tested = set()
    eligible = set()
    evidence = []
    examples = {}
    sequences = {}
    for stage, receipt in groups.items():
        if stage != "window" and not stage.startswith("follow_"):
            continue
        series = defaultdict(dict)
        for i, row in enumerate(receipt["rows"], 1):
            if row.get("eventclass") != "network" or not (key := program_key(row)):
                continue
            # Keep non-point rows as breaks. Do not synthesize events inside
            # grouped intervals or combine observations from different windows.
            when = row["starttime"]
            if row["endtime"] != when:
                series[key][when] = None
            else:
                series[key].setdefault(when, f"{receipt['ref']} row {i}")
        for key, points in series.items():
            if len(points) < 5:
                continue
            eligible.add(key)
            ordered = sorted(points)
            for start in range(len(ordered) - 4):
                times = ordered[start : start + 5]
                if any(points[t] is None for t in times):
                    continue
                tested.add(key)
                if receipt["ref"] not in evidence:
                    evidence.append(receipt["ref"])
                gaps = [b - a for a, b in zip(times, times[1:])]
                interval = median(gaps)
                if interval < 10 or max(abs(g - interval) for g in gaps) > min(
                    2, interval * 0.05
                ):
                    continue
                refs = [points[t] for t in times]
                examples.setdefault(key, (refs, interval))
                sequences.setdefault((key, tuple(times)), refs)
    if not tested:
        return None
    lines = []
    for (device, program), (refs, seconds) in list(examples.items())[:5]:
        lines.append(
            f"{device} / {program} · four intervals near {seconds:g}s ({', '.join(refs)})."
        )
    return dict(
        role="detection_engineering",
        name="check_repeated_network_intervals",
        evidence=evidence,
        # Preserve the order of the original first-per-pair decisions for replay.
        links=list(
            {
                tuple(refs): refs
                for refs in (
                    [r for r, _ in examples.values()] + list(sequences.values())
                )
            }.values()
        ),
        metrics=dict(
            tested_pairs=len(tested),
            regular_pairs=len(examples),
            distinct_sequences=len(sequences),
            excluded_pairs=len(eligible - tested),
        ),
        question="Do five consecutive network groups for the same device and program recur at regular intervals?",
        finding=f"{len(examples)} of {len(tested)} tested device and program pairs show regular timing. "
        + " ".join(lines),
        challenge="Scheduled jobs, monitoring and automatic updates can recur regularly. The time windows omit remote addresses and process identifiers. Verify those bindings and a normal baseline before attributing the pattern. Sample limits may hide intervening events.",
    )


def compare_rhythm_peers(groups, timing, external):
    """Test consistency of three projections. Never count them as independent."""
    if not timing["links"] or not all(
        groups.get(k, {}).get("rows") for k in ("edges", "connections")
    ):
        return None
    receipts = {q["ref"]: q for q in groups.values()}
    edges = groups["edges"]
    connections = groups["connections"]
    examples = []
    links = []
    ambiguous = 0
    for path in timing["links"]:
        ref = path[0].split()[0]
        rows = receipts[ref]["rows"]
        sequence = [rows[int(item.split()[-1]) - 1] for item in path]
        key = program_key(sequence[0])
        start = sequence[0]["starttime"]
        end = sequence[-1]["endtime"]
        count = sum(row["count"] for row in sequence)
        contenders = [
            (i, row)
            for i, row in enumerate(edges["rows"], 1)
            if program_key(row) == key
            and row["starttime"] <= end
            and row["endtime"] >= start
        ]
        # An enclosing aggregate or a second contender can obscure origin.
        if len(contenders) > 1:
            ambiguous += 1
            continue
        if not contenders:
            continue
        i, edge = contenders[0]
        if (edge["starttime"], edge["endtime"], edge["count"]) != (start, end, count):
            continue
        if (
            not external(edge["peer"])
            or not re.fullmatch("[1-9][0-9]{0,4}", edge["port"])
            or int(edge["port"]) > 65535
        ):
            continue
        related = [
            (j, row)
            for j, row in enumerate(connections["rows"], 1)
            if program_key(row) == key
            and row["starttime"] <= end
            and row["endtime"] >= start
        ]
        if len(related) > 1:
            ambiguous += 1
            continue
        if not related:
            continue
        j, connection = related[0]
        if (
            connection["peer"] != edge["peer"]
            or connection["port"] != edge["port"]
            or connection["direction"].lower() not in {"true", "yes", "1"}
            or connection["starttime"] != start
            or connection["endtime"] < end
            or connection["count"] < count
        ):
            continue
        # Reject duplicate or unaccounted groups in the comparison interval.
        if (
            sum(
                r["count"]
                for r in rows
                if r["eventclass"] == "network"
                and program_key(r) == key
                and r["starttime"] <= end
                and r["endtime"] >= start
            )
            != count
        ):
            ambiguous += 1
            continue
        refs = [*path, f"{edges['ref']} row {i}", f"{connections['ref']} row {j}"]
        links.append(refs)
        examples.append(
            f"{key[0]} / {key[1]} · {count} events over {end-start}s match the grouped interval and count for {edge['peer']}:{edge['port']}. The initiated connection group starts at the same second ({', '.join(refs)})."
        )
    return dict(
        role="threat_intelligence",
        name="compare_recurring_peer_groups",
        evidence=list(
            dict.fromkeys([*timing["evidence"], edges["ref"], connections["ref"]])
        ),
        question="Does the recurring activity agree with one sampled public destination?",
        finding=f"{len(links)} of {len(timing['links'])} recurring sequences have a consistent public peer candidate. {ambiguous} have overlapping alternatives. "
        + " ".join(examples[:5]),
        challenge="The same events can populate all three tables. Counts and endpoints cannot assign every event to a peer. Confirm event-level destination, process identity, ownership and expected service schedules before classifying traffic.",
        links=links,
        metrics=dict(consistent_peer_candidates=len(links), ambiguous=ambiguous),
    )


def interleaved_resources(groups, timing):
    """Challenge recurring traffic against strictly intervening resource groups."""
    resources = groups.get("resources")
    if not resources or not resources["rows"] or not timing["links"]:
        return
    windows = {q["ref"]: q["rows"] for q in groups.values()}
    links, details = [], []
    evidence = [resources["ref"]]
    seen = set()
    for path in timing["links"]:
        ref = path[0].split()[0]
        sequence = [windows[ref][int(label.split()[-1]) - 1] for label in path]
        if ref not in evidence:
            evidence.append(ref)
        key = program_key(sequence[0])
        for i, row in enumerate(resources["rows"], 1):
            if not key or program_key(row) != key or row["category"] == "routine":
                continue
            for j, (left, right) in enumerate(zip(sequence, sequence[1:])):
                if (
                    not left["endtime"]
                    < row["starttime"]
                    <= row["endtime"]
                    < right["starttime"]
                ):
                    continue
                label = f"{resources['ref']} row {i}"
                if label in seen:
                    continue
                seen.add(label)
                links.append([path[j], label, path[j + 1]])
                kind = (
                    "path containing /run/"
                    if row["category"] == "autorun_path"
                    else row["category"].replace("_", " ")
                )
                details.append(
                    f"{label} ({kind}) between {path[j]} and {path[j+1]}, ending {right['starttime']-row['endtime']}s before group {j+2} of five."
                )
    return dict(
        role="malware_memory_exploit",
        name="check_interleaved_resources",
        evidence=evidence,
        links=links,
        metrics=dict(sequences=len(timing["links"]), intervening_groups=len(links)),
        question="Which resource groups fall strictly between recurring network observations under the same device and program labels?",
        finding=f"{len(links)} intervening resource groups. " + " ".join(details),
        challenge="An updater can write files while polling. A path fragment cannot establish a registry change or persistence. The groups lack a verified process instance, intent and transfer contents.",
    )


def context_sequence(receipts):
    """Test strict order across verified windows without merging unrelated row pairs."""
    from bisect import bisect_left
    from datetime import datetime
    from gabriel.identity.hunt_pivots import actor, valid

    arrivals, actions, departures = defaultdict(dict), defaultdict(dict), {}
    sources = {}
    for receipt in receipts:
        stage = receipt["stage"]
        if stage != "window" and not stage.startswith("follow_"):
            continue
        for index, row in enumerate(receipt["rows"], 1):
            kind = row.get("eventclass")
            if kind not in {"authentication", "file", "share", "task", "network"}:
                continue
            account = actor(row)
            if (
                not account
                or row["endtime"]
                > datetime.fromisoformat(
                    receipt["at"].replace("Z", "+00:00")
                ).timestamp()
            ):
                continue
            key = row["device"].lower(), account
            span = row["starttime"], row["endtime"]
            citation = f"{receipt['ref']} row {index}"
            program = row["program"].lower()
            if kind == "authentication":
                bucket = arrivals[key]
            elif not valid(program):
                continue
            elif kind == "network":
                bucket = departures
            else:
                bucket = actions[(*key, program)]
            # A repeated projection cannot create a second witness.
            bucket.setdefault((key, program, kind, span), citation)
            sources[receipt["ref"]] = None

    if not departures or not actions or not arrivals:
        return None

    def index_by_end(buckets):
        return {
            key: sorted(
                (span[1], span[0], kind, ref)
                for (_, _, kind, span), ref in rows.items()
            )
            for key, rows in buckets.items()
        }

    def preceding(rows, start):
        end = bisect_left(rows, (start,))
        first = bisect_left(rows, (start - 900,))
        return rows[end - 1] if end > first else None, end - first

    arrivals, actions = index_by_end(arrivals), index_by_end(actions)
    links, examples = [], []
    ambiguous = disconnected = 0
    for (key, program, _, span), ref in departures.items():
        action, count = preceding(actions.get((*key, program), ()), span[0])
        if count != 1:
            ambiguous += int(count > 1)
            disconnected += int(not count)
            continue
        login, count = preceding(arrivals.get(key, ()), action[1])
        if count != 1:
            ambiguous += int(count > 1)
            disconnected += int(not count)
            continue
        links.append([login[3], action[3], ref])
        if len(examples) < 5:
            examples.append(
                f"{login[3]} authentication → {action[3]} {action[2]} after {action[1]-login[0]}s"
                f" → {ref} network after {span[0]-action[0]}s."
            )

    return dict(
        name="check_account_activity_sequence",
        role="incident_scoping",
        question="Do ordered authentication, resource or task activity, and network groups share a device and account?",
        evidence=list(sources),
        links=links,
        metrics=dict(
            ordered_paths=len(links), ambiguous=ambiguous, disconnected=disconnected
        ),
        finding=f"{len(links)} candidate paths with a shared program on the final two groups. "
        f"{ambiguous} ambiguous and {disconnected} disconnected network groups. "
        + " ".join(examples),
        challenge="An authentication group may include failures. Scheduled jobs and shared accounts can produce the same order. Verify session IDs, process identity, destination and authorization. These labels establish neither causality nor data transfer.",
    )


def disposition(checks, *, incomplete):
    """Prioritize analyst review, without asserting the contents of traffic."""
    counters = defaultdict(list)
    shared = []
    sequences = []
    context = []
    for check in checks:
        paths = check["links"]
        if check["name"] == "compare_outbound_counters":
            for connection, counter in paths:
                alternatives = check.get("conflicts", {}).get(counter)
                if alternatives:
                    shared.append([connection, *alternatives, counter])
                else:
                    counters[connection].append(counter)
        elif check["name"] == "test_ordered_resource_and_network_groups":
            sequences.extend(paths)
        elif check["name"] == "check_account_activity_sequence":
            context.extend(paths)

    # Receipt overlap is insufficient. The exact connection row must also
    # have passed the outbound counter comparison's endpoint and time checks.
    # Keep distinct hypotheses visible even if one path takes priority.
    # A counter corroborates the connection. It is not a later event.
    joined, unpaired = [], []
    paired = set()
    for path in sequences:
        connection = path[-1]
        if connection in counters:
            paired.add(connection)
            joined.append([*path, counters[connection][0]])
        else:
            unpaired.append(path)
    groups = [
        ("program_with_counter", joined),
        ("account_activity", context),
        ("program_activity", unpaired),
        (
            "connection_counter",
            [[key, values[0]] for key, values in counters.items() if key not in paired],
        ),
    ]
    if shared:
        groups.append(("shared_counter", shared))
    # Reserve one example per family before showing more of the same kind.
    examples = [(name, rows[0]) for name, rows in groups if rows]
    for name, rows in groups:
        examples.extend((name, row) for row in rows[1 : 1 + (5 - len(examples))])
    if joined:
        level = "prompt_review"
        basis = "A flagged program, resource activity and an initiated connection are ordered. The same connection row also has positive outbound counter evidence."
        alternative = "Scheduled synchronization or a managed update may account for this sequence. Counters can include unrelated traffic."
        action = "Verify the change record, destination owner, file access audit and transferred object identity before judging impact."
    elif sequences or context or counters or shared:
        level = "investigate"
        basis = "The cited groups support follow-up. Separate paths may involve unrelated activity."
        alternative = "Shared account and program labels, approved tasks and routine service traffic can overlap."
        action = "Check session identifiers, source clocks, program identity and change approvals for each path separately."
    else:
        level = "insufficient_evidence"
        basis = "No qualifying ordered path or positive outbound comparison in the available sample."
        alternative = "The activity may be absent or the necessary sources and fields may be missing."
        action = (
            "Check the coverage and unanswered questions before drawing a conclusion."
        )
    return dict(
        priority=level,
        basis=basis,
        alternative=alternative,
        next_step=action,
        incomplete=incomplete,
        paths=[row for _, row in examples],
        path_kinds=[name for name, _ in examples],
        path_count=sum(len(rows) for _, rows in groups),
        path_counts={name: len(rows) for name, rows in groups},
        impact="Unconfirmed. These observations do not establish compromise or identify transferred content.",
    )
