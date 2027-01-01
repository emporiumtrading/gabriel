"""Compare reciprocal endpoint observations without treating local session IDs as global."""
from collections import defaultdict
from hashlib import sha256
import re
from uuid import UUID, uuid5

from gabriel.identity import specialist_analysis as rules


def peer(case, row, host, category):
    from gabriel.identity.browser_table_facts import alias

    if "destination_port" not in row:
        return None
    outgoing = "destination_host" in row
    remote = row["destination_host" if outgoing else "source_host"].lower()
    alias(case, "host", remote)
    port = row["destination_port"]
    if (remote == host or category != ("network" if outgoing else "authentication")
            or not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535):
        raise ValueError("Incomplete peer observation")
    key = sha256((case + "|host|" + remote).encode()).hexdigest()
    return dict(remote=str(uuid5(UUID(case), key)), outgoing=outgoing, port=int(port))


def compare(samples, menu=None, *, followups=None, selection=None, covered=None, anchors=None):
    decisions = selected(samples)
    if selection:
        decisions[selection["key"]] = selection["role"], samples[-1]["evidence"], selection.get("resumed", False)
    pairs = defaultdict(lambda: ([], []))
    sessions = defaultdict(list)
    gaps = []
    for sample in samples:
        ref = sample["evidence"]
        if sample.get("peer_gap"):
            gaps.append(ref)
        for event in sample.get("reported_events", ()):
            fields = event["subjects"]
            if "logon_id" not in fields:
                continue
            here = event["entity"]
            observation = (rules.at(event["time"]), sample["tab"], ref, event)
            sessions[here, fields["logon_id"]].append(observation)
            if edge := event.get("peer"):
                left, right = (here, edge["remote"]) if edge["outgoing"] else (edge["remote"], here)
                pairs[left, right, fields["account"], edge["port"]][0 if edge["outgoing"] else 1].append(observation)

    for (left, right, account, port), (sent, received) in sorted(pairs.items()):
        refs = {row[2] for row in sent + received}
        if not sent or not received:
            owner = "identity_access" if sent else "threat_hunting"
            missing = "destination sign-in" if sent else "source network"
            yield dict(state="open", owner=owner, evidence=sorted(refs), steps=[],
                       summary=f"Check the corresponding {missing} records. One endpoint alone cannot establish a link.")
            continue
        reason = None
        timeline = []
        if gaps:
            reason = "A peer record is incomplete. Check the original rows."
            refs.update(gaps)
        elif any(len({r[3]["outcome"] for r in side}) > 1 for side in (sent, received)):
            reason = "Endpoint outcomes disagree. Check whether a later record corrects an earlier report or represents a retry."
        elif len(sent) != 1 or len(received) != 1:
            reason = "Multiple endpoint records fit the same account and service. Check for retries or duplicate collection."
        else:
            start, end = sent[0], received[0]
            if start[1] == end[1]:
                reason = "Both endpoints appear in one tab. Seek a separate source."
            elif any(row[3]["outcome"] != "success" for row in (start, end)):
                reason = "The endpoints do not both report success. Check for a block or retry."
            elif not 0 < (end[0] - start[0]).total_seconds() <= 60:
                reason = "The observations are out of order, simultaneous or more than one minute apart. Check clock alignment."
            else:
                for host, anchor, side in ((left, start, "Source"), (right, end, "Destination")):
                    local = sessions[host, anchor[3]["subjects"]["logon_id"]]
                    if any(row[3]["subjects"].get("account") != account for row in local):
                        reason = "A local session has inconsistent account labels. Verify the session owner."
                        refs.update(r[2] for r in local)
                        break
                    for moment, _, ref, event in local:
                        delta = (moment - anchor[0]).total_seconds()
                        if event is not anchor[3]:
                            if not delta:
                                reason = "Local events overlap the endpoint record. Resolve their order first."
                                refs.add(ref)
                                break
                            if not (-900 <= delta < 0 if side == "Source" else 0 < delta <= 900):
                                continue
                            if event.get("peer") or event["category"] not in {"process", "file"}:
                                continue
                        refs.add(ref)
                        timeline.append(dict(side=side, time=event["time"], category=event["category"],
                                             outcome=event["outcome"], evidence=[ref]))
                timeline.sort(key=lambda row: rules.at(row["time"]))
                if len(set(s["time"] for s in timeline)) < len(timeline):
                    reason = "Local events share a timestamp. Verify their order first."
        if reason:
            yield dict(state="disputed", owner="telemetry_health", steps=[], evidence=sorted(refs), summary=reason)
        else:
            key = review_key(start, end)
            review = {}
            if key in decisions:
                role, decision_ref, resumed = decisions[key]
                matches = []
                comparison = measure(role, (left, right, account, port), start, end, pairs, decision_ref, matches)
                if resumed:
                    comparison["resumed"] = True
                    comparison["summary"] = "Resumed a prior case question using current observations. " + comparison["summary"]
                if window := local_window(key, comparison, matches, sessions):
                    replay_followup(samples, window, comparison, followups, covered)
                review["comparison"] = comparison
            elif menu is not None:
                before = timeline[0]["side"] == "Source" and timeline[0]["category"] != "network"
                after = timeline[-1]["side"] == "Destination" and timeline[-1]["category"] != "authentication"
                context = ("both" if after else "before") if before else ("after" if after else "pair")
                menu.append((key, context))
            if anchors is not None:
                # Case-scoped aliases, event times and both local sessions must
                # match. The new decision still binds fresh evidence IDs.
                from json import dumps
                basis = dumps([start[3], end[3]], sort_keys=True, separators=(",", ":"))
                anchors[key] = sha256(basis.encode()).hexdigest(), review.get("comparison")
            yield dict(state="candidate", owner="incident_scoping", steps=timeline, evidence=sorted(refs), **review,
                       summary="Two tabs report matching source, destination, account label and service port within "
                               "one minute. Check approved automation, account ownership and source independence. "
                               "Each local session applies only to its own host. These observations do not establish "
                               "a shared session or compromise.")


def questions(groups):
    for item in groups:
        if comparison := item.get("comparison"):
            for check in comparison.get("timing", ()):
                if check.get("followup") != "tested":
                    yield dict(check, peer_comparison="timing")
            yield dict(owner=comparison["owner"], state="check_scope", peer_comparison=comparison["status"],
                       summary=comparison["summary"], evidence=comparison["evidence"])
        yield dict(owner=item["owner"], state="check_scope", peer_state=item["state"],
                   summary=item["summary"], evidence=item["evidence"])


def lines(groups):
    for group in groups:
        yield group["summary"], group["evidence"]
        if comparison := group.get("comparison"):
            yield comparison["summary"], comparison["evidence"]
            for row in comparison.get("timing", ()):
                yield row["summary"], row["evidence"]
        for step in group["steps"]:
            yield (f'{step["time"]} · {step["side"]} · {step["category"]} ({step["outcome"]})', step["evidence"])


def request(report, tab):
    """Bind recommendations to the current observations of this tab only."""
    here = {s["evidence"] for s in report["sources"] if s["tab"] == tab}
    for group in report.get("peer_activity", ()):
        if here.intersection(group["evidence"]):
            code = group["state"]
            if code == "open":
                code = "destination" if group["owner"] == "identity_access" else "source"
            return code, tuple(group["evidence"])

def assignment(plan):
    from gabriel.identity.field_review import PEER_CHECKS

    check = PEER_CHECKS.get(plan.get("peer_check"))
    if check and plan.get("lead") in check[1]:
        return f'At capture, Gabriel selected {plan["lead"].replace("_", " ").title()}. {check[0]}'


def missing_roles(report, tab, available):
    """Only return local roles. A page on one lease cannot nominate URLs on another."""
    here = {s["evidence"] for s in report["sources"] if s["tab"] == tab}
    result = []
    for group in report.get("peer_activity", ()):
        if group["state"] != "open" or here.intersection(group["evidence"]):
            continue
        for role in (group["owner"], "threat_hunting", "dfir_evidence"):
            if role in available:
                if role not in result:
                    result.append(role)
                break
    return result


def review_key(start, end):
    # A capture may contain multiple distinct connections. Bind both exact
    # endpoint observations, independently of the order in which tabs arrived.
    from json import dumps

    basis = [[ref, event] for _, _, ref, event in (start, end)]
    return sha256(dumps(basis, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def resume(menu, anchors, pending):
    from gabriel.identity.field_review import PEER_TESTS

    for key, context in menu:
        fingerprint, _ = anchors[key]
        role = pending.get(fingerprint)
        if role in PEER_TESTS:
            return dict(key=key, role=role, context=context, resumed=True)


def choose(menu, ask, cancelled):
    from gabriel.identity.field_review import PEER_TESTS

    if not menu or cancelled():
        return None
    key, context = menu[0]
    role = ask({"peer_comparison": context}, cancelled)
    if type(role) is str and role in PEER_TESTS and not cancelled():
        return dict(key=key, role=role, context=context)


def selected(samples):
    from gabriel.identity.field_review import PEER_TESTS, PEER_CONTEXT

    decisions = {}
    for sample in samples:
        plan = (sample.get("routing") or {}).get("supervision", {})
        item = plan.get("peer_comparison")
        if (type(item) is dict and (set(item) == {"key", "role", "context"}
                or (set(item) == {"key", "role", "context", "resumed"} and item["resumed"] is True))
                and type(item["key"]) is str and re.fullmatch("[0-9a-f]{64}", item["key"])
                and type(item["context"]) is str and item["context"] in PEER_CONTEXT
                and type(item["role"]) is str and item["role"] in PEER_TESTS):
            decisions[item["key"]] = item["role"], sample["evidence"], item.get("resumed", False)
    return decisions


def measure(role, connection, start, end, pairs, decision_ref, matches=None):
    """Execute the chosen comparison locally. Rebuild measurements on every read."""
    from gabriel.identity.field_review import PEER_TESTS

    left, right, account, port = connection
    anchor = end if role == "identity_access" else start
    refs = {start[2], end[2], decision_ref}
    observations = defaultdict(set)
    for (src, dst, user, service), (sent, received) in pairs.items():
        if role == "identity_access":
            match = dst == right and user == account and src != left
            subject, rows = src, received
        elif role == "threat_hunting":
            match = src == left and user == account and dst != right
            subject, rows = dst, sent
        else:
            match = src == left and dst == right and service == port and user != account
            subject, rows = user, sent
        if not match:
            continue
        for when, tab, ref, event in rows:
            if abs((when - anchor[0]).total_seconds()) <= 900:
                if matches is not None and event["outcome"] == "success":
                    matches.append((when, tab, ref, event))
                refs.add(ref)
                observations[subject, service, when, event["subjects"]["logon_id"]].add(event["outcome"])
    conflicts = any(len(outcomes) > 1 for outcomes in observations.values())
    count = len({key[0] for key, outcomes in observations.items() if outcomes == {"success"}})
    if conflicts:
        status, detail = "conflict", "Outcomes disagree. Reconcile the source records before counting successes."
    elif count:
        status = "additional"
        detail = (f"Distinct additional labels with reported success · {count}. "
                  "Check the approved service inventory before expanding incident scope.")
    elif observations:
        status, detail = "unconfirmed", "Related records were present without a reported success. Check for retries."
    else:
        status, detail = "unobserved", "No matching record was visible. Coverage is partial."
    summary = (f"Gabriel selected {role.replace('_', ' ').title()} to check for {PEER_TESTS[role]} "
               f"within 15 minutes of the {'sign-in' if role == 'identity_access' else 'connection'}. "
               + detail + " Routine automation and unexpected access both remain possible.")
    return dict(owner=role, status=status, evidence=sorted(refs), summary=summary,
                distinct=None if conflicts else count)


def local_window(key, comparison, matches, sessions):
    """Construct a blind timing question only for one unambiguous additional observation."""
    from json import dumps

    if comparison["status"] != "additional" or len(matches) != 1:
        return
    moment, _, _, anchor = matches[0]
    subject = anchor["subjects"]
    session = sessions[anchor["entity"], subject["logon_id"]]
    if any(row[3]["subjects"].get("account") != subject["account"] for row in session):
        return
    events = []
    for when, tab, ref, event in session:
        if abs((when - moment).total_seconds()) > 900:
            continue
        if event is not anchor and event["category"] not in ("file", "process"):
            # Another sign-in or connection can change which operation owns the activity.
            return
        events.append((tab, ref, event))
    if len({event["time"] for _, _, event in events}) != len(events):
        return
    categories = sorted({e["category"] for _, _, e in events})
    if len(categories) < 2:
        return
    menu = [[name, [1]] for name in categories]
    anchor_index = categories.index(anchor["category"])
    pairs = [sorted([i, anchor_index]) + [1] for i in range(len(menu)) if i != anchor_index]
    # Bind every local observation, including corrections, independently of capture order.
    basis = [key, comparison["owner"], sorted(dumps([r, e], sort_keys=True) for _, r, e in events)]
    digest = sha256(dumps(basis).encode()).hexdigest()
    return digest, menu, pairs, events


def prior_timing(samples, menu, pairs, events):
    """Reuse only the exact measured session and an eligible pair of categories."""
    from gabriel.identity import browser_timing

    single = len({tab for tab, _, _ in events}) == 1
    # Session events have distinct timestamps. Check full row equality, including
    # the evidence reference, to avoid borrowing a look-alike session's test.
    canonical = sorted(events, key=lambda row: row[2]["time"])
    for stream, labels, rows in browser_timing.streams(samples):
        if labels != menu or sorted(rows, key=lambda row: row[2]["time"]) != canonical:
            continue
        for sample in reversed(samples):
            plan = (sample.get("routing") or {}).get("supervision", {})
            test = plan.get("timing_test")
            if not test or test.get("stream") != stream or test.get("menu") != menu:
                continue
            if test.get("single_tab", False) != single or not any(r == sample["evidence"] for _, r, _ in rows):
                continue
            try:
                browser_timing.allowed(menu, pairs, test.get("plan"))
            except (TypeError, ValueError):
                continue
            return sample["evidence"], test


def design_followup(samples, selection, ask, cancelled, forensic=None):
    from gabriel.identity import browser_timing

    if cancelled():
        return
    pending = []
    for _ in compare(samples, followups=pending, selection=selection):
        pass
    if not pending or cancelled():
        return
    key, menu, pairs, events = pending[0]
    prior = prior_timing(samples, menu, pairs, events)
    plan = prior[1]["plan"] if prior else ask(dict(design=menu, pairs=pairs), cancelled)
    if not plan or cancelled():
        return
    test = dict(key=key, menu=menu, plan=browser_timing.allowed(menu, pairs, plan),
                single_tab=len({tab for tab, _, _ in events}) == 1)
    result = browser_timing.measure(test, events)
    if not result:
        return
    if prior:
        test["prior_ref"] = prior[0]
        if prior[1].get("peer") or not forensic:
            for name in ("revision", "revision_band", "followup", "peer", "second_review"):
                if name in prior[1]:
                    test[name] = prior[1][name]
            return None if cancelled() else test
    if result["result"] == "unsupported" and forensic and not cancelled():
        test["followup"] = "unresolved"
        browser_timing.challenge(test, events, result["band"], forensic, cancelled)
    return None if cancelled() else test


def replay_followup(samples, window, comparison, followups, covered):
    from gabriel.identity import browser_timing

    key, menu, pairs, events = window
    for sample in reversed(samples):
        test = (sample.get("routing") or {}).get("supervision", {}).get("peer_timing")
        if not isinstance(test, dict) or test.get("key") != key or test.get("menu") != menu:
            continue
        if test.get("single_tab") is not (len({tab for tab, _, _ in events}) == 1):
            continue
        try:
            browser_timing.allowed(menu, pairs, test.get("plan"))
            measured = browser_timing.measure(test, events)
            if not measured:
                continue
            results = list(browser_timing.reviewed(test, events, measured))
        except (KeyError, TypeError, ValueError):
            continue
        intro = "Additional activity in the same local session. "
        if "prior_ref" in test:
            prior = prior_timing(samples, menu, pairs, events)
            if not prior or prior[0] != test["prior_ref"] or prior[1]["plan"] != test["plan"]:
                continue
            intro = "Reused the timing test for the additional local session. "
            # Preserve a distinct prior revision even when the original test is reused.
            if covered is not None and (not prior[1].get("revision") or prior[1].get("revision") == test.get("revision")):
                covered.add(prior[0])
        for row in results:
            row["evidence"] = sorted({*comparison["evidence"], *row["evidence"], sample["evidence"]})
            row["summary"] = intro + row["summary"]
        comparison["timing"] = results
        return
    if followups is not None:
        followups.append(window)
