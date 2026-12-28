"""Local, explicitly imported aggregate evidence. No browser or provider access."""
from datetime import datetime, timezone
import json
import re
from uuid import uuid5

from gabriel.identity.cases import iso
from gabriel.identity.evidence_store import MAX_BYTES
from gabriel.identity.hunt_render import render_findings
from gabriel.identity.hunt_session import replay, resume_review
from gabriel.identity.service import AccessDenied, _audit, connection, identifier

BOUND = """ FROM gabriel_identity.evidence_objects e
 WHERE e.organization_id=%s AND e.case_id=%s AND EXISTS (
 SELECT 1 FROM gabriel_identity.audit_events a WHERE a.organization_id=e.organization_id
 AND a.target_id=e.id AND a.event='browser.hunt_review_recorded')"""


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def expand(item):
    q = dict(item)
    columns = q.pop("columns")
    rows = q["rows"]
    if (
        type(item) != dict
        or type(columns) != list
        or len(columns) > 24
        or type(rows) != list
        or len(rows) > 50
        or bool(columns) != bool(rows)
        or any(type(k) != str or not re.fullmatch("[a-z_]{1,32}", k) for k in columns)
        or columns != sorted(set(columns))
        or any(type(row) != list or len(row) != len(columns) for row in rows)
    ):
        raise ValueError("Invalid aggregate table")
    return dict(q, rows=[dict(zip(columns, row)) for row in rows])


def validate(raw, case):
    try:
        if not 0 < len(raw.encode()) <= MAX_BYTES:
            raise ValueError
        data = json.loads(raw, object_pairs_hook=unique)
        fields = {"version", "case", "purpose", "run", "receipts"}
        closed = data["version"] == "aggregate-review-v7"
        if closed:
            fields.add("closing")
        discussed = data["version"] == "aggregate-review-v6" or (
            closed and "handoffs" in data
        )
        compared = data["version"] == "aggregate-review-v5" or (
            (discussed or closed) and "comparisons" in data
        )
        if discussed:
            fields.add("handoffs")
            if type(data.get("handoffs")) is not list or not data["handoffs"]:
                raise ValueError
        continued = data["version"] == "aggregate-review-v3" or (
            (compared or discussed or closed) and "inherited" in data
        )
        focused = (
            data["version"] == "aggregate-review-v4" or compared or discussed or closed
        )
        if compared:
            fields.add("comparisons")
        if focused:
            fields.add("priorities")
        if continued:
            fields.add("inherited")
            if "priorities" in data:
                fields.add("priorities")
        if (
            set(data) != fields
            or data["version"]
            not in {
                "aggregate-review-v1",
                "aggregate-review-v2",
                "aggregate-review-v3",
                "aggregate-review-v4",
                "aggregate-review-v5",
                "aggregate-review-v6",
                "aggregate-review-v7",
            }
            or data["case"] != str(case["id"])
            or data["purpose"] != case["purpose"]
            or not re.fullmatch("[a-f0-9]{32}", data["run"])
        ):
            raise ValueError
        receipts = data["receipts"]
        if type(receipts) != list or not receipts:
            raise ValueError
        if continued or focused or data["version"] == "aggregate-review-v2":
            receipts = [expand(q) for q in receipts]
        previous = None
        for q in receipts:
            if (
                type(q["rows"]) != list
                or len(q["rows"]) > 50
                or q["stage"] == "lineage"
                or len(q["query"]) > 3100
                or not re.search(r" g[a-f0-9]{10}\Z", q["query"])
                or not re.fullmatch(
                    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", q["at"]
                )
            ):
                raise ValueError
            at = datetime.fromisoformat(q["at"].replace("Z", "+00:00"))
            if (previous and at < previous) or at > datetime.now(timezone.utc):
                raise ValueError
            previous = at
            for row in q["rows"]:
                if type(row) != dict or any(
                    type(value) not in (str, int) for value in row.values()
                ):
                    raise ValueError
        if continued:
            inherited = data["inherited"]
            if type(inherited) is not int or not 1 <= inherited <= len(receipts):
                raise ValueError
            if "priorities" in data:
                from gabriel.identity.hunt_reasoning import check_priorities

                check_priorities(data["priorities"], inherited)
            report = resume_review(
                receipts,
                ("lineage",),
                priorities=data.get("priorities"),
                inherited=inherited,
                handoffs=data.get("handoffs"),
            ).report()
            report.update(replayed=True, inherited=inherited)
        elif focused:
            from gabriel.identity.hunt_reasoning import check_priorities

            check_priorities(data["priorities"], len(receipts))
            report = replay(
                receipts,
                ("lineage",),
                priorities=data["priorities"],
                handoffs=data.get("handoffs"),
            )
        else:
            report = replay(receipts, ("lineage",))
        if encode(receipts) != encode(report["receipts"]):
            raise ValueError
        if compared:
            from gabriel.identity.hunt_comparison import rebuild, reassess

            results = rebuild(report["receipts"], data["comparisons"])
            if not results or results[0]["checkpoint"] < data["priorities"]["size"]:
                raise ValueError("Unbound comparison")
            report["local_comparisons"] = results
            report["comparison_review"] = reassess(report["receipts"], results)
        if closed:
            from gabriel.identity.hunt_brief import restore

            report["closing_review"] = restore(report, data["closing"])
        body = render_findings(report)
        return data, body, report
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        ArithmeticError,
        RecursionError,
        AssertionError,
        StopIteration,
        OSError,
    ):
        raise AccessDenied("invalid_aggregate_review") from None


def save(service, token, case_id, raw):
    with connection(service._dsn) as conn:
        p = service._human(conn, token, write=True, content=True)
        case = service._case(conn, p, case_id, open_only=True)
    data, _, _ = validate(raw, case)
    ingestion = uuid5(case["id"], "aggregate-review-v1/" + data["run"])
    artifact = service.acquire(
        token,
        case_id,
        ingestion,
        encode(data),
        "Gabriel imported aggregate review / " + data["run"],
        approved=True,
    )
    with connection(service._dsn) as conn:
        p = service._human(conn, token, write=True, content=True)
        row = service._evidence(conn, p, artifact["id"])
        if (
            row["case_id"] != case["id"]
            or service._verify(conn, row) != encode(data).encode()
        ):
            raise AccessDenied("invalid_aggregate_review")
        _audit(conn, "browser.hunt_review_recorded", p, row["id"])
    return str(artifact["id"])


def history(service, token, case_id, record, form):
    with connection(service._dsn) as conn:
        p = service._human(conn, token, content=True)
        case = service._case(conn, p, case_id)
        scope = (p.organization_id, case["id"])
        base = "/cases/" + str(case["id"])
        path = base + "/hunt-reviews"
        body = f'<p><a href="{base}">Return to case</a></p>'
        if not record:
            rows = conn.execute(
                "SELECT e.id,e.observed_at"
                + BOUND
                + " ORDER BY e.observed_at DESC,e.id LIMIT 12",
                scope,
            ).fetchall()
            body += "<h2>Recent imports</h2>"
            if not rows:
                body += "<p>No imported hunts in this case.</p>"
            for row in rows:
                body += f'<p><a href="{path}/{row["id"]}">Review {iso(row["observed_at"])}</a></p>'
            if case["state"] == "open":
                body += (
                    "<h2>Import a saved hunt</h2><p>Case "
                    + str(case["id"])
                    + " · "
                    + case["purpose"].replace("_", " ")
                    + ". Saving adds persistent evidence visible to authorized case users. Tables can include account names, hosts and file paths. Do not paste keys, raw logs or HTML. Import runs locally. In investigation cases with memory enabled, the first approved browser investigation can prioritize roles with missing evidence or unanswered questions. Performance tests exclude prior memory.</p>"
                )
                body += form(
                    path,
                    "Verify and save evidence",
                    '<label>Aggregate review JSON<textarea name="content" required rows="6" maxlength="131072" spellcheck="false" autocomplete="off"></textarea></label><label><input type="checkbox" name="confirm" value="yes" required> I approve storing these tables in this case.</label>',
                )
            return body
        row = conn.execute(
            "SELECT e.*" + BOUND + " AND e.id=%s FOR UPDATE OF e",
            (*scope, identifier(record)),
        ).fetchone()
        if not row:
            raise AccessDenied("aggregate_review_not_found")
        raw = service._verify(conn, row).decode()
        service._custody(conn, p, row, "accessed")
        _audit(conn, "evidence.accessed", p, row["id"])
    _, report, _ = validate(raw, case)
    return (
        body
        + f'<p><a href="{path}">All imported hunts</a> · <a href="{base}/evidence/{row["id"]}">Evidence and custody</a></p><p class="notice">Partial review of imported tables. Gabriel checked search templates and table digests. Source authenticity and completeness are unverified. No live connection.</p>'
        + report
    )


def review_priorities(report):
    # No free text, evidence identifiers, URLs or analyst labels leave the case.
    pending = list(
        dict.fromkeys(
            q["recipient"]
            for q in report.get("proposed", [])
            if q["recipient"] in report["roles"] and q.get("answer") is None
        )
    )
    missing = [
        role
        for role, item in report["roles"].items()
        if not any(
            s["executed"] and s["evidence"]
            for s in [item["skill"], *item["additional_skills"]]
        )
    ]
    return missing, pending


def initial_gaps(service, conn, p, case_id, *, pending=None):
    """Priorities only, and only when no native run is available."""
    case = service._case(conn, p, case_id)
    if case["purpose"] != "investigation":
        return []
    row = conn.execute(
        "SELECT e.*"
        + BOUND
        + " ORDER BY e.observed_at DESC,e.id DESC LIMIT 1 FOR UPDATE OF e",
        (p.organization_id, case["id"]),
    ).fetchone()
    if not row:
        return []
    raw = service._verify(conn, row).decode()
    _, _, report = validate(raw, case)
    service._custody(conn, p, row, "accessed")
    _audit(conn, "evidence.accessed", p, row["id"])
    missing, questions = review_priorities(report)
    if pending is not None:
        pending.extend(questions)
    return missing
