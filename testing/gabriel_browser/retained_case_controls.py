"""Check the case room's retained-evidence path with generated, typed records."""
from hashlib import sha256
import os
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from gabriel.identity.investigation_report import live_returns
from gabriel.identity.device_review import QUESTIONS, referrals
from gabriel.identity.local_investigation import LocalRoom, coordinate, interpret, retained_returns


def check():
    case, host, other, alert = [str(uuid4()) for _ in range(4)]

    def sample(tab, page, body):
        return interpret(case, tab, str(uuid4()), sha256(body.encode()).hexdigest(),
                         "2026-11-08T12:00:00Z", body,
                         dict(source_url=f"https://desk-{tab}.invalid/{page}", reported_page_candidates=[],
                              read_only_candidates=[], read_only_candidate_count=0), dict(title="Test", headings=[]))

    def alarm(state, identifier=alert):
        return f"\t\tHost\tAlert ID\tSeverity\tState\n\t{host}\t{identifier}\tHigh\t{state}"

    def asset(node):
        return f"\t\tHost\tSeverity\tReachable\tMitigated\n\t{node}\tHigh\tYes\tNo"

    source = sample("1", "alerts", alarm("Open"))
    role = "alert_triage"

    def verify(body, index, match, withdraw=None):
        candidate = sample("0", "assets" if index == 0 else "incidents", body)
        samples = [candidate, source]
        report = coordinate(case, samples)
        question, = referrals({role: dict(step=QUESTIONS[role][index], evidence=[source["evidence"]])})
        if withdraw:
            row = report["roles"][withdraw]
            for run in [row["skill"], *row["additional_skills"]]:
                run["executed"] = False
        results = list(retained_returns(case, samples, report, [question]))
        assert bool(results) == match, (index, match, withdraw, len(results))
        if match:
            (result, anchor), = results
            assert result["retained"] and result["returned"] == candidate["evidence"]
            assert result["checks"] and result["return_review"]["state"] == "additional"
            assert anchor and result["evidence"] == [source["evidence"]]

    verify(asset(host), 0, True)
    verify(asset(other), 0, False)
    verify(asset(host) + "\n" + asset(other).split("\n")[1], 0, False)
    verify(asset(host), 0, False, "exposure_vulnerability")
    verify(asset(host), 0, False, role)
    verify(alarm("Resolved"), 3, True)
    verify(alarm("Open"), 3, False)
    verify(alarm("Resolved", str(uuid4())), 3, False)
    # Simulate a delayed local review after both pages have already arrived.
    with TemporaryDirectory() as directory, patch.dict(os.environ, {"GABRIEL_DEVICE_QUEUE": directory}):
        room = LocalRoom(case)
        def capture(tab, path, body):
            url = f"https://desk-{tab}.invalid/{path}"
            ref = str(uuid4())
            room.record(case, lease=tab, evidence=ref, content=body,
                        digest=sha256(body.encode()).hexdigest(), when="2026-11-08T12:00:00Z",
                        orientation=dict(source_url=url, reported_page_candidates=[],
                                         read_only_candidates=[], read_only_candidate_count=0),
                        survey=dict(title="Test", headings=[]))
            return ref

        try:
            target = capture("0", "assets", asset(host))
            origin = capture("1", "alerts", alarm("Open"))
            path = room.reviews.pending[role][0]
            path.with_suffix(".advice").write_text("0")
            room.pending_routes("1")
            row, = room.followups.values()
            assert row["retained"] and row["returned"] == target and row["evidence"] == [origin]
            assert row["recipient"] == "exposure_vulnerability"
            pending, = room.challenges.pending.values()
            room.pending_routes("1")
            assert list(room.challenges.pending.values()) == [pending]
            pending[0].with_suffix(".advice").write_text("0")
            assert len(room.read(case, {origin, target})["device_reviews"]["challenges"]) == 1
            replacement = capture("0", "assets", asset(other))
            snapshot = room.read(case, {origin, replacement})["device_reviews"]
            assert not snapshot["challenges"] and not snapshot["followups"]
            assert not room.challenges.support and not room.challenges.pending
        finally:
            room.close()
    # Replay the redacted session ledger without rerunning inference.
    trials = json.loads((Path(__file__).parent / "exams/local-room/retained-results.json").read_text())
    count = 0
    for trial in trials.values():
        team = trial["passes"][-1]
        assert team["mode"] == "team"
        for row in team["followups"]:
            linkage = row["linkage"]
            entry = dict(row, evidence=row["sources"], return_review=dict(state=linkage))
            (label, refs), = live_returns(dict(device_reviews=dict(followups=[entry])))
            assert refs == list(dict.fromkeys([*row["sources"], row["returned"]]))
            if not row["checks"]:
                assert "Open question." in label
                if linkage == "unlinked":
                    assert "could not be linked" in label
                if linkage == "ambiguous":
                    assert "Multiple subjects" in label
            elif row["retained"]:
                assert "Saved evidence" in label
            elif not linkage:
                assert "has not been verified" in label
            count += 1
    assert count == 16
    print("16 report labels and citations passed")
    print("8 matching controls and delayed review, idempotency, challenge and withdrawal passed")


if __name__ == "__main__":
    check()
