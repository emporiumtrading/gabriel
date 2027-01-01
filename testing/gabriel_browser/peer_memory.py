"""Cross-host question replay across separate application and database starts."""
from contextlib import closing
import sys

from gabriel.identity import browser_review
from gabriel.identity.local_investigation import LocalRoom
from testing.gabriel_browser.peer_activity import incident


def comparisons(room):
    return [g["comparison"] for g in room.report["peer_activity"] if "comparison" in g]


def restart(service, token, state):
    from testing.gabriel_browser.postgres_recovery import capture, local_model

    if "peer" not in state:
        pages, variants, _ = incident()
        case = str(service.create_case(token, "Generated peer trial")["id"])
        with closing(LocalRoom(case)) as room, local_model(room, state["model"]):
            for name in ("outgoing", "incoming"):
                capture(service, token, room, name, pages[name])
            check, = comparisons(room)
            assert check["status"] == "unobserved" and room.report["model_used"]
            role = check["owner"]
            capture(service, token, room, "blocked", variants[role+"denied"])
            assert comparisons(room)[0]["status"] == "unconfirmed"
            state["peer"] = dict(case=case, pages=pages, role=role, extra=variants[role],
                                 shifted=variants["boundary"], refs=[s["evidence"] for s in room.samples])
            print("Local model opened a comparison for", role, file=sys.stderr)
        return

    saved = state["peer"]
    case, pages = saved["case"], saved["pages"]

    def pair(room, incoming, remember=True):
        for name, body in [("incoming", incoming), ("outgoing", pages["outgoing"])]:
            result = capture(service, token, room, name, body, remember=remember)
            assert "peer_comparison" not in result.get("supervision", {})
            if name == "incoming":
                assert not comparisons(room)

    if "resolved" in state:
        with closing(LocalRoom(case)) as room:
            pair(room, pages["incoming"])
            assert not comparisons(room)
            report = browser_review.history(service, token, case, saved["resolved"], download=True)
            assert "Resumed a prior case question" in report
            assert not any(ref in report for ref in saved["refs"])
        print("Fresh peer report replayed and resolved question stayed closed", file=sys.stderr)
        return

    other = str(service.create_case(token, "Unrelated peer trial")["id"])
    for target, incoming, remember in [(other, pages["incoming"], True), (case, pages["incoming"], False),
                                       (case, saved["shifted"], True)]:
        with closing(LocalRoom(target)) as room:
            pair(room, incoming, remember)
            assert not comparisons(room)
    with closing(LocalRoom(case)) as room:
        pair(room, pages["incoming"])
        check, = comparisons(room)
        assert check["resumed"] and check["status"] == "unobserved"
        assert check["owner"] == saved["role"] and room.report["model_used"] is False
        capture(service, token, room, "new", saved["extra"], remember=True)
        check, = comparisons(room)
        assert check["status"] == "additional" and check["distinct"] == 1
        assert set(check["evidence"]) == {s["evidence"] for s in room.samples}
        assert set(check["evidence"]).isdisjoint(saved["refs"])
        saved["resolved"] = room.run_id
    print("Peer isolation, opt-out, shifted time and three fresh citations passed", file=sys.stderr)


def controls():
    from uuid import uuid4
    from gabriel.identity import browser_peers
    from gabriel.identity.field_review import PEER_TESTS
    from gabriel.identity.local_investigation import coordinate, interpret
    from testing.gabriel_browser.peer_challenge import capture

    for _ in range(20):
        pages, variants, _ = incident()
        case = str(uuid4())

        def current(scope, incoming, extra=None):
            menu, anchors = [], {}
            rows = [interpret(scope, **capture("outgoing", pages["outgoing"])),
                    interpret(scope, **capture("incoming", incoming))]
            if extra:
                rows.append(interpret(scope, **capture("audit", extra)))
            coordinate(scope, rows, peer_menu=menu, peer_anchors=anchors)
            return menu, anchors, rows

        old, anchors, _rows = current(case, pages["incoming"])
        fingerprint, _ = anchors[old[0][0]]
        for role in PEER_TESTS:
            pending = {fingerprint: role}
            for body in ("boundary", "wrong_user", "wrong_port", "denied", "malformed", "wrong_peer"):
                menu, mapping, _rows = current(case, variants[body])
                assert not browser_peers.resume(menu, mapping, pending)
            menu, mapping, _rows = current(str(uuid4()), pages["incoming"])
            assert not browser_peers.resume(menu, mapping, pending)
            menu, mapping, _rows = current(case, pages["incoming"], variants["denied"])
            assert not browser_peers.resume(menu, mapping, pending)
            for suffix, expected in [("", "additional"), ("late", "unobserved"), ("denied", "unconfirmed")]:
                menu, mapping, rows = current(case, pages["incoming"], variants[role+suffix])
                decision = browser_peers.resume(menu, mapping, pending)
                assert decision["key"] != old[0][0]
                rows[1]["routing"] = dict(supervision=dict(peer_comparison=decision))
                report = coordinate(case, rows)
                check, = [g["comparison"] for g in report["peer_activity"] if "comparison" in g]
                assert check["owner"] == role and check["status"] == expected and check["resumed"]
                assert report["model_used"] is False
                assert fingerprint not in str(report) and decision["key"] not in str(report)
    print("20 fresh cases passed across three roles and eleven replay conditions each")


if __name__ == "__main__":
    controls()
