"""Exercise local comparisons with no navigation options in the case room."""
from hashlib import sha256
import json
from uuid import uuid4

from gabriel.identity import browser_peers, field_review, hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate, interpret, public_routing
from gabriel.identity.investigation_report import build
from testing.gabriel_browser.peer_activity import incident


def capture(tab, content):
    return dict(lease=tab, evidence=str(uuid4()), content=content,
                digest=sha256(content.encode()).hexdigest(), when="2026-08-01T12:00:00Z",
                orientation=dict(source_url=f"https://{tab}.invalid/events", read_only_candidates=[],
                                 read_only_candidate_count=0, reported_page_candidates=[]),
                survey=dict(title="Events", headings=[]))


def controls():
    case = str(uuid4())
    pages, variants, keys = incident()
    first, last = [interpret(case, **capture(tab, pages[tab])) for tab in ("outgoing", "incoming")]
    menu = []
    coordinate(case, [first, last], peer_menu=menu)
    assert len(menu) == 1 and menu[0][1] == "pair"
    assert browser_peers.choose(menu, lambda *_: "invalid", lambda: False) is None
    assert browser_peers.choose(menu, lambda *_: "identity_access", lambda: True) is None
    for packet in (dict(peer_comparison=keys[0]), dict(peer_comparison=True),
                   dict(peer_comparison="pair", evidence=keys[0])):
        try:
            hermes_dispatch.validated(packet)
        except ValueError:
            pass
        else:
            raise AssertionError("Unexpected comparison input accepted")
    for role in field_review.PEER_TESTS:
        def select(packet, cancelled):
            assert packet == {"peer_comparison": "pair"}
            hermes_dispatch.validated(packet)
            return role

        plan = browser_peers.choose(menu, select, lambda: False)
        last["routing"] = dict(supervision=dict(peer_comparison=plan))
        assert "peer_comparison" not in public_routing(last["routing"])["supervision"]

        def measure(*names):
            others = [interpret(case, **capture(str(i), variants[name])) for i, name in enumerate(names)]
            menu = []
            report = coordinate(case, [last, *others, first], peer_menu=menu)
            assert not menu
            group, = [g for g in report["peer_activity"] if g["state"] == "candidate"]
            check = group["comparison"]
            assert check["owner"] == role
            assert {first["evidence"], last["evidence"]} <= set(check["evidence"])
            return check

        assert measure()["status"] == "unobserved"
        assert measure(role+"late")["status"] == "unobserved"
        assert measure(role+"earlier")["distinct"] == 1
        assert measure(role+"denied")["status"] == "unconfirmed"
        assert measure(role, role+"denied")["status"] == "conflict"
        assert measure(role, role+"denied")["distinct"] is None
        repeat = measure(role, role)
        assert repeat["distinct"] == 1 and len(repeat["evidence"]) == 4
        assert measure(*(name for name in field_review.PEER_TESTS if name != role))["status"] == "unobserved"
        old = dict(first, evidence=str(uuid4()))
        assert not any(g.get("comparison") for g in browser_peers.compare([old, last]))
        assert not any(g.get("comparison") for g in browser_peers.compare(
            [last, first, interpret(case, **capture("third", variants["denied"]))]))


def device(model):
    from testing.gabriel_browser.postgres_recovery import local_model

    pages, variants, keys = incident()
    room = LocalRoom(uuid4())

    def record(tab, content):
        args = capture(tab, content)
        decision = room.plan(room.case, [], **args)
        args["orientation"]["supervision"] = decision
        room.record(room.case, **args)
        return decision

    try:
        with local_model(room, model):
            record("one", pages["outgoing"])
            result = record("two", pages["incoming"])
            role = result["peer_comparison"]["role"]
            group, = room.report["peer_activity"]
            assert group["comparison"]["status"] == "unobserved"
            assert "peer_comparison" not in record("three", variants[role])
            group, = [g for g in room.report["peer_activity"] if g["state"] == "candidate"]
            measured = group["comparison"]
            assert measured["distinct"] == 1
            assert room.report["incident_brief"]["action"] == "Verify expanded scope"
            text = build(room.run_id, room.samples, room.report, 3)
            assert measured["summary"] in text and not any(k in text for k in keys)
            record("four", variants[role+"denied"])
            assert any(g.get("comparison", {}).get("status") == "conflict" for g in room.report["peer_activity"])
            assert room.report["incident_brief"]["action"] == "Reconcile sources"
            record("five", variants["denied"])
            assert not any(g.get("comparison") for g in room.report["peer_activity"])
            print(json.dumps(dict(owner=role, states=["unobserved", "additional", "conflict", "withdrawn"])))
    finally:
        room.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--model")
    args = parser.parse_args()
    controls()
    print("Comparison controls passed across all three roles")
    if args.model:
        device(args.model)
