"""Test a model-designed follow-up on the session behind a comparison result."""
import json
from uuid import uuid4

from gabriel.identity import browser_peers, browser_timing, field_review, hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate, interpret, public_routing
from gabriel.identity.investigation_report import build
from testing.gabriel_browser.peer_challenge import capture
from testing.gabriel_browser.peer_activity import incident


def controls(role):
    pages, variants, keys = incident()
    case = str(uuid4())

    def sample(content):
        return interpret(case, **capture(uuid4().hex, content))

    first = sample(pages["outgoing"])
    second = sample(pages["incoming"])
    menu = []
    coordinate(case, [first, second], peer_menu=menu)
    initial = browser_peers.choose(menu, lambda *_: role, lambda: False)
    second["routing"] = dict(supervision=dict(peer_comparison=initial))
    extra = sample(variants[role])
    activity = sample(variants[role+"activity"])
    base = [first, second, extra]

    def propose(packet, cancelled):
        assert set(packet) == {"design", "pairs"}
        hermes_dispatch.validated(packet)
        assert all(k not in json.dumps(packet) for k in keys)
        process = packet["design"].index(["process", [1]])
        return dict(earlier=process, later=1-process, seconds=25, binding=1)

    def design(samples):
        return browser_peers.design_followup(samples, None, propose, lambda: False)

    def timing(samples):
        groups = coordinate(case, samples)["peer_activity"]
        return [test for group in groups for test in group.get("comparison", {}).get("timing", [])]

    assert not design(base)
    for suffix in ("late_activity", "other_session", "tied"):
        assert not design([*base, sample(variants[role+suffix])])
    samples = [*base, activity]
    test = design(samples)
    assert test
    activity["routing"] = dict(supervision=dict(peer_timing=test))
    assert "peer_timing" not in public_routing(activity["routing"])["supervision"]
    result, = timing(samples)
    assert result["result"] == "observed"
    assert set(result["evidence"]) == {s["evidence"] for s in samples}
    assert timing(samples[::-1]) == [result] and not design(samples)
    assert not timing([first, extra, activity])
    for suffix in ("blocked", "reused", "denied", "tied"):
        assert not timing([*samples, sample(variants[role+suffix])])
    blocked = sample(variants[role+"blocked"])
    changed = [*base, blocked]
    assert not timing(changed)
    blocked["routing"] = dict(supervision=dict(peer_timing=design(changed)))
    assert timing(changed)[0]["result"] == "interrupted"
    # A previously measured identical session should cost no second model request.
    stream, menu, _ = next(s for s in browser_timing.streams(samples) if any(
        ref == extra["evidence"] for _, ref, _ in s[2]))
    original = dict(stream=stream, menu=menu, plan=test["plan"].copy())
    activity["routing"] = dict(supervision=dict(timing_test=original))

    def unexpected(*args):
        raise AssertionError("Repeated inference on the same two events")

    reused = browser_peers.design_followup(samples, None, unexpected, lambda: False)
    assert reused["prior_ref"] == activity["evidence"]
    activity["routing"]["supervision"]["peer_timing"] = reused
    combined = coordinate(case, samples)
    assert not combined["timing_checks"] and len(timing(samples)) == 1
    assert timing(samples)[0]["summary"].startswith("Reused")
    assert coordinate(case, [extra, activity])["timing_checks"]
    activity["routing"] = dict(supervision=dict(peer_timing=test))
    test["plan"]["seconds"] = 24
    assert timing(samples)[0]["result"] == "unsupported"
    test["plan"]["seconds"] = 901
    assert not timing(samples)
    assert not browser_peers.design_followup(base, None, propose, lambda: True)


def device(model):
    from testing.gabriel_browser.postgres_recovery import local_model
    pages, variants, keys = incident()
    room = LocalRoom(uuid4())

    def observe(tab, content):
        args = capture(tab, content)
        plan = room.plan(room.case, [], **args)
        args["orientation"]["supervision"] = plan
        room.record(room.case, **args)
        return plan

    try:
        with local_model(room, model):
            observe("first", pages["outgoing"])
            choice = observe("second", pages["incoming"])
            role = choice["peer_comparison"]["role"]
            observe("extra", variants[role])
            decision = observe("context", variants[role+"activity"])
            timing = decision["peer_timing"]
            assert timing["prior_ref"] == room.samples[-1]["evidence"]
            group, = [g for g in room.report["peer_activity"] if g.get("comparison")]
            measured = group["comparison"]["timing"][0]
            text = build(room.run_id, room.samples, room.report, 4)
            assert measured["summary"] in text and not any(k in text for k in keys)
            assert len(measured["evidence"]) == 4
            observe("corrected", variants[role+"blocked"])
            assert not any(g.get("comparison", {}).get("timing") for g in room.report["peer_activity"])
            print(json.dumps(dict(owner=role, design=timing["plan"], menu=timing["menu"],
                                  result=measured["result"], citations=len(measured["evidence"]), withdrawn=True)))
    finally:
        room.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--model")
    args = parser.parse_args()
    for role in field_review.PEER_TESTS:
        controls(role)
    print("All three session follow-up branches passed")
    if args.model:
        device(args.model)
