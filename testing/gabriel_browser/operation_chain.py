"""Paired offline routing probe. Only the sender operation changes within a pair."""
import json
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom


def observations():
    host, account, trace, operation, transfer = [uuid4().hex for _ in range(5)]
    header = "\t\tTimeGenerated\tComputer\tAccountName\tEvent Type\tResult\tTrace ID"
    start = "2026-01-01T09:"
    rows = [f"\t{start}0{i}:00Z\t{host}\t{account}\t{kind}\tSuccess\t{trace}"
            for i, kind in enumerate(("Logon", "Process", "File", "Network"))]
    network = header + "\tOperation ID\n" + rows[-1] + "\t" + operation
    audit = network.replace("\n", "\tAuthorized\n") + "\tNo"
    history = "\n".join([header, *reversed(rows[:-1])])
    common = ("\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID"
              "\tDestination scope\tRecord type\tResult\tBytes\tAccountName")

    def side(minute, role, state, size):
        return (common + f"\n\t{start}0{minute}:00Z\t{host}\t{transfer}\tobject-17\tstore-11"
                f"\texternal\t{role}\t{state}\t{size}\t{account}")

    sender = side(3, "sender", "sent", 200).replace("\n", "\tOperation ID\tTrace ID\n")
    records = [history, network, audit, side(4, "receiver", "received", 200), side(0, "approval", "approved", 0)]
    return records, sender, (host, account, trace, operation, transfer)


def trial(records, sender, identifiers, candidates):
    room = LocalRoom(uuid4())
    try:
        def observe(i, content, routes=None):
            routes = routes or {}
            args = dict(lease=str(i), evidence=str(uuid4()), digest="a"*64,
                        when="2026-01-02T00:00:00Z", content=content,
                        orientation=dict(source_url=f"https://desk-{i}.invalid/overview", reported_page_candidates=[],
                                         read_only_candidates=list(routes), candidate_roles=routes,
                                         read_only_candidate_count=len(routes)),
                        survey=dict(title="Inventory", headings=[]))
            if routes:
                args["orientation"]["supervision"] = room.plan(room.case, [], **args)
            return room.record(room.case, **args)

        for i, content in enumerate([*records, sender]):
            observe(i, content)
        views = observe(6, "Inventory", candidates)
        lead = room.report["sources"][-1]["routing"]["supervision"]["lead"]
        group = room.report["deliveries"][0]
        text = build(room.run_id, room.samples, room.report, len(room.samples))
        assert not any(value in text or value in str(room.report) for value in identifiers)
        assert set(views[1:]) == set(candidates)
        assert room.report["attack_status"] == "unknown"
        return dict(lead=lead, first=candidates[views[1]], action=room.report["incident_brief"]["action"],
                    linked="operation_link" in group, transfer=group["authority"],
                    steps=len(group.get("operation_link", {}).get("timeline", [])))
    finally:
        room.close()


if __name__ == "__main__":
    rng = SystemRandom()
    graded = []
    for _ in range(2):
        records, sender, identifiers = observations()
        rng.shuffle(records)
        routes = {"https://desk-6.invalid/docs/view-" + uuid4().hex[:7]: role
                  for role in rng.sample(sorted(ROLES), 13)}
        for connected in rng.sample([True, False], 2):
            operation = identifiers[3] if connected else uuid4().hex
            answer = trial(records, sender + "\t" + operation + "\t" + identifiers[2], identifiers, routes)
            print(json.dumps(dict(expected_link=connected, **answer)), flush=True)
            owner = "incident_scoping" if connected else "alert_triage"
            graded.append(answer == dict(lead=owner, first=owner, action="Prompt review",
                                         linked=connected, transfer="approved", steps=6 if connected else 0))
    assert all(graded)
