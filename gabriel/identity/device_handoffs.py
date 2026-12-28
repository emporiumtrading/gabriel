"""Local delegation after a second opinion. Only new facts can extend a thread."""
from time import monotonic
from uuid import uuid4

from gabriel.identity.device_review import (
    Challenges,
    ROLES,
    SIGNAL_NAMES,
    discard,
    publish,
    signals,
)
from gabriel.identity.team_instruction import LESSONS

TEAM = tuple(sorted(ROLES))


def valid_handoff(packet):
    if type(packet) is not dict or set(packet) != {"reviewer", "previous", "current"}:
        return False
    role = packet["reviewer"]
    if type(role) is not str or role not in TEAM:
        return False
    for field in ("previous", "current"):
        values = packet[field]
        if not (
            type(values) is list
            and 1 <= len(values) <= 8
            and all(type(s) is str and s in SIGNAL_NAMES for s in values)
            and values == sorted(set(values))
        ):
            return False
    return "no supported category" not in packet["current"] and bool(
        set(packet["current"]) - set(packet["previous"])
    )


class Handoffs(Challenges):
    """Each successor depends on the complete chain of still-supported returns."""

    def __init__(self, root):
        super().__init__(root)
        self.eligible_roles = {}

    def cancel(self):
        super().cancel()
        self.eligible_roles.clear()

    @staticmethod
    def key(q):
        return q["sender"], q["recipient"], tuple(q["evidence"]), q["returned"]

    def submit(self, followups, samples):
        views = {s["evidence"]: s for s in samples}
        eligible = {
            self.key(q): q for q in followups if q.get("challenge") and q.get("checks")
        }
        for key in list(self.support):
            if key in eligible and self.support[key] <= set(eligible[key]["checks"]):
                continue
            if key in self.pending:
                discard(self.pending.pop(key)[0])
            self.results.pop(key, None)
            del self.support[key]
            del self.eligible_roles[key]
        # Several visited tabs can answer one question. Prefer an existing
        # supported answer and suppress its mirrored signals on sibling pages.
        siblings = {}
        for key in sorted(eligible, key=lambda k: k not in self.support):
            q = eligible[key]
            role = q["recipient"]
            current = signals(views[q["returned"]], role)
            prior = siblings.setdefault(key[:-1], set())
            additional = set(current) - prior
            prior.update(current)
            if key in self.support:
                continue
            # Check all earlier evidence, including non-adjacent repeats.
            known = {s for ref in q["evidence"] for s in signals(views[ref], role)}
            novel = sorted(additional - known)
            packet = dict(
                reviewer=role,
                previous=signals(
                    views[q["evidence"][-1]],
                    next(
                        (
                            r["recipient"]
                            for r in followups
                            if r.get("returned") == q["evidence"][-1]
                            and r["evidence"] == q["evidence"][:-1]
                            and r.get("checks")
                        ),
                        q["sender"],
                    ),
                ),
                current=novel,
            )
            if not valid_handoff(packet):
                continue
            # A selection must have an actual skill input for a new signal.
            self.eligible_roles[key] = {
                candidate
                for candidate in TEAM
                if set(novel).intersection(signals(views[q["returned"]], candidate))
            }
            self.support[key] = frozenset(q["checks"])
            path = self.root / (uuid4().hex + ".handoff")
            try:
                publish(path, packet)
                self.pending[key] = path, monotonic() + 120
            except OSError:
                self.results[key] = None

    def snapshot(self, followups, parents):
        self.collect(len(TEAM))
        active = list(parents)
        successors = []
        for q in sorted(followups, key=lambda row: len(row["evidence"])):
            if not q.get("challenge") or not q.get("checks"):
                continue
            if not any(
                all(q.get(k) == v for k, v in parent.items()) for parent in active
            ):
                continue
            key = self.key(q)
            index = self.results.get(key)
            if index is None or not self.support[key].issubset(q["checks"]):
                continue
            role = TEAM[index]
            if role not in self.eligible_roles[key]:
                self.results[key] = None
                continue
            request = dict(
                sender=q["recipient"],
                recipient=role,
                step=LESSONS[role][1],
                evidence=[*q["evidence"], q["returned"]],
                challenge=True,
                handoff=True,
            )
            active.append(request)
            successors.append(request)
        return successors
