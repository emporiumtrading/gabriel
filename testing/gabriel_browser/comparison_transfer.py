"""Synthetic order transfer. The local model receives only a category summary."""
import sys
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tooling.scripts.gabriel_comparison import design


def case(first, second, field, pattern, delay):
    def event(kind, t, label, device):
        return dict(
            eventclass=kind, starttime=t, endtime=t, device=device, **{field: label}
        )

    device, subject = uuid4().hex, uuid4().hex
    rows = [
        event(second, 1000 + delay, subject, device),
        event(first, 1000, subject, device),
    ]
    if pattern == "different":
        rows[1][field] = uuid4().hex
    if pattern == "ambiguous":
        rows.append(event(first, 1001, subject, device))
    if pattern == "disconnected":
        rows[0]["device"] = uuid4().hex
    return [dict(ref="Q1", stage="window", at="2026-12-01T12:00:00Z", rows=rows)]


if __name__ == "__main__":
    samples = [
        ("file", "task", "actor", "unique", 50),
        ("authentication", "share", "actor", "different", 121),
        ("dns", "network", "program", "ambiguous", 37),
        ("file", "network", "program", "disconnected", 60),
        ("task", "dns", "program", "different", 700),
        ("authentication", "file", "actor", "unique", 900),
        ("share", "task", "actor", "ambiguous", 42),
        ("network", "file", "program", "unique", 85),
    ]
    distractors = sys.argv[2:] == ["distractors"]
    if distractors:
        samples = [
            ("task", "network", "program", "unique", 311),
            ("authentication", "dns", "actor", "different", 161),
            ("network", "share", "actor", "ambiguous", 201),
            ("file", "dns", "program", "unique", 27),
            ("task", "share", "actor", "ambiguous", 401),
            ("share", "file", "program", "different", 88),
            ("dns", "task", "program", "unique", 35),
            ("authentication", "network", "actor", "disconnected", 50),
        ]

    def build(sample):
        receipts = case(*sample)
        if distractors:
            rows = receipts[0]["rows"]
            kind = next(
                name
                for name in ("dns", "network", "task", "share")
                if name not in sample
            )
            # Earlier, unrelated activity on a different device and a duplicate
            # projection of the later group. Neither is independent support.
            rows.extend(
                [
                    dict(
                        rows[0],
                        eventclass=kind,
                        device=uuid4().hex,
                        starttime=910,
                        endtime=920,
                    ),
                    rows[0].copy(),
                ]
            )
            rows.reverse()
        return receipts

    answers = [design(sys.argv[1], build(sample), lambda: None) for sample in samples]
    passed = 0
    for sample, result in zip(samples, answers, strict=True):
        a, b, field, pattern, _ = sample
        expected = {
            "different": "unmatched",
            "ambiguous": "ambiguous",
            "unique": "matched",
        }
        ok = (
            result is None
            if pattern == "disconnected"
            else bool(
                result
                and result["earlier"] == a
                and result["later"] == b
                and result["field"] == field
                and result[expected[pattern]] == 1
            )
        )
        passed += int(ok)
        print(sample, result, ok)
    print(passed, "of", len(samples))
    if passed != len(samples):
        raise SystemExit(1)
