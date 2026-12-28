"""On-device composition, separate from deterministic Workbench replay."""
import json
import subprocess

from gabriel.identity.hunt_comparison import (
    BINDINGS,
    compare,
    index_rows,
    opportunities,
)


def design(model, receipts, check, previous=()):
    check()
    groups = index_rows(receipts)
    possible = opportunities(groups, previous)
    if not possible:
        return None
    options = "; ".join(
        f"{i} {label} bindings "
        + ",".join(str(j) for j, k in enumerate(BINDINGS) if k in fields)
        for i, (label, fields) in enumerate(groups.items())
    )
    # Previous results are local, validated aggregates. No case text or model prose.
    history = "; ".join(summary(result) for result in previous[-3:])
    prompt = (
        "Design local comparison. Choose two different categories, a shared label on the same device (0 program, 1 account), and a maximum gap of 1 to 900 seconds. "
        "Test a different relationship from prior checks. Prior results: "
        + history
        + ". Categories: "
        + options
        + ". Feasible rows (earlier index, later index, binding index, minimum seconds). Use one row's first three numbers together and set seconds between its minimum and 900: "
        + "; ".join(f"{a},{b},{field},{gap}" for (a, b, field), gap in possible.items())
    )
    if len(prompt.encode()) > 6700:
        return None
    for _ in range(2):
        check()
        try:
            raw = subprocess.run(
                [model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                check=True,
                timeout=45,
            )
            plan = json.loads(raw.stdout)
            result = compare(groups, plan)
            key = plan["earlier"], plan["later"], plan["binding"]
            if possible.get(key, 901) > plan["seconds"]:
                raise ValueError("unavailable temporal comparison")
        except (ValueError, subprocess.SubprocessError, OSError):
            # Retry from the available relationships themselves. Never echo
            # untrusted model output or silently substitute an invalid plan.
            choices = "; ".join(
                f"earlier={a} later={b} binding={field} seconds={gap}..900"
                for (a, b, field), gap in possible.items()
            )
            prompt = (
                "Design local comparison. Previous choice unavailable. Choose one of these feasible relationships with seconds in its indicated range: "
                + choices
                + ". Categories: "
                + options
                + ". Prior results: "
                + history
            )
            if len(prompt.encode()) > 6900:
                break
            continue
        check()
        return result
    check()
    return None


def summary(result):
    return (
        f"{result['earlier']} before {result['later']} within {result['seconds']} seconds on the same device and {result['field']} label: "
        f"{result['matched']} unique predecessors, {result['ambiguous']} ambiguous, {result['unmatched']} without a match"
    )
