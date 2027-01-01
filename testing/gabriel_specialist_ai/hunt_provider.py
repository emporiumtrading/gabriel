"""One consented free-account case call. Independent of the sealed evaluation."""
import fcntl
import hashlib
import json
import os
import time

import free_only as free
from gabriel.identity.hunt_reasoning import messages, opinion


def submit(settings, store, token, provider, role, facts, prior=None):
    if provider not in {"groq", "cloudflare"}:
        raise ValueError("invalid provider")
    request = messages(role, facts, prior)
    model = free.routes.upstream_model(free.MODEL, provider)
    body = dict(
        model=model, messages=request, **free.routes.parameters(free.MODEL, provider)
    )
    folder = settings.root / provider
    with (folder / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger = folder / ".case-usage"
        ledger.mkdir(mode=0o700, exist_ok=True)
        now = time.time()
        reserved = 8000 if provider == "groq" else free.units(provider, 8000, 768)
        history = []
        for path in ledger.glob("*.json"):
            entry = json.loads(path.read_text())
            if now - entry["time"] < 86400:
                history.append(entry)
        # Account conservatively for other free-mode requests in the last day.
        for name in free.ROLES:
            for path in (folder / name).glob("*"):
                if path.suffix not in {".issue", ".json"} or not (
                    path.stem.isdigit() and len(path.stem) == 2
                ):
                    continue
                record = free.ev.load_json(path)
                if now - record["time"] < 86400:
                    usage = record.get("reply", {}).get("usage")
                    units = (
                        free.units(
                            provider, usage["prompt_tokens"], usage["completion_tokens"]
                        )
                        if usage
                        else reserved
                    )
                    history.append(dict(time=record["time"], units=units))
        if free.capacity(provider, history, now) != 0:
            raise ValueError("quota or pacing")
        revision = store.revisions(token)[provider]
        key, account = store.restore(token, provider, revision)
        transport = free.FreeOnlyTransport(
            provider, key, confirmed_plan=provider + ":free", account=account
        )
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        path = ledger / (str(time.time_ns()) + ".json")
        entry = dict(time=time.time(), units=reserved, digest=digest, status="reserved")
        with path.open("x") as out:
            json.dump(entry, out)
            out.flush()
            os.fsync(out.fileno())
        response = transport.send(body)
        usage = response["usage"]
        incoming, outgoing = usage["prompt_tokens"], usage["completion_tokens"]
        if (
            response["model"] != model
            or len(response["choices"]) != 1
            or any(type(v) is not int or v <= 0 for v in (incoming, outgoing))
            or incoming > 8000
            or outgoing > 768
            or usage.get("total_tokens", incoming + outgoing) != incoming + outgoing
            or (provider == "groq" and incoming + outgoing > 8000)
            or any(
                free.money(obj[k]) != 0
                for obj in (response, usage)
                for k in (
                    "cost",
                    "estimated_cost",
                    "cost_usd",
                    "total_cost",
                    "billed_cost",
                )
                if k in obj
            )
        ):
            raise ValueError("invalid usage")
        entry.update(
            units=free.units(provider, incoming, outgoing),
            inputs=incoming,
            outputs=outgoing,
            status="unscored",
        )
        try:
            result = opinion(response["choices"][0], facts)
            if prior and result["reference"] != prior[1]:
                raise ValueError("handoff reference changed")
            entry["status"] = "review"
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            result = None
            entry["status"] = (
                str(exc)
                if str(exc)
                in {
                    "handoff reference changed",
                    "unsupported completion",
                    "unsupported certainty",
                    "invalid evidence reference",
                    "invalid opinion",
                    "wrong fields",
                    "duplicate explanations",
                }
                else "invalid response format"
            )
        tmp = path.with_suffix(".pending")
        with tmp.open("x") as out:
            json.dump(entry, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        return dict(
            provider=provider,
            role=role,
            model=model,
            inputs=incoming,
            outputs=outgoing,
            status=entry["status"],
            opinion=result,
        )


def review_case(
    settings, store, token, receipts, assignments, *, approved=False, check, record
):
    """Explicit operator entry point. No credentials or model text enter the planner."""
    from gabriel.identity.hunt_reasoning import FOCUS, observations
    from gabriel.identity.hunt_session import replay
    from gabriel.identity.local_investigation import TRANSFER

    if approved is not True or not assignments or not set(assignments) <= set(FOCUS):
        raise ValueError("case review approval required")
    if not set(assignments.values()) <= {"groq", "cloudflare"}:
        raise ValueError("unsupported provider")
    check()
    report = replay(receipts, ("lineage",))
    facts = list(observations(report))
    if not facts:
        raise ValueError("insufficient minimized evidence")
    pending = {}
    results = []
    groq_ready = 0
    for role, provider in assignments.items():
        if provider == "groq":
            while (delay := groq_ready - time.monotonic()) > 0:
                check()
                time.sleep(min(0.5, delay))
        check()
        prior = pending.get(role)
        row = submit(settings, store, token, provider, role, facts, prior)
        if provider == "groq":
            groq_ready = time.monotonic() + 61
        row["prior"] = prior
        record(row)
        results.append(row)
        check()
        if row["opinion"]:
            pending[TRANSFER[role]] = (role, row["opinion"]["reference"])
    return results
