"""Packaged production routing classifier.

The install loads candidate87 from this package, never from a source checkout.
A missing file, a hash mismatch, or an oversized artifact fails closed.
"""
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat

from gabriel.identity.role_lessons import CHARTERS
from gabriel.identity.specialist_contracts import ROLES

ARTIFACT = Path(__file__).with_name("candidate87.json")
MANIFEST = Path(__file__).resolve().parents[1] / "security" / "approved-models.json"
PRODUCTION_ID = "candidate87"
# candidate87.json is 1,210,876 bytes. A 1 MiB cap cannot hold it; PR #225
# raised the continuous-learning artifact cap to 8 MiB for the same reason.
MAX_MODEL_BYTES = 8 * 1024 * 1024
DENSE_WIDTH = 1024
CLASSES = ("attack", "benign", "gap")
ROLE_STOP = {
    "denied", "denies", "denial", "owner", "approved", "unapproved",
    "unauthorized", "authorized", "unverified", "confirmed", "different",
    "unknown", "missing", "unavailable", "verified", "matched", "rejected",
}
CONTEXT_PATTERNS = {
    "reproduction": r"reproduc\w*|replay\w*|repeatable|recreat\w*|rebuild|rebuilt|replicated|recalculat\w*",
    "equivalence": r"identical|exact\w*|same|match\w*|byte for byte|aligned|equal|unchanged|correspond\w*",
    "continuity": r"every|all|complete|intact|once|sequence|reconcil\w*|accounted for|in order",
    "reference": r"signed|sealed|pinned|known.good|factory|clean|baseline|vendor|manifest|contract|ticket|order",
    "scope": r"scheduled|planned|permitted|licensed|approved|authori[sz]ed|sanctioned|expected|documented",
    "correction": r"backport\w*|unaffected|patched|fixed|fix|corrected|conver\w*|restored|resolved",
    "mechanism": r"because|caused|ignored|counted|counting|duplicat\w*|instead|included|explains|traced? to",
    "uncertain": r"unknown|might|possibly|could|may|unavailable|unclear|cannot|missing|absent|unverified|uncertain|incomplete|unidentified|unresolved|expired|stale",
    "abuse": r"fraud\w*|stolen|theft|intruder|attacker|malware|ransom\w*|substituted|forged|tamper\w*|covert\w*|secretly|sabotage|counterfeit|compromis\w*|malicious|takeover|impostor|falsifi\w*",
    "conflict": r"unauthori[sz]ed|unapproved|denied|disavow\w*|rejected|forbidden|unrelated|mismatch\w*|revoked|outside|without|beyond|exceeded|except|contradict\w*|different owner|disputed",
}
CONTEXT_COMPILED = {name: re.compile(r"\b(?:" + pattern + r")\b", re.I) for name, pattern in CONTEXT_PATTERNS.items()}


class RoutingModelError(ValueError):
    """Public errors name the failed gate and never include model weights."""


def _read_regular(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise RoutingModelError("routing_model_unavailable") from exc
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise RoutingModelError("routing_model_unavailable")
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise RoutingModelError("routing_model_limit")
    return data


def _manifest():
    raw = _read_regular(MANIFEST, 65536)
    try:
        record = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RoutingModelError("approved_model_manifest_invalid") from exc
    deployed = record.get("deployed") if type(record) is dict else None
    entry = deployed.get("gabriel/identity/candidate87.json") if type(deployed) is dict else None
    if (type(entry) is not dict or entry.get("role") != "offline_routing_classifier"
            or entry.get("production_id") != PRODUCTION_ID
            or type(entry.get("sha256")) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
        raise RoutingModelError("approved_routing_model_unrecorded")
    return entry


def production_pointer():
    """Stable production pointer for promotion and rollback once the learning loop lands."""
    entry = _manifest()
    return dict(
        id=PRODUCTION_ID,
        kind="classifier",
        role=entry["role"],
        sha256=entry["sha256"],
        path=str(ARTIFACT),
        install_path=entry.get("install_path", "/app/gabriel/identity/candidate87.json"),
        training_digest=entry["sha256"],
    )


def _validate(data):
    if type(data) is not dict or set(data) != {"mean", "tasks"}:
        raise RoutingModelError("routing_model_invalid")
    mean = data["mean"]
    tasks = data["tasks"]
    if (type(mean) is not list or len(mean) != 2
            or any(type(row) is not list or len(row) != 512 for row in mean)
            or type(tasks) is not list or len(tasks) != 2):
        raise RoutingModelError("routing_model_invalid")
    expected = ((len(ROLES), DENSE_WIDTH), (len(CLASSES), DENSE_WIDTH))
    for task, (classes, dense) in zip(tasks, expected, strict=True):
        if (type(task) is not dict or set(task) != {"idf", "bias", "weights"}
                or type(task["idf"]) is not dict or type(task["bias"]) is not list
                or type(task["weights"]) is not list
                or len(task["bias"]) != classes
                or len(task["weights"]) != dense + len(task["idf"])):
            raise RoutingModelError("routing_model_invalid")
    return data


@lru_cache(maxsize=1)
def load():
    entry = _manifest()
    raw = _read_regular(ARTIFACT, MAX_MODEL_BYTES)
    digest = sha256(raw).hexdigest()
    if digest != entry["sha256"]:
        raise RoutingModelError("routing_model_hash_mismatch")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RoutingModelError("routing_model_invalid") from exc
    return _validate(data)


def require_production():
    load()
    return production_pointer()


def role_terms(observations):
    result = Counter()
    for index, (_, text) in enumerate(observations):
        for token in set(re.findall("[a-z]{4,}", text.lower())):
            if token in ROLE_STOP:
                continue
            word = re.sub(r"(?:ing|ed|es|s)$", "", token) if len(token) > 5 else token
            result[word] += 2 if not index else 1
    return result


def context_terms(observations):
    result = set()
    for index, (_, line) in enumerate(observations):
        tokens = set(re.findall("[a-z]{4,}", line.lower()))
        result.update(tokens)
        result.update(f"{index}:{word}" for word in tokens)
        for concept, pattern in CONTEXT_COMPILED.items():
            if pattern.search(line):
                result.update(("#" + concept, f"{index}:#{concept}"))
    return Counter(sorted(result))


def _unit(values):
    length = max(1e-8, math.sqrt(sum(value * value for value in values)))
    return [value / length for value in values]


def predict(observations, embeddings=None):
    trained = load()
    dense = []
    if embeddings is not None:
        if len(embeddings) != 2 or any(len(row) != 512 for row in embeddings):
            raise RoutingModelError("routing_embeddings_invalid")
        for vector, mean in zip(embeddings, trained["mean"], strict=True):
            dense.extend(_unit([a - b for a, b in zip(vector, mean, strict=True)]))
    outputs = []
    tasks = (
        (tuple(sorted(CHARTERS)), role_terms),
        (CLASSES, context_terms),
    )
    for task, (classes, terms) in zip(trained["tasks"], tasks, strict=True):
        tokens = terms(observations)
        sparse = _unit([tokens.get(key, 0) * scale for key, scale in task["idf"].items()])
        values = (dense + [2 * value for value in sparse]) if dense else ([0.0] * DENSE_WIDTH + [2 * value for value in sparse])
        scores = list(task["bias"])
        for value, weights in zip(values, task["weights"], strict=True):
            if value:
                for index, weight in enumerate(weights):
                    scores[index] += value * weight
        best, runner = sorted(range(len(scores)), key=scores.__getitem__, reverse=True)[:2]
        outputs.append((classes[best], scores[best] - scores[runner]))
    return outputs


def route(team, observations, embeddings=None):
    lead, peer = team
    prediction = predict(observations, embeddings)
    role, margin = prediction[0]
    if role != lead and margin >= .08:
        return role, lead, dict(role=role, margin=margin, model=PRODUCTION_ID)
    if role != lead and margin > 0:
        peer = role
    return lead, peer, dict(role=role, margin=margin, model=PRODUCTION_ID)


def observations_from_facts(facts):
    rows = []
    for fact in facts:
        data = fact.get("data") if type(fact) is dict else None
        if type(data) is not dict:
            continue
        text = " ".join(
            f"{key} {value}" for key, value in data.items()
            if type(value) in (str, int, float, bool)
        )
        if text:
            rows.append((str(fact.get("type") or "fact"), text))
        if len(rows) == 2:
            break
    return rows


def route_roles(sequence, facts):
    pointer = require_production()
    observations = observations_from_facts(facts)
    if len(observations) < 2 or len(sequence) < 2:
        return list(sequence), dict(pointer, used=False, lead=sequence[0] if sequence else None)
    lead, peer, detail = route((sequence[0], sequence[1]), observations)
    ordered = list(dict.fromkeys([lead, peer, *sequence]))
    return ordered, dict(pointer, used=True, lead=lead, peer=peer, predicted_role=detail["role"],
                         margin=detail["margin"], scoring="lexical")
