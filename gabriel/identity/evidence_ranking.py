"""Fit a local nearest-centroid model from typed evidence. Ranking only."""
from collections import Counter, defaultdict
from functools import lru_cache
import json
from math import sqrt
from pathlib import Path

from gabriel.identity.catalog_skills import SKILLS
from gabriel.identity.specialist_contracts import ROLES

ARTIFACT = Path(__file__).with_name("evidence_centroids.json")
# Avoid content, labels, host identifiers, digests and the check/analysis fields.
CATEGORIES = {
    "category",
    "artifact_kind",
    "topic",
    "behavior",
    "platform",
    "action",
    "relation",
    "format",
    "kind",
    "cohort",
    "event",
    "finding",
}


def vector(facts):
    features = set()
    for f in facts:
        kind = f["type"]
        features.add(kind)
        for field in CATEGORIES & f["data"].keys():
            value = f["data"][field]
            if type(value) is str and value not in SKILLS:
                features.add(f"{kind}.{field}={value}")
    return features


def fit(examples):
    roles = defaultdict(Counter)
    skills = defaultdict(Counter)
    for name, facts in examples:
        features = vector(facts)
        roles[SKILLS[name]].update(features)
        skills[name].update(features)
    return {"roles": dict(roles), "skills": dict(skills)}


@lru_cache(maxsize=1)
def load():
    data = json.loads(ARTIFACT.read_text())
    if set(data["roles"]) != set(ROLES) or set(data["skills"]) != set(SKILLS):
        raise ValueError("Incomplete ranking artifact")
    return data


def rank(kind, facts, eligible):
    model = load()[kind]
    features = vector(facts)

    def score(label):
        weights = model.get(label, {})
        overlap = sum(weights.get(key, 0) for key in features)
        return overlap / (sqrt(sum(n * n for n in weights.values())) or 1)

    return sorted(eligible, key=score, reverse=True)
