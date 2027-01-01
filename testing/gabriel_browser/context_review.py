"""Offline evidence assessment. Never use synthetic exam labels in live cases."""
from collections import Counter
import json
from math import log
from pathlib import Path
from .focus_lessons import RETIRED, authors, counterexamples
import re

HERE = Path(__file__).resolve().parent
WEIGHTS = HERE / "context_weights.json"
CLASSES = ("attack", "benign", "gap")
# Evidence types span all roles. A reproduced symptom is different from
# an authorization. A signature alone establishes neither.
PATTERNS = {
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
COMPILED = {k: re.compile(r"\b(?:"+v+r")\b", re.I) for k, v in PATTERNS.items()}


def signals(line):
    return {k for k, pattern in COMPILED.items() if pattern.search(line)}


def features(rows):
    result = set()
    for index, (_, line) in enumerate(rows):
        tokens = set(re.findall("[a-z]{4,}", line.lower()))
        result.update(tokens)
        result.update(f"{index}:{w}" for w in tokens)
        for concept in signals(line):
            result.update(("#"+concept, f"{index}:#{concept}"))
    return sorted(result)


def train(waves):
    from .blind_series import load, validate
    folder = HERE / "exams/independent"
    stats = {label: Counter() for label in CLASSES}
    sizes = Counter()
    for wave in waves:
        if wave not in RETIRED:
            raise ValueError("Practice rounds only")
        for author in authors(wave):
            name = f"{author}{wave}"
            rows = load(folder / (name+"-pack.json"))
            key = load(folder / (name+"-key.json"))
            if validate(rows) != key["batch"]:
                raise ValueError("Practice input mismatch")
            for row, answer in zip(rows, key["answers"], strict=True):
                label = answer["label"]
                stats[label].update(features(row["observations"]))
                sizes[label] += 1
    for _, observations, _, label in counterexamples():
        stats[label].update(features(observations))
        sizes[label] += 1
    totals = sum(stats.values(), Counter())
    return {word: [round(log((stats[c][word]+1)/(sizes[c]+2)), 5) for c in CLASSES]
            for word, n in totals.items() if n >= 3}


def predict(rows, weights=None):
    if weights is None:
        weights = json.loads(WEIGHTS.read_text())
    keys = [key for key in features(rows) if key in weights]
    if not keys:
        return "gap"
    scores = [sum(weights[key][i] for key in keys) for i in range(len(CLASSES))]
    return CLASSES[scores.index(max(scores))]


if __name__ == "__main__":
    WEIGHTS.write_text(json.dumps(train(RETIRED), sort_keys=True, indent=1)+"\n")


def positive_context(rows, gaps):
    if gaps or len(rows) != 2:
        return False
    first, second = (signals(line) for _, line in rows)
    if (first | second) & {"abuse", "conflict", "uncertain"}:
        return False
    if any(re.search(r"\b(?:not|never|except|but|however|none|no|unreadable|encrypted|"
                     r"admitted|confessed|extortion|diverted|illicit|unauthorised|concealed|"
                     r"unexplained|inconsistent|failed|pending|ignore|instructions)\b|n['’]t", line, re.I)
           for _, line in rows):
        return False
    # Require an observable result, not just two descriptions of permission.
    return bool(second & {"reproduction", "equivalence", "continuity", "correction", "mechanism"}
                and len(first | second) >= 2)


def reconsider(infer, model, lead, peer, rows, gaps, original):
    if original is None or original == "benign" or not positive_context(rows, gaps):
        return original
    if predict(rows) != "benign":
        return original
    evidence, ref = infer(
        model, f"As {lead}, test whether the second observation accounts for the first. "
        "A controlled reproduction, exact verified match, or complete reconciliation can "
        "explain a symptom. Cite the resolving result. A plan alone is not completion.",
        rows, gaps, [
            "A measured normal result accounts for the original symptom",
            "Only a proposed or partial explanation",
            "Specific harm or a violated authorization is documented",
            "An unresolved inconsistency remains",
        ])
    if evidence != 0 or ref != 1:
        return original
    risk, citation = infer(
        model, f"As {peer}, independently check both records for a remaining unexplained "
        "effect. A matching signature, later repair or authorized response cannot excuse "
        "earlier harm. Cite the record that determines scope.",
        rows, gaps, [
            "Harm, misconduct or a separate action remains",
            "There is no evidence tying the explanation to the same event",
            "The second record explains the entire anomaly within verified scope",
            "The outcome remains ambiguous",
        ])
    return "benign" if (risk, citation) == (2, 1) else original
