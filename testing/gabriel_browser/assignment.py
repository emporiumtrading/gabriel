"""Local classroom routing. Learn role profiles from retired synthetic exams only."""
from collections import Counter, defaultdict
import json
from math import log
from pathlib import Path
from .focus_lessons import RETIRED, authors, counterexamples
import re

from gabriel.identity.team_instruction import QUESTIONS, LESSONS

HERE = Path(__file__).resolve().parent
PROFILES = HERE / 'assignment.json'


def features(observations):
    result = Counter()
    for index, (_, text) in enumerate(observations):
        for token in set(re.findall('[a-z]{4,}', text.lower())):
            # Approval, negation and harm inform disposition, not domain ownership.
            if token in {"denied", "denies", "denial", "owner", "approved", "unapproved",
                         "unauthorized", "authorized", "unverified", "confirmed", "different",
                         "unknown", "missing", "unavailable", "verified", "matched", "rejected"}:
                continue
            word = re.sub(r'(?:ing|ed|es|s)$', '', token) if len(token) > 5 else token
            result[word] += 2 if not index else 1
    return result


def train(rounds):
    from .blind_series import load, validate
    folder = HERE / 'exams/independent'
    counts = defaultdict(Counter)
    for wave in rounds:
        if wave not in RETIRED:
            raise ValueError('Retired rounds only')
        for author in authors(wave):
            name = f'{author}{wave}'
            rows = load(folder / (name+'-pack.json'))
            key = load(folder / (name+'-key.json'))
            if validate(rows) != key['batch']:
                raise ValueError('Mismatched practice pair')
            for row, answer in zip(rows, key['answers'], strict=True):
                counts[answer['lead']].update(features(row['observations']))
    for _, observations, role, _ in counterexamples():
        counts[role].update(features(observations))
    for role in QUESTIONS:
        counts[role].update(features([('', LESSONS[role][0] + ' ' + QUESTIONS[role])]))
    df = Counter(word for profile in counts.values() for word in profile)
    return {role: {w: round(log(1+n) * log(14/(1+df[w]))**2, 4)
                   for w, n in profile.items() if df[w] < 8}
            for role, profile in counts.items()}


def delegate(observations, lead, peer, profiles=None):
    if profiles is None:
        profiles = json.loads(PROFILES.read_text())
    query = features(observations)
    scores = {role: sum(profile.get(w, 0) * n for w, n in query.items())
              for role, profile in profiles.items()}
    ranking = sorted(scores, key=scores.get, reverse=True)
    best, runner = ranking[:2]
    # Require multiple supporting terms and a clear advantage to change ownership.
    if (best != lead and len(query.keys() & profiles[best].keys()) >= 2
            and scores[best] > scores[runner]*1.25 + 3):
        return best, lead
    challenger = runner if best == lead else best
    if scores[challenger] > scores[peer] + 3:
        peer = challenger
    return lead, peer


if __name__ == '__main__':
    PROFILES.write_text(json.dumps(train(RETIRED), sort_keys=True, indent=1)+'\n')
