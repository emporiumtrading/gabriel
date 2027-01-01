"""Rebuild the retired classroom corpus from committed synthetic packs."""
from .blind_series import fingerprint, load, normalized, validate
from .calibrated_exam import normalize
from .continued_fit import extend, training_data
from .focus_report import DIRECTORY

EXCLUDED = (63, 65, 94, 97)
HOLDOUT = tuple(range(119, 129))
UNFAMILIAR = (126, 127, 128)
CLOSED_99 = (*range(88, 94), 95, 96, 98, 99)


def _checked_challenge(number):
    name = f"challenge{number}"
    pack = load(DIRECTORY / f"{name}-pack.json")
    key_path = DIRECTORY / f"{name}-key.json"
    key = load(key_path)
    manifest = load(DIRECTORY / f"{name}-manifest.json")
    seal = manifest["batches"][name]
    if (validate(pack) != seal["batch"] or key["batch"] != seal["batch"]
            or fingerprint(key_path) != seal["key_sha256"] or len(pack) != 13):
        raise ValueError(f"Unverified pack {name}")
    rows = []
    for row, answer in zip(pack, key["answers"], strict=True):
        if row.get("gaps"):
            raise ValueError(f"Structured gap hint in {name}")
        rows.append((number, normalize(row["observations"]), answer["lead"], answer["label"]))
    return rows


def round64():
    manifest = load(DIRECTORY / "trial64-manifest.json")
    rows = []
    for name, seal in manifest["batches"].items():
        pack = load(DIRECTORY / f"{name}-pack.json")
        key_path = DIRECTORY / f"{name}-key.json"
        key = load(key_path)
        receipt = load(DIRECTORY / f"{name}-receipt.json")
        if (validate(pack) != seal["batch"] or key["batch"] != seal["batch"]
                or fingerprint(key_path) != seal["key_sha256"]):
            raise ValueError(f"Unverified pack {name}")
        for row, answer, decision in zip(pack, key["answers"], receipt["results"], strict=True):
            if decision["decision"] is not None:
                rows.append((64, row["observations"], answer["lead"], answer["label"]))
    if len(rows) != 39:
        raise ValueError("Incomplete retired round 64")
    return rows


def challenge_rounds(through):
    numbers = []
    if through >= 66:
        numbers.extend(range(66, min(through, 69) + 1))
    if through >= 70:
        numbers.extend(range(70, min(through, 87) + 1))
    if through >= 88:
        numbers.extend(n for n in CLOSED_99 if n <= through)
    if through >= 100:
        numbers.extend(range(100, through + 1))
    return [n for n in numbers if n not in EXCLUDED]


def corpus(through):
    if through < 62 or through > 117 or through in EXCLUDED:
        raise ValueError("Unsupported training cutoff")
    data = list(training_data(62))
    extra = []
    if through >= 64:
        extra.extend(round64())
    extra.extend(row for number in challenge_rounds(through) for row in _checked_challenge(number))
    data = extend(data, extra)
    expected = {62: 2542, 80: 2776, 87: 2867, 99: 2997, 104: 3062, 115: 3205, 117: 3231}.get(through)
    if expected is not None and len(data) != expected:
        raise ValueError("Training cohort size changed")
    return data


def holdout(numbers=HOLDOUT):
    if any(n < 119 or n > 128 for n in numbers):
        raise ValueError("Holdout rounds start at 119")
    return [row for number in numbers for row in _checked_challenge(number)]


def assert_disjoint(train_rows, test_rows):
    seen = {normalized(dict(observations=row[1])) for row in train_rows}
    if any(normalized(dict(observations=row[1])) in seen for row in test_rows):
        raise ValueError("Holdout overlap")
