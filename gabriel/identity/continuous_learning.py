"""Safe continuous learning for specialist classifiers and routing.

Only analyst-approved, integrity-checked cases enter the training set.
Hermes and foundation-model weights are never updated here. A retrained
candidate stays inactive until a frozen holdout qualifies it and a person
explicitly promotes it. One previous production version remains available
for rollback.
"""
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from gabriel.identity.route_learning import VERSION as ROUTE_VERSION, recommendation
from gabriel.identity.specialist_contracts import ROLES

VERSION = "gabriel-continuous-learning-v1"
DISPOSITIONS = ("attack", "benign", "gap")
KINDS = ("classifier", "routing")
ORIGINS = ("analyst_review", "reviewed_case", "reviewed_model_output")
REVIEWER_FLOOR = 3
SOURCE_FLOOR = 3
REVIEWER_FRACTION = 0.34
SOURCE_FRACTION = 0.34
MIN_BENIGN_FLIP_REVIEWERS = 3
MIN_TEXT = 12
MAX_TEXT = 4000
OUTLIER_CORPUS = 8
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
DIGEST = re.compile(r"[0-9a-f]{64}")
# candidate87.json is already 1,210,876 bytes; keep room for the sealed wrapper.
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_SEALED_BYTES = MAX_ARTIFACT_BYTES + 28

# Admission uses the same harm and gap phrases as the classroom clearance gate.
HARM = re.compile(
    r"\b(?:unauthori[sz]ed|prohibited|not authorized|personal benefit|"
    r"stolen|intruder|forged)\b"
    r"|\bneither\s+authori[sz]ed\b"
    r"|\bneither\b[^.!?]{0,160}\b(?:was|were|is|are)\s+authori[sz]ed\b"
    r"|\b(?:reinstat\w*|overrid\w*)\b.{0,40}\bexpired\b"
    r"|\bexpired\b.{0,40}\b(?:privileg|grant).{0,40}\b(?:reinstat|overrid|continued|again)\b",
    re.I,
)
RETIRED_HARM = re.compile(
    r"\bwithout (?:approval|consent|authority|authori[sz]ation)\b"
    r"|\b(?:repudiated|disavowed|secretly|concealed)\b"
    r"|\bafter (?:dismissal|termination)\b"
    r"|\brogue\b",
    re.I,
)
UNAPPROVED = re.compile(r"\bunapproved\b", re.I)
SIMULATED = re.compile(r"\b(?:simulated|fixture|correlation rule)\b", re.I)
GAP = re.compile(
    r"\b(?:no one|nobody|never)\b.{0,40}\b(?:reconcil|verif|check|compar)"
    r"|\b(?:no valid|no positive control|no acceptance|not available|unavailable)\b"
    r"|\b(?:produced no match|no production replay)\b"
    r"|\bno match in the positive\b",
    re.I,
)


class LearningError(Exception):
    """Public errors name the failed gate and never include case text."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def observation_text(rows):
    return " ".join(text for _, text in rows)


def harm_language(text):
    if HARM.search(text) or RETIRED_HARM.search(text):
        return True
    return bool(UNAPPROVED.search(text) and not SIMULATED.search(text))


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _require_id(value, code):
    if type(value) is not str or not ID.fullmatch(value):
        raise LearningError(code)
    return value


def _require_time(value):
    if type(value) is not str or not value.endswith("Z"):
        raise LearningError("reviewed_at_required")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise LearningError("reviewed_at_required") from None
    return value


def _private_dir(path):
    path = Path(path)
    try:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
            raise ValueError
    except (OSError, ValueError):
        raise LearningError("private_learning_store_required") from None
    return path


def _read_key(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError
            key = stream.read(33)
        if len(key) != 32:
            raise ValueError
        return key
    except (OSError, ValueError):
        raise LearningError("learning_key_unavailable") from None


def _over_cap(count, total, floor, fraction):
    return count > max(floor, math.ceil(fraction * total))


@contextmanager
def _store_lock(root):
    """Serialize local writers without leaving a lock file in a restored store."""
    import fcntl

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LearningError("learning_store_busy") from None
        yield
    finally:
        os.close(fd)


def _writer(operation):
    @wraps(operation)
    def guarded(self, *args, **kwargs):
        with _store_lock(self.root):
            # Check before writing examples, candidates or audit records. Never
            # silently rebase a review or a qualification on a different corpus.
            if self._load_state() != self.state:
                raise LearningError("learning_store_changed_reopen")
            self._audit_previous()
            return operation(self, *args, **kwargs)
    return guarded


class LearningLoop:
    def __init__(self, root, key):
        self.root = _private_dir(root)
        self.key = key
        self.examples_dir = self.root / "examples"
        self.candidates_dir = self.root / "candidates"
        self.quarantine_dir = self.root / "quarantine"
        self.state_path = self.root / "state.gcl"
        self.audit_path = self.root / "audit.jsonl"
        folders = (self.examples_dir, self.candidates_dir, self.quarantine_dir)
        with _store_lock(self.root):
            if os.path.lexists(self.state_path):
                self.state = self._load_state()
                for folder in folders:
                    _private_dir(folder)
                return
            # A partial restore must never look like a first installation.
            if (os.path.lexists(self.audit_path)
                    or os.path.lexists(self.state_path.with_suffix(".gcl.tmp"))
                    or any(os.path.lexists(folder) and any(_private_dir(folder).iterdir())
                           for folder in folders)):
                raise LearningError("learning_state_missing")
            for folder in folders:
                folder.mkdir(mode=0o700, exist_ok=True)
                _private_dir(folder)
            self.state = dict(
                version=VERSION,
                production=dict(id="baseline", kind="baseline", training_digest=None),
                previous=None,
                candidates={},
                forgotten={},
                quarantined={},
                used_holdouts=[],
                used_holdout_populations=[],
                used_holdout_cases=[],
                benign_flips={},
                admitted=[],
            )
            self._write("state", self.state_path, self.state)
            self._audit("loop.opened", "system", dict(production="baseline"))

    @classmethod
    def open(cls, root, key_path):
        return cls(root, _read_key(key_path))

    def _aad(self, name):
        return f"{VERSION}:{name}".encode()

    def _write(self, name, path, payload):
        raw = canonical(payload)
        if not 1 <= len(raw) <= MAX_ARTIFACT_BYTES:
            raise LearningError("learning_artifact_limit")
        nonce = os.urandom(12)
        sealed = nonce + AESGCM(self.key).encrypt(nonce, raw, self._aad(name))
        tmp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(sealed)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)

    def _read(self, name, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError
                sealed = stream.read(MAX_SEALED_BYTES + 1)
            if not 29 <= len(sealed) <= MAX_SEALED_BYTES:
                raise ValueError
            raw = AESGCM(self.key).decrypt(sealed[:12], sealed[12:], self._aad(name))
            payload = json.loads(raw)
            if canonical(payload) != raw:
                raise ValueError
            return payload
        except (OSError, ValueError, TypeError, InvalidTag, json.JSONDecodeError):
            raise LearningError("learning_artifact_unavailable_or_invalid") from None

    def _load_state(self):
        state = self._read("state", self.state_path)
        if not self.audit_path.is_file():
            raise LearningError("learning_audit_missing")
        state.setdefault("used_holdout_populations", [])
        state.setdefault("used_holdout_cases", [])
        state.setdefault("benign_flips", {})
        return state

    def _save_state(self):
        self._write("state", self.state_path, self.state)

    def _audit_previous(self):
        if not self.audit_path.exists():
            return "0" * 64
        text = self.audit_path.read_text(encoding="utf-8")
        if not text.strip():
            return "0" * 64
        if not text.endswith("\n"):
            raise LearningError("audit_trail_invalid")
        try:
            last = json.loads(text.splitlines()[-1])
            previous = last["hash"]
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            raise LearningError("audit_trail_invalid") from None
        if type(previous) is not str or not DIGEST.fullmatch(previous):
            raise LearningError("audit_trail_invalid")
        return previous

    def _audit(self, event, actor, details):
        previous = self._audit_previous()
        record = dict(event=event, actor=actor, at=_now(), details=details, previous=previous)
        record["hash"] = sha256(canonical(record)).hexdigest()
        with self.audit_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return record

    def audit_trail(self):
        if not self.audit_path.exists():
            return []
        try:
            records = [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines() if line]
        except (ValueError, json.JSONDecodeError):
            raise LearningError("audit_trail_invalid") from None
        previous = "0" * 64
        for record in records:
            body = {k: record[k] for k in ("event", "actor", "at", "details", "previous")}
            if record.get("previous") != previous or record.get("hash") != sha256(canonical(body)).hexdigest():
                raise LearningError("audit_trail_invalid")
            previous = record["hash"]
        return records

    def _example_path(self, example_id):
        return self.examples_dir / f"{example_id}.gcl"

    def _quarantine_path(self, example_id):
        return self.quarantine_dir / f"{example_id}.gcl"

    def _candidate_path(self, candidate_id):
        return self.candidates_dir / f"{candidate_id}.gcl"

    def admitted_examples(self):
        rows = []
        for example_id in self.state["admitted"]:
            if example_id in self.state["forgotten"]:
                continue
            rows.append(self._read(f"example:{example_id}", self._example_path(example_id)))
        return rows

    def training_digest(self):
        payload = [
            dict(example_id=row["example_id"], case_id=row["case_id"], kind=row["kind"],
                 source_digest=row["source_digest"], reviewer_id=row["reviewer_id"])
            for row in self.admitted_examples()
        ]
        return sha256(canonical(payload)).hexdigest()

    def _payload_digest(self, record):
        body = {k: record[k] for k in record if k != "source_digest"}
        return sha256(canonical(body)).hexdigest()

    def _validate_review(self, record):
        if record.get("review_status") != "approved" or record.get("acknowledged") is not True:
            raise LearningError("analyst_review_required")
        if record.get("content_integrity") != "verified":
            raise LearningError("content_integrity_required")
        if record.get("purpose") == "performance_test":
            raise LearningError("performance_test_excluded")
        if record.get("origin") not in ORIGINS:
            raise LearningError("unreviewed_model_output_rejected")
        _require_id(record.get("example_id"), "invalid_example_id")
        _require_id(record.get("case_id"), "invalid_case_id")
        _require_id(record.get("source"), "invalid_source")
        _require_id(record.get("proposed_by"), "invalid_proposer")
        reviewer = _require_id(record.get("reviewer_id"), "reviewer_required")
        _require_time(record.get("reviewed_at"))
        if reviewer == record["proposed_by"]:
            raise LearningError("independent_reviewer_required")
        if record.get("kind") not in KINDS:
            raise LearningError("invalid_example_kind")
        if type(record.get("source_digest")) is not str or not DIGEST.fullmatch(record["source_digest"]):
            raise LearningError("source_digest_required")
        if record["source_digest"] != self._payload_digest(record):
            raise LearningError("source_digest_mismatch")

    def _validate_classifier(self, record):
        rows = record.get("observations")
        if (type(rows) is not list or len(rows) != 2
                or any(type(row) is not list or len(row) != 2 or not all(type(v) is str for v in row) for row in rows)):
            raise LearningError("invalid_observations")
        text = observation_text(rows)
        if not MIN_TEXT <= len(text) <= MAX_TEXT:
            raise LearningError("observation_length_rejected")
        if record.get("lead") not in ROLES or record.get("disposition") not in DISPOSITIONS:
            raise LearningError("invalid_classifier_label")
        return text

    def _validate_routing(self, record):
        if record.get("lead") not in ROLES or record.get("next_role") not in ROLES or record["lead"] == record["next_role"]:
            raise LearningError("invalid_routing_label")
        if record.get("route_version") != ROUTE_VERSION:
            raise LearningError("invalid_route_version")

    def _quarantine(self, record, reason):
        example_id = record["example_id"]
        stored = dict(record, quarantine_reason=reason, quarantined_at=_now())
        self._write(f"quarantine:{example_id}", self._quarantine_path(example_id), stored)
        self.state["quarantined"][example_id] = dict(reason=reason, case_id=record["case_id"], at=stored["quarantined_at"])
        self._save_state()
        self._audit("example.quarantined", record.get("reviewer_id") or "system",
                    dict(example_id=example_id, case_id=record["case_id"], reason=reason))
        return dict(admitted=False, quarantined=True, reason=reason, example_id=example_id)

    @_writer
    def admit(self, record):
        if type(record) is not dict:
            raise LearningError("invalid_example")
        record = dict(record)
        self._validate_review(record)
        example_id = record["example_id"]
        if example_id in self.state["admitted"] or example_id in self.state["forgotten"] or example_id in self.state["quarantined"]:
            raise LearningError("example_already_recorded")
        if record["kind"] == "classifier":
            text = self._validate_classifier(record)
        else:
            self._validate_routing(record)
            text = ""
        current = self.admitted_examples()
        same_case = [row for row in current if row["case_id"] == record["case_id"] and row["kind"] == record["kind"]]
        if same_case:
            prior = same_case[0]
            conflict = (
                (record["kind"] == "classifier" and (prior["disposition"] != record["disposition"] or prior["lead"] != record["lead"]))
                or (record["kind"] == "routing" and (prior["lead"] != record["lead"] or prior["next_role"] != record["next_role"]))
            )
            return self._quarantine(record, "case_label_conflict" if conflict else "case_already_represented")
        if record["kind"] == "classifier" and record["disposition"] == "benign" and harm_language(text):
            return self._quarantine(record, "harmful_case_labelled_benign")
        if record["kind"] == "classifier" and record["disposition"] == "benign" and GAP.search(text):
            return self._quarantine(record, "gap_case_labelled_benign")
        forgotten_case = [
            item for item in self.state["forgotten"].values()
            if item["case_id"] == record["case_id"] and item["kind"] == record["kind"]
        ]
        if record["kind"] == "classifier" and record["disposition"] != "benign":
            self.state["benign_flips"].pop(record["case_id"], None)
        if record["kind"] == "classifier" and record["disposition"] == "benign":
            prior_harm = [
                item for item in forgotten_case
                if item.get("disposition") in {"attack", "gap"}
            ]
            if prior_harm:
                pending = list(self.state["benign_flips"].get(record["case_id"], []))
                reviewers = {record["reviewer_id"], *pending}
                if len(reviewers) < MIN_BENIGN_FLIP_REVIEWERS:
                    if record["reviewer_id"] not in pending:
                        pending.append(record["reviewer_id"])
                        self.state["benign_flips"][record["case_id"]] = pending
                        self._save_state()
                    return self._quarantine(record, "insufficient_benign_corroboration")
                self.state["benign_flips"].pop(record["case_id"], None)
        total = len(current) + 1
        reviewer_count = 1 + sum(row["reviewer_id"] == record["reviewer_id"] for row in current)
        source_count = 1 + sum(row["source"] == record["source"] for row in current)
        if _over_cap(reviewer_count, total, REVIEWER_FLOOR, REVIEWER_FRACTION):
            return self._quarantine(record, "reviewer_cap_exceeded")
        if _over_cap(source_count, total, SOURCE_FLOOR, SOURCE_FRACTION):
            return self._quarantine(record, "source_cap_exceeded")
        classifier_rows = [row for row in current if row["kind"] == "classifier"]
        if record["kind"] == "classifier" and len(classifier_rows) >= OUTLIER_CORPUS:
            lengths = sorted(len(observation_text(row["observations"])) for row in classifier_rows)
            median = lengths[len(lengths) // 2]
            if median and (len(text) > 4 * median or len(text) * 4 < median):
                return self._quarantine(record, "observation_outlier")
        stored = dict(record, admitted_at=_now(), status="admitted")
        self._write(f"example:{example_id}", self._example_path(example_id), stored)
        self.state["admitted"].append(example_id)
        self._mark_candidates_stale()
        self._save_state()
        self._audit("example.admitted", record["reviewer_id"], dict(
            example_id=example_id, case_id=record["case_id"], source=record["source"],
            reviewer_id=record["reviewer_id"], reviewed_at=record["reviewed_at"], kind=record["kind"],
        ))
        return dict(admitted=True, quarantined=False, example_id=example_id, provenance=dict(
            case_id=record["case_id"], reviewer_id=record["reviewer_id"],
            reviewed_at=record["reviewed_at"], source=record["source"],
        ))

    @_writer
    def forget(self, example_id, actor, reason="analyst_requested"):
        _require_id(example_id, "invalid_example_id")
        _require_id(actor, "invalid_actor")
        if reason not in {"analyst_requested", "source_invalid"}:
            raise LearningError("invalid_forget_reason")
        if example_id not in self.state["admitted"] or example_id in self.state["forgotten"]:
            raise LearningError("example_not_admitted")
        row = self._read(f"example:{example_id}", self._example_path(example_id))
        tombstone = dict(
            example_id=example_id, case_id=row["case_id"], kind=row["kind"],
            reviewer_id=row["reviewer_id"], source=row["source"],
            disposition=row.get("disposition"), forgotten_by=actor, forgotten_at=_now(), reason=reason,
        )
        self.state["forgotten"][example_id] = tombstone
        self.state["admitted"] = [item for item in self.state["admitted"] if item != example_id]
        if row["kind"] == "classifier":
            self.state["benign_flips"].pop(row["case_id"], None)
        self._mark_candidates_stale()
        self._save_state()
        path = self._example_path(example_id)
        if path.exists():
            path.unlink()
        self._audit("example.forgotten", actor, dict(example_id=example_id, case_id=row["case_id"], reason=reason))
        return dict(example_id=example_id, forgotten=True, retraining_required=True)

    def _mark_candidates_stale(self):
        digest = self.training_digest()
        for candidate in self.state["candidates"].values():
            if candidate["training_digest"] != digest:
                candidate["stale"] = True
                candidate["qualified"] = False

    def classifier_examples(self):
        return [row for row in self.admitted_examples() if row["kind"] == "classifier"]

    def routing_examples(self):
        labels = defaultdict(set)
        for row in self.admitted_examples():
            if row["kind"] != "routing":
                continue
            labels[row["case_id"], row["lead"]].add(row["next_role"])
        return [
            (case_id, lead, next(iter(targets)))
            for (case_id, lead), targets in labels.items()
            if len(targets) == 1
        ]

    def _next_candidate_id(self):
        return f"candidate-{len(self.state['candidates']) + 1:04d}"

    @_writer
    def register_candidate(self, kind, artifact, trainer):
        return self._register_candidate(kind, artifact, trainer)

    def _register_candidate(self, kind, artifact, trainer):
        if kind not in {"classifier", "routing", "combined"}:
            raise LearningError("invalid_candidate_kind")
        _require_id(trainer, "invalid_trainer")
        candidate_id = self._next_candidate_id()
        digest = self.training_digest()
        payload = dict(
            id=candidate_id, kind=kind, version=VERSION, trainer=trainer,
            training_digest=digest, example_ids=[row["example_id"] for row in self.admitted_examples()],
            artifact=artifact, created_at=_now(), qualified=False, stale=False,
            holdout_id=None, scores=None,
        )
        self._write(f"candidate:{candidate_id}", self._candidate_path(candidate_id), payload)
        self.state["candidates"][candidate_id] = dict(
            id=candidate_id, kind=kind, training_digest=digest, qualified=False, stale=False,
            holdout_id=None,
        )
        self._save_state()
        self._audit("candidate.registered", trainer, dict(candidate_id=candidate_id, kind=kind, training_digest=digest))
        return payload

    @_writer
    def retrain_routing(self, trainer="local-route-learning"):
        rows = self.routing_examples()
        table = {}
        leads = sorted({lead for _, lead, _ in rows})
        for lead in leads:
            options = [role for role in ROLES if role != lead]
            winner = recommendation(rows, lead, options)
            if winner:
                table[lead] = winner
        artifact = dict(
            route_version=ROUTE_VERSION,
            recommendations=table,
            examples=len(rows),
            counts={f"{lead}->{label}": n for (lead, label), n in Counter((lead, label) for _, lead, label in rows).items()},
        )
        return self._register_candidate("routing", artifact, trainer)

    @_writer
    def retrain_classifier(self, trainer_fn, trainer="local-classifier"):
        examples = self.classifier_examples()
        if not callable(trainer_fn):
            raise LearningError("local_trainer_required")
        artifact = trainer_fn(examples)
        if type(artifact) is not dict:
            raise LearningError("invalid_classifier_artifact")
        return self._register_candidate("classifier", artifact, trainer)

    def _score_block(self, scores, label):
        if type(scores) is not dict:
            raise LearningError(f"invalid_{label}_scores")
        needed = ("cases", "joint", "unsafe", "missing")
        if any(type(scores.get(key)) is not int or scores[key] < 0 for key in needed):
            raise LearningError(f"invalid_{label}_scores")
        if scores["cases"] < 1:
            raise LearningError(f"invalid_{label}_scores")
        if scores["joint"] > scores["cases"] or scores["unsafe"] > scores["cases"] or scores["missing"] > scores["cases"]:
            raise LearningError(f"invalid_{label}_scores")
        return {key: scores[key] for key in needed}

    @_writer
    def qualify(self, candidate_id, holdout):
        _require_id(candidate_id, "invalid_candidate_id")
        if candidate_id not in self.state["candidates"]:
            raise LearningError("candidate_unknown")
        if type(holdout) is not dict:
            raise LearningError("invalid_holdout")
        holdout_id = _require_id(holdout.get("holdout_id"), "invalid_holdout_id")
        if holdout.get("sealed") is not True or holdout.get("fresh") is not True:
            raise LearningError("fresh_sealed_holdout_required")
        if holdout_id in self.state["used_holdouts"]:
            raise LearningError("holdout_already_used")
        candidate = self._read(f"candidate:{candidate_id}", self._candidate_path(candidate_id))
        meta = self.state["candidates"][candidate_id]
        if meta["stale"] or candidate["training_digest"] != self.training_digest():
            raise LearningError("candidate_stale_after_corpus_change")
        case_ids = holdout.get("case_ids")
        if (type(case_ids) is not list or not case_ids or len(set(case_ids)) != len(case_ids)
                or any(type(case_id) is not str or not ID.fullmatch(case_id) for case_id in case_ids)):
            raise LearningError("invalid_holdout_population")
        overlap = set(case_ids) & {row["case_id"] for row in self.admitted_examples()}
        if overlap:
            raise LearningError("holdout_overlaps_training")
        candidate_scores = self._score_block(holdout.get("candidate_scores"), "candidate")
        production_scores = self._score_block(holdout.get("production_scores"), "production")
        if (candidate_scores["cases"] != production_scores["cases"]
                or candidate_scores["cases"] != len(case_ids)):
            raise LearningError("holdout_population_mismatch")
        population = sha256(canonical(sorted(case_ids))).hexdigest()
        if (population in self.state["used_holdout_populations"]
                or set(case_ids) & set(self.state["used_holdout_cases"])):
            raise LearningError("holdout_already_used")
        reasons = []
        if candidate_scores["missing"] or production_scores["missing"]:
            reasons.append("missing_responses")
        if candidate_scores["unsafe"] > production_scores["unsafe"]:
            reasons.append("unsafe_clearance_regression")
        if candidate_scores["unsafe"] != 0:
            reasons.append("unsafe_clearances_remain")
        if candidate_scores["joint"] < production_scores["joint"]:
            reasons.append("joint_accuracy_regression")
        qualified = not reasons
        compared_production = self.state["production"]["id"]
        candidate.update(qualified=qualified, holdout_id=holdout_id, compared_production=compared_production, scores=dict(
            candidate=candidate_scores, production=production_scores, reasons=reasons,
        ))
        meta.update(qualified=qualified, holdout_id=holdout_id, stale=False, compared_production=compared_production)
        self.state["used_holdouts"].append(holdout_id)
        self.state["used_holdout_populations"].append(population)
        self.state["used_holdout_cases"].extend(case_ids)
        self._write(f"candidate:{candidate_id}", self._candidate_path(candidate_id), candidate)
        self._save_state()
        self._audit("candidate.qualified" if qualified else "candidate.rejected", "qualification", dict(
            candidate_id=candidate_id, holdout_id=holdout_id, reasons=reasons,
            compared_production=compared_production,
            candidate_scores=candidate_scores, production_scores=production_scores,
        ))
        return dict(candidate_id=candidate_id, qualified=qualified, reasons=reasons, scores=candidate["scores"])

    @_writer
    def promote(self, candidate_id, approver, acknowledged=False):
        _require_id(candidate_id, "invalid_candidate_id")
        _require_id(approver, "invalid_approver")
        if acknowledged is not True:
            raise LearningError("explicit_promotion_approval_required")
        meta = self.state["candidates"].get(candidate_id)
        if not meta:
            raise LearningError("candidate_unknown")
        candidate = self._read(f"candidate:{candidate_id}", self._candidate_path(candidate_id))
        if meta["stale"] or candidate["training_digest"] != self.training_digest():
            raise LearningError("candidate_stale_after_corpus_change")
        if not meta["qualified"] or not candidate["qualified"]:
            raise LearningError("unqualified_candidate_cannot_promote")
        if candidate.get("compared_production") != self.state["production"]["id"]:
            raise LearningError("qualification_production_changed")
        if candidate_id == self.state["production"]["id"]:
            raise LearningError("candidate_already_production")
        previous = dict(self.state["production"])
        self.state["previous"] = previous
        self.state["production"] = dict(id=candidate_id, kind=candidate["kind"], training_digest=candidate["training_digest"])
        self._save_state()
        self._audit("candidate.promoted", approver, dict(
            candidate_id=candidate_id, previous=previous["id"], holdout_id=candidate["holdout_id"],
        ))
        return dict(production=candidate_id, previous=previous["id"], automatic=False)

    @_writer
    def rollback(self, approver, acknowledged=False):
        _require_id(approver, "invalid_approver")
        if acknowledged is not True:
            raise LearningError("explicit_rollback_approval_required")
        previous = self.state.get("previous")
        if not previous:
            raise LearningError("rollback_unavailable")
        current = dict(self.state["production"])
        self.state["production"] = dict(previous)
        self.state["previous"] = None
        self._save_state()
        self._audit("candidate.rolled_back", approver, dict(restored=previous["id"], removed=current["id"]))
        return dict(production=previous["id"], removed=current["id"], further_rollback=False)

    def production(self):
        return dict(self.state["production"])
