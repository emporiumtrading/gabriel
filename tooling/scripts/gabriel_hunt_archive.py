"""Offline recovery for a single approved aggregate investigation."""
import json
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class HuntArchive:
    """Append encrypted records. The caller manages a separate local key."""

    max_receipts = None

    def __init__(self, root, case, origin, key, *, create):
        if not re.fullmatch("[a-f0-9]{32}", case) or len(key) != 32:
            raise ValueError("Invalid case or archive key")
        self.root = Path(root)
        info = self.root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Private operator-owned directory required")
        self.path = self.root / case
        self.case = case
        self.origin = origin
        self.cipher = AESGCM(key)
        self.writable = create is True
        self.position = 0
        if self.writable:
            self.path.mkdir(mode=0o700)
        info = self.path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Invalid archive directory")

    def context(self, index):
        return json.dumps(["gabriel-hunt-v1", self.case, self.origin, index]).encode()

    def _save(self, index, value):
        if not self.writable:
            raise ValueError("Read-only archive")
        body = json.dumps(value, separators=(",", ":")).encode()
        if len(body) > 850000:
            raise ValueError("Archive record too large")
        nonce = os.urandom(12)
        data = nonce + self.cipher.encrypt(nonce, body, self.context(index))
        target = self.path / str(index)
        tmp = self.path / ("." + uuid4().hex)
        with os.fdopen(
            os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _read(self, index):
        fd = os.open(
            self.path / str(index), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o077
                or not 28 <= info.st_size <= 850028
            ):
                raise ValueError("Invalid archive record")
            data = stream.read(850029)
        return json.loads(
            self.cipher.decrypt(data[:12], data[12:], self.context(index))
        )

    def continuation(self, case, origin, blocked):
        """A new archive can inherit only a finalized chain in this exact scope."""
        if self.writable or case != self.case or origin != self.origin:
            raise ValueError("Prior archive scope mismatch")
        data = self.recover()
        if (
            not data["terminal"]
            or not data["receipts"]
            or data["blocked"] != sorted(blocked)
        ):
            raise ValueError("Missing final record or changed exclusions")
        return data["receipts"]

    def begin(self, origin, image, blocked, *, inherited=0, priorities=None):
        if self.origin != origin or not re.fullmatch("sha256:[a-f0-9]{64}", image):
            raise ValueError("Archive scope mismatch")
        scope = dict(image=image, blocked=sorted(blocked))
        if inherited:
            scope["inherited"] = inherited
            scope["run"] = uuid4().hex
        if priorities is not None:
            from gabriel.identity.hunt_reasoning import check_priorities

            check_priorities(priorities, inherited)
            scope["priorities"] = priorities
        self._save("scope", scope)

    def save_focus(self, packet):
        """Write only verified selections, before the first guided search."""
        from gabriel.identity.hunt_reasoning import check_priorities

        check_priorities(packet, self.position)
        if packet["size"] != self.position or self._read("scope").get("inherited"):
            raise ValueError("Review must match the current fresh checkpoint")
        self._save("focus", packet)

    def append(self, receipt):
        index = self.position + 1
        if (self.max_receipts is not None and index > self.max_receipts) or receipt[
            "ref"
        ] != "Q" + str(index):
            raise ValueError("Out of order receipt")
        self._save(index, receipt)
        self.position = index

    def finish(self, report):
        if self.recover()["receipts"] != report["receipts"]:
            raise ValueError("Final receipt mismatch")
        terminal = dict(count=self.position, status=report["status"])
        if (self.path / "focus").exists():
            terminal["focused"] = True
        if report.get("local_comparisons"):
            from gabriel.identity.hunt_comparison import freeze

            terminal["comparisons_v1"] = freeze(
                report["receipts"], report["local_comparisons"]
            )
        if report.get("live_handoffs"):
            from tooling.scripts.gabriel_handoff import verified

            terminal["handoffs_v1"] = verified(report, report["live_handoffs"])
        if report.get("closing_review"):
            from gabriel.identity.hunt_brief import restore

            closing = report["closing_review"]
            if restore(report, closing["saved"]) != closing:
                raise ValueError("Closing review changed")
            terminal["closing_v1"] = closing["saved"]
        self._save("end", terminal)
        self.writable = False

    def recover(self):
        scope = self._read("scope")
        receipts = []
        indices = sorted(
            int(name) for name in os.listdir(self.path) if re.fullmatch("[0-9]+", name)
        )
        for index in indices:
            item = self._read(index)
            if index != len(receipts) + 1 or item["ref"] != "Q" + str(index):
                raise ValueError("Missing or reordered receipt")
            receipts.append(item)
        try:
            end = self._read("end")
        except FileNotFoundError:
            end = None
        if (self.path / "focus").exists():
            from gabriel.identity.hunt_reasoning import check_priorities

            if (
                "inherited" in scope
                or "priorities" in scope
                or (end and not end.get("focused"))
            ):
                raise ValueError("Unexpected specialist checkpoint")
            scope["priorities"] = self._read("focus")
            check_priorities(scope["priorities"], len(receipts))
        elif end and end.get("focused"):
            raise ValueError("Missing specialist checkpoint")
        if scope.get("inherited", 0) > len(receipts):
            raise ValueError("Incomplete inherited chain")
        if end and end["count"] != len(receipts):
            raise ValueError("Incomplete finalized archive")
        return dict(**scope, receipts=receipts, terminal=end)

    def replay(self, image, *, include_pending=False):
        """Rebuild from authenticated local tables. No browser or credentials."""
        import subprocess

        data = self.recover()
        if (
            not data["receipts"]
            or data["image"] != image
            or not re.fullmatch("sha256:[a-f0-9]{64}", image)
        ):
            raise ValueError("Missing receipts or incorrect pinned planner")
        script = (
            "import json,sys;from gabriel.identity.hunt_session import replay;"
            "data=json.load(sys.stdin);result=replay(data['receipts'],data['blocked'])"
        )
        if "priorities" in data and not data.get("inherited"):
            script = (
                "import json,sys;from gabriel.identity.hunt_session import replay;"
                "data=json.load(sys.stdin);result=replay(data['receipts'],data['blocked'],priorities=data['priorities'])"
            )
        if data.get("inherited"):
            args = ",priorities=data['priorities']" if "priorities" in data else ""
            script = (
                "import json,sys;from gabriel.identity.hunt_session import resume_review;"
                "data=json.load(sys.stdin);"
                f"report=resume_review(data['receipts'],data['blocked']{args}).report();"
                "result=dict(report,replayed=True)"
            )
        if include_pending:
            script += (
                ";from gabriel.identity.hunt_session import resume_review;"
                "h=resume_review(data['receipts'],data['blocked']);"
                "result['pending_refs']=[{k:t[k] for k in ('path','source','coverage','role') if k in t} "
                "for t in h.ranked_options().values()]"
            )
        script += ";print(json.dumps(result))"
        run = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "-i",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory=384m",
                "--cpus=1",
                "--entrypoint",
                "python",
                image,
                "-B",
                "-c",
                script,
            ],
            input=json.dumps(data),
            capture_output=True,
            text=True,
            timeout=90,
            check=True,
        )
        report = json.loads(run.stdout)
        if report["receipts"] != data["receipts"]:
            raise ValueError("Replay mismatch")
        if data["terminal"] and "comparisons_v1" in data["terminal"]:
            from gabriel.identity.hunt_comparison import rebuild, reassess

            report["local_comparisons"] = rebuild(
                report["receipts"], data["terminal"]["comparisons_v1"]
            )
            report["comparison_review"] = reassess(
                report["receipts"], report["local_comparisons"]
            )
        if data["terminal"] and "handoffs_v1" in data["terminal"]:
            from tooling.scripts.gabriel_handoff import verified

            report["live_handoffs"] = verified(report, data["terminal"]["handoffs_v1"])
        if data["terminal"] and "closing_v1" in data["terminal"]:
            from gabriel.identity.hunt_brief import restore

            report["closing_review"] = restore(report, data["terminal"]["closing_v1"])
        if data.get("inherited"):
            report["inherited"] = data["inherited"]
        if data["terminal"] is None or data["terminal"]["status"] == "incomplete":
            report["status"] = "incomplete"
            report["gaps"].append(
                "Recovered partial review. No new searches were sent."
            )
        return report

    def workbench_bundle(self, image, case_id, purpose):
        """Return sensitive JSON only for explicit import to one Workbench case."""
        from uuid import UUID

        scope = self.recover()
        if purpose not in {"investigation", "performance_test"} or scope["blocked"] != [
            "lineage"
        ]:
            raise ValueError("Unsupported review scope")
        case = str(UUID(str(case_id)))
        report = self.replay(image)
        return encode_bundle(
            report["receipts"],
            case,
            purpose,
            scope.get("run", self.case),
            inherited=scope.get("inherited", 0),
            priorities=scope.get("priorities"),
            comparisons=(scope.get("terminal") or {}).get("comparisons_v1"),
            handoffs=report.get("live_handoffs"),
            closing=(scope.get("terminal") or {}).get("closing_v1"),
        )


def encode_bundle(
    receipts,
    case,
    purpose,
    run,
    *,
    inherited=0,
    priorities=None,
    comparisons=None,
    handoffs=None,
    closing=None,
):
    """Store column names once per table when repeated keys would exceed intake."""
    data = dict(
        version="aggregate-review-v1",
        case=case,
        purpose=purpose,
        run=run,
        receipts=receipts,
    )

    def dump():
        return json.dumps(data, separators=(",", ":"))

    raw = dump()
    if priorities is not None:
        from gabriel.identity.hunt_reasoning import check_priorities

        check_priorities(priorities, inherited or len(receipts))
    if (
        closing is None
        and handoffs is None
        and comparisons is None
        and priorities is None
        and not inherited
        and len(raw) <= 128 * 1024
    ):
        return raw
    packed = []
    for receipt in receipts:
        rows = receipt["rows"]
        columns = sorted(rows[0]) if rows else []
        if any(sorted(row) != columns for row in rows):
            raise ValueError("Inconsistent table columns")
        packed.append(
            dict(
                receipt,
                columns=columns,
                rows=[[row[k] for k in columns] for row in rows],
            )
        )
    data.update(version="aggregate-review-v2", receipts=packed)
    if inherited:
        data.update(version="aggregate-review-v3", inherited=inherited)
        if priorities is not None:
            data["priorities"] = priorities
    elif priorities is not None:
        data.update(version="aggregate-review-v4", priorities=priorities)
    if comparisons is not None:
        if not priorities or not comparisons:
            raise ValueError("Comparison history needs specialist priorities")
        data.update(version="aggregate-review-v5", comparisons=comparisons)
    if handoffs is not None:
        if not priorities or not handoffs:
            raise ValueError("Handoffs require specialist priorities")
        data.update(
            version="aggregate-review-v6",
            handoffs=[dict(size=t["size"], requests=t["requests"]) for t in handoffs],
        )
    if closing is not None:
        if not priorities:
            raise ValueError("Closing review requires specialist priorities")
        data.update(version="aggregate-review-v7", closing=closing)
    raw = dump()
    if len(raw) > 128 * 1024:
        raise ValueError(
            "Review exceeds case evidence limit. Keep the full encrypted archive."
        )
    return raw
