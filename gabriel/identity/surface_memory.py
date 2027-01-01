"""Case-scoped memory for interface coverage. Never grants access or stores page content."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import time

TTL = 7 * 86400


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class SurfaceMemory:
    def __init__(self, root, case, origin):
        self.root = Path(root)
        if not case or not origin:
            raise ValueError("missing scope")
        self.root.mkdir(mode=0o700, exist_ok=True)
        st = self.root.lstat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.getuid()
            or st.st_mode & 0o077
        ):
            raise ValueError("Private local directory required")
        self.scope = fingerprint(json.dumps([case, origin]))
        self.path = self.root / (self.scope + ".json")

    def read(self):
        if not self.path.exists():
            return {}
        st = self.path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_size > 256000
            or st.st_uid != os.getuid()
            or st.st_mode & 0o077
        ):
            raise ValueError("Untrusted map")
        value = json.loads(self.path.read_text())
        if value["scope"] != self.scope:
            raise ValueError("Scope changed")
        now = time.time()
        return {k: v for k, v in value["controls"].items() if 0 <= now - v["at"] < TTL}

    @contextmanager
    def _writer(self):
        # The file inode changes at rename. Lock the private directory instead.
        import fcntl
        fd = os.open(self.root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
            os.fsync(fd)
        finally:
            os.close(fd)

    def update(self, items, *, blind=False, steps=None):
        with self._writer():
            self._update(items, blind=blind, steps=steps)

    def _update(self, items, *, blind, steps):
        saved = {} if blind else self.read()
        previous = saved.get("decisions", {}).get("steps", [])
        now = time.time()
        for item in items:
            key = item["key"]
            prior = saved.get(key, {})
            saved[key] = dict(
                at=now,
                seen=prior.get("seen", 0) + 1,
                visited=bool(item["visited"] or prior.get("visited")),
                kind=item["kind"],
                source=item["source"],
                destination=item["destination"],
                attempts=prior.get("attempts", 0) + int(item.get("attempted", False)),
                changed=bool(item.get("changed") or prior.get("changed")),
            )
        if steps is not None:
            if not steps:
                raise ValueError("Empty priority checkpoint")
            # Only the final step is new. Another writer may have advanced
            # the checkpoint while this model was considering its options.
            saved["decisions"]["steps"] = steps if blind else (previous + [steps[-1]])[-32:]
        saved = dict(sorted(saved.items(), key=lambda p: -p[1]["at"])[:512])
        payload = json.dumps(dict(scope=self.scope, controls=saved)).encode()
        if len(payload) > 256000:
            raise ValueError("Checkpoint exceeds read limit")
        stream = tempfile.NamedTemporaryFile(mode="wb", dir=self.root, delete=False)
        temporary = Path(stream.name)
        try:
            with stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path.with_suffix(".blind.json") if blind else self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def forget(self):
        with self._writer():
            self.path.unlink(missing_ok=True)
            self.path.with_suffix(".blind.json").unlink(missing_ok=True)
