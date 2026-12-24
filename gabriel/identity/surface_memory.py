"""Case-scoped memory for interface coverage. Never grants access or stores page content."""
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

    def update(self, items, *, blind=False, steps=None):
        saved = {} if blind else self.read()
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
            saved["decisions"]["steps"] = steps
        saved = dict(sorted(saved.items(), key=lambda p: -p[1]["at"])[:512])
        with tempfile.NamedTemporaryFile(mode="w", dir=self.root, delete=False) as f:
            json.dump(dict(scope=self.scope, controls=saved), f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, self.path.with_suffix(".blind.json") if blind else self.path)

    def forget(self):
        self.path.unlink(missing_ok=True)
        self.path.with_suffix(".blind.json").unlink(missing_ok=True)
