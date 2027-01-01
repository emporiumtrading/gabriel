"""Run in the exact native, non-root supervisor image, without network."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess

PROVENANCE = Path("/usr/share/gabriel-sqlite")
PACKAGE = "sqlite-libs-3.56.0_pre20261216-r0"
COMMIT = "2f98790dd224128726c92a5771334d50fbab5f3a"
SOURCE_ID = "2026-12-16 18:52:40 bbbd431a20ffcc90d52cffd1e35eff7eeaef507b686aba88b1374b610bfd6377"
AMALGAMATION = {
    "sqlite3.c": "3ded791167e2349bfc502bc21cc43097c5a3c9ea93592bda206d1b3d19a1693f",
    "sqlite3.h": "9b25dddbd4ea919badec2317f7b8a3da80886ded795c72b2cd7bdbfc8b3bfd31",
}

assert os.getuid() == 10001
assert sqlite3.sqlite_version == "3.56.0"
assert not shutil.which("sqlite3")
for command in ("busybox", "sh", "ssl_client"):
    assert shutil.which(command) is None, command
for path in ("/bin/busybox", "/bin/sh", "/usr/bin/ssl_client"):
    assert not os.path.lexists(path), path
assert (PROVENANCE / "source-commit.txt").read_text().strip() == COMMIT
assert (PROVENANCE / "source-id.txt").read_text().strip() == SOURCE_ID
assert {name: digest for digest, name in
        (line.split() for line in (PROVENANCE / "amalgamation.sha256").read_text().splitlines())} == AMALGAMATION
lib = Path("/usr/lib/libsqlite3.so.0").resolve(strict=True)
digest, path = (PROVENANCE / "library.sha256").read_text().split()
assert Path("/") / path == lib
assert hashlib.sha256(lib.read_bytes()).hexdigest() == digest
assert PACKAGE in subprocess.check_output(["apk", "info", "--who-owns", str(lib)], text=True)
assert {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines()
        if "libsqlite3.so" in line} == {str(lib)}
assert not Path("/usr/lib/libsqlite3.so.3.53.4").exists()

db = sqlite3.connect(":memory:")
assert db.execute("select sqlite_source_id()").fetchone()[0] == SOURCE_ID
options = {row[0] for row in db.execute("pragma compile_options")}
assert {"ENABLE_FTS5", "ENABLE_SESSION", "ENABLE_PREUPDATE_HOOK", "SECURE_DELETE"} <= options
db.execute("create virtual table notes using fts5(body,prefix='2 3')")
db.executemany("insert into notes(body) values(?)", [("blue iris",), ("blue sky",), ("iris garden",)])
db.commit()
assert db.execute("select count(*) from notes where notes match 'blu*'").fetchone() == (2,)
assert db.execute("select rowid from notes where notes match 'NEAR(blue iris)'").fetchall() == [(1,)]
db.execute("delete from notes where rowid=1")
db.rollback()
assert db.execute("select count(*) from notes").fetchone() == (3,)
assert db.execute("pragma integrity_check").fetchone() == ("ok",)
print(json.dumps({"sqlite_source": SOURCE_ID, "package": PACKAGE, "library_sha256": digest,
                  "library": str(lib), "native_nonroot": True, "offline_transaction": "passed"}))
