"""Private operator-run Hermes bridge. No provider, browser handle or credential in Hermes."""
import json
from pathlib import Path
import re
import select
import subprocess
from urllib.parse import urlsplit

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.surface_memory import SurfaceMemory
from gabriel.identity.page_context import SECTIONS, section
from gabriel.hermes.local_supervisor import REVISION

ROOT = Path(__file__).resolve().parents[2]


ALLOWED = {"review " + part for part in SECTIONS} | {
    "review section",
    "inspect resource groups for file activity",
    "inspect access groups for identity activity",
}
WINDOW_OPTIONS = [
    "review ordered login with named destination",
    "review login with matching share activity",
]
ALLOWED.update(WINDOW_OPTIONS)
ALLOWED.update("delegate " + role for role in ROLES)
SIGNALS = frozenset(
    "audit_clear process_review explicit_auth registry process_access account_change failed_login process network file dns login other".split()
)


class Supervisor:
    def __init__(self, image, model, root, case, origins, *, blind=True):
        if (
            not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
            or not 1 <= len(origins) <= 8
        ):
            raise ValueError("Unverified runtime or tab count")
        self.origins = tuple(origins)
        self.model = str(Path(model).resolve(strict=True))
        self.memory = SurfaceMemory(root, case, json.dumps(sorted(origins)))
        self.blind = blind
        self.history = (
            [] if blind else self.memory.read().get("decisions", {}).get("steps", [])
        )
        if (
            type(self.history) is not list
            or len(self.history) > 32
            or any(type(v) is not str or v not in ALLOWED for v in self.history)
        ):
            raise ValueError("Invalid priority history")
        self.log = []
        self.worker = None
        self.image = image

    def _read(self, timeout):
        if not select.select([self.worker.stdout], [], [], timeout)[0]:
            raise TimeoutError("Hermes deadline")
        msg = json.loads(self.worker.stdout.readline(8193))
        if "error" in msg:
            raise RuntimeError("Native Hermes turn failed")
        return msg

    def _send(self, **packet):
        self.worker.stdin.write((json.dumps(packet) + "\n").encode())
        self.worker.stdin.flush()

    def __enter__(self):
        self.worker = subprocess.Popen(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "-i",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,size=128m",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory=1g",
                "--cpus=2",
                "-v",
                str(ROOT / "gabriel/hermes/local_supervisor.py") + ":/supervisor.py:ro",
                "--entrypoint",
                "/opt/hermes/.venv/bin/python",
                self.image,
                "-B",
                "/supervisor.py",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            bufsize=0,
        )
        try:
            if self._read(180) != {"ready": REVISION}:
                raise RuntimeError("Unexpected Hermes runtime")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *args):
        if self.worker:
            self.worker.stdin.close()
            try:
                self.worker.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.worker.terminate()
                self.worker.wait(timeout=8)
            self.worker.stdout.close()
            self.worker = None

    def choose(self, options, summary, check):
        check()
        if (
            not self.worker
            or (
                len(self.log) >= 60
                and not all(x.startswith("delegate ") for x in options)
            )
            or not 1 <= len(options) <= 20
        ):
            raise RuntimeError("Supervisor unavailable or budget reached")
        if not all(x in ALLOWED for x in options):
            raise ValueError("Invalid choice")
        recent = self.history[-6:]
        if not all(
            type(x) is str and re.fullmatch("[a-z0-9_ -]{1,72}", x) for x in recent
        ):
            raise ValueError("Invalid memory")

        # Use human-readable role names in the local model prompt.
        def label(value):
            return value.replace("_", " ") if value.startswith("delegate ") else value

        prompt = (
            "You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. Use only offered checks supported by evidence. Test alternative explanations and flag gaps. Recent priorities: "
            + ", ".join(recent)
            + ". "
            + summary
            + " Options: "
            + "; ".join(f"{i}: {label(x)}" for i, x in enumerate(options))
        )
        if len(prompt.encode()) > 5000:
            raise ValueError("Decision too large")
        self._send(prompt=prompt, count=len(options))
        if self._read(45) != {"inference": prompt}:
            raise RuntimeError("Unbound inference")
        try:
            check()
            answer = subprocess.run(
                [self.model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                timeout=45,
                check=True,
            ).stdout.strip()
            if not re.fullmatch("[0-9]{1,2}", answer) or int(answer) >= len(options):
                raise ValueError("Invalid on-device selection")
        except BaseException:
            # Discard a partially completed native exchange before another tab
            # can submit a prompt. No implicit choice on model failure.
            if self.worker and hasattr(self.worker, "stdin"):
                self.__exit__()
            raise
        self._send(index=int(answer))
        result = self._read(45)
        if type(result.get("decision")) is not int or result != {
            "decision": int(answer)
        }:
            raise RuntimeError("Decision mismatch")
        check()
        choice = options[int(answer)]
        if self.origins != ("workbench",):
            self.log.append(dict(selected=choice, options=options))
        if choice.startswith("delegate "):
            return int(answer)
        self.history = (self.history + [choice])[-32:]
        self.memory.update(
            [
                dict(
                    key="decisions",
                    kind="priority",
                    source=self.memory.scope,
                    destination=None,
                    visited=False,
                )
            ],
            blind=self.blind,
            steps=self.history,
        )
        return int(answer)

    def route(self, origin, queue, check):
        if origin not in self.origins or not all(section(origin, u) for u in queue):
            raise ValueError("Unapproved section")
        labels = [
            urlsplit(u).path.rstrip("/").split("/")[-1].lower() for u in queue[:20]
        ]
        options = [
            "review " + (label if label in SECTIONS else "section") for label in labels
        ]
        return self.choose(
            options, "Choose an unvisited view for telemetry coverage.", check
        )

    def stage(self, packet, check):
        check()
        if (
            set(packet["skills"]) != ROLES
            or any(type(n) is not int or n < 0 for n in packet["skills"].values())
            or (packet["signal"] is not None and packet["signal"] not in SIGNALS)
        ):
            raise ValueError("Unknown role or signal")
        choices = packet["supervision"]
        cited = packet.get("cited", [])
        if (
            type(cited) is not list
            or any(
                type(stage) is not str
                or stage not in choices
                or not stage.startswith("follow_open_")
                or stage.removeprefix("follow_open_") not in ROLES
                for stage in cited
            )
            or len(cited) != len(set(cited))
        ):
            raise ValueError("Invalid cited comparison")
        if len(choices) == 1:
            return choices[0]
        prefix = (
            "follow_open_"
            if choices and choices[0].startswith("follow_open_")
            else "follow_"
        )
        if choices and all(
            c.startswith(prefix) and c[len(prefix) :] in ROLES for c in choices
        ):
            options = ["delegate " + c[len(prefix) :] for c in choices]
            summary = ""
            if prefix == "follow_open_":
                counts = packet.get("comparisons")
                if type(counts) != dict or set(counts) != set(choices):
                    raise ValueError("Missing comparison counts")
                lines = []
                for stage in choices:
                    values = counts[stage]
                    if (
                        type(values) != list
                        or len(values) != 4
                        or any(type(x) != int or not 0 <= x <= 50000 for x in values)
                    ):
                        raise ValueError("Invalid comparison counts")
                    lines.append(
                        stage[len(prefix) :].replace("_", " ")
                        + ": "
                        + ", ".join(map(str, values))
                        + (" (specialist cited a related observation)" if stage in cited else "")
                    )
                summary = (
                    " Nearby tables with the same label on the device, prior windows on that device, previous checks by this role, new matches from those checks respectively. "
                    + "; ".join(lines)
                    + ". Nearby tables can overlap. Prefer cited rows when relevant. A citation is not corroboration. Seek new coverage."
                )
            return choices[
                self.choose(
                    options,
                    "Choose the next unresolved comparison. Options are ranked by new device coverage and evidence. Identity checks earlier activity, scoping checks later activity, hunting compares files and DNS before public connections, malware checks network after resources, triage follows flagged programs, and DFIR compares available outbound counters with public connections."
                    + summary,
                    check,
                )
            ]
        if choices == ["window", "share_window"]:
            return choices[
                self.choose(
                    WINDOW_OPTIONS,
                    "One identity review remains. Choose which destination has the best evidence for checking later activity. The share observation may coincide with the login.",
                    check,
                )
            ]
        if choices != ["resources", "access"]:
            raise ValueError("unexpected choices")
        missing = [k.replace("_", " ") for k, n in packet["skills"].items() if not n]
        summary = (
            "Observed lead: "
            + str(packet["signal"])
            + ". Roles missing evidence: "
            + ", ".join(missing)
            + ". Both checks are available. Access first can guide the resource check to a named login destination."
        )
        if not re.fullmatch("[a-zA-Z0-9_ :,.-]+", summary):
            raise ValueError("untrusted summary")
        return choices[
            self.choose(
                [
                    "inspect resource groups for file activity",
                    "inspect access groups for identity activity",
                ],
                summary,
                check,
            )
        ]

    def forget(self):
        self.memory.forget()
        self.history = []
        self.log = []


def workbench():
    """Run the private bridge for one Workbench installation, without network access."""
    import argparse
    import os
    from threading import Event
    from uuid import uuid4
    from gabriel.identity.hermes_dispatch import serve
    from tempfile import TemporaryDirectory

    parser = argparse.ArgumentParser(description=workbench.__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--queue", required=True, type=Path)
    args = parser.parse_args()
    info = args.queue.stat()
    if (
        args.queue.is_symlink()
        or not args.queue.is_dir()
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        parser.error("Use a private operator-owned queue directory")
    with TemporaryDirectory() as root, Supervisor(
        args.image, args.model, root, uuid4().hex, ["workbench"], blind=True
    ) as agent:
        print("Gabriel is ready for local Workbench delegation.", flush=True)
        serve(args.queue, agent, Event())


if __name__ == "__main__":
    workbench()
