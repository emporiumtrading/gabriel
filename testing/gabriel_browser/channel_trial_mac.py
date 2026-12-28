"""Run one generated extension trial with isolated local model queues on a Mac."""
import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity.hermes_dispatch import serve
from tooling.scripts.gabriel_local_supervisor import Supervisor


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "variant",
        choices=[
            "audit-mixed",
            "audit-labels",
            "audit-control",
            "audit-approved",
            "audit-denied",
            "audit-unrelated",
            "denied",
            "disputed",
            "blocked",
            "vault",
            "branching",
            "relay",
            "collision",
            "orphan",
            "sync",
            "retry",
            "shuffled",
            "reordered",
            "delivered",
            "mismatch",
            "refused",
            "permitted",
            *(
                "decision-" + case
                for case in (
                    "permitted",
                    "delivered",
                    "mismatch",
                    "refused",
                    "unverified",
                )
            ),
        ],
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--reviewer", required=True, type=Path)
    args = parser.parse_args()
    with (
        TemporaryDirectory(dir="/private/tmp") as reviews,
        TemporaryDirectory(dir="/private/tmp") as priority,
        TemporaryDirectory() as memory,
        Supervisor(args.image, args.model, memory, uuid4().hex, ["workbench"]) as agent,
    ):
        stop = Event()
        thread = Thread(target=serve, args=(Path(priority), agent, stop))
        service = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "tooling/scripts/gabriel_device_review.py",
                reviews,
                args.reviewer.resolve(strict=True),
            ]
        )
        try:
            thread.start()
            subprocess.run(
                [
                    "node",
                    "testing/gabriel_browser/channel_trial.mjs",
                    args.variant,
                    reviews,
                    priority,
                ],
                check=True,
            )
        finally:
            stop.set()
            service.terminate()
            service.wait()
            thread.join()


if __name__ == "__main__":
    main()
