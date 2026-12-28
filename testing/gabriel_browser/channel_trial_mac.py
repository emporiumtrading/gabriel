"""Run one generated extension trial with isolated local model queues on a Mac."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity.hermes_dispatch import serve
from tooling.scripts.gabriel_local_supervisor import Supervisor


def check_generation(reviewer):
    """Exercise the same structured reviewer before opening a room or model queues."""
    from tooling.scripts.gabriel_device_review import decide

    prompt = dict(
        task="Choose the reported sensor state.",
        observations=[
            dict(index=0, content="Sensor inventory"),
            dict(index=1, content="Sensor status is online"),
        ],
        options=[dict(index=i, answer=s) for i, s in enumerate(
            ("Online", "Offline", "Unknown", "Conflicting")
        )],
    )
    try:
        decide(reviewer, prompt)
    except subprocess.CalledProcessError as exc:
        reason = {
            2: "model unavailable",
            3: "on-device generation failed",
            4: "invalid request",
            5: "safety check declined",
            6: "context too large",
            7: "rate limited",
            8: "concurrent requests",
            9: "decoding failed",
        }.get(exc.returncode, "reviewer process failed")
    except subprocess.TimeoutExpired:
        reason = "reviewer timed out"
    except (OSError, ValueError):
        reason = "reviewer unavailable or invalid response"
    else:
        return
    raise SystemExit(f"Local model preflight failed ({reason}). No investigation started.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "variant",
        choices=[
            "audit-mixed",
            "audit-labels",
            "audit-sections",
            "audit-sections-control",
            "audit-sections-near",
            "audit-control",
            "resume-routes",
            "resume-checks",
            "resume-identity",
            "resume-team",
            "live-questions",
            "scoped-followup",
            "chained-followup",
            "restart-followup", "timeline-followup", "operation-restart", "operation-chain", "transfer-routing", "skill-routing",
            "remaining-questions",
            "new-assignments",
            "transfer-assignments",
            "audit-approved",
            "audit-denied",
            "audit-unrelated",
            "denied",
            "disputed",
            "blocked",
            "vault",
            "branching",
            "siblings",
            "path-delivered",
            "verify-same",
            "verify-different",
            "verify-decoys",
            "parallel-delivered",
            "separate-parents",
            "relay",
            "collision",
            "orphan",
            "ledger",
            "ledger-solo",
            "field-discovery",
            "field-challenge",
            "token-after",
            "token-parallel",
            "retry-access",
            "refused-access",
            "linked-access",
            "separate-access",
            "token-mixed",
            "token-before",
            "token-restored",
            "field-pivot",
            "field-dispute",
            "ledger-conflict",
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
    parser.add_argument("--role-order", nargs=13, default=[], help="Replay a resume-routes pairing")
    args = parser.parse_args()
    if args.role_order and args.variant != "resume-routes":
        parser.error("Role order applies only to resume-routes")
    check_generation(args.reviewer.resolve(strict=True))
    with (
        TemporaryDirectory(dir="/private/tmp") as reviews,
        TemporaryDirectory(dir="/private/tmp") as priority,
        TemporaryDirectory() as memory,
        Supervisor(args.image, args.model, memory, uuid4().hex, ["workbench"]) as agent,
    ):
        if args.variant in {"new-assignments", "transfer-assignments"}:
            from testing.gabriel_browser.assignment_exam import evaluate
            return evaluate(agent, transfer=args.variant == "transfer-assignments")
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
            if args.variant in {"resume-routes", "resume-checks", "resume-identity", "resume-team", "live-questions", "remaining-questions", "scoped-followup", "chained-followup", "restart-followup", "timeline-followup", "operation-restart", "operation-chain", "transfer-routing", "skill-routing"}:
                modes = {
                    "chained-followup": ["--chain"],
                    "restart-followup": ["--restart"],
                    "operation-restart": ["--restart"],
                    "resume-checks": ["--checks"],
                    "resume-identity": ["--identity"],
                    "resume-team": ["--team"],
                    "live-questions": ["--questions"],
                    "remaining-questions": ["--remaining"],
                }.get(args.variant, args.role_order)
                subprocess.run([
                    "docker", "run", "--rm", "--pull=never", "--network=none",
                    "--read-only", "--cap-drop=ALL", "--user", f"{os.getuid()}:{os.getgid()}",
                    "-v", priority + ":/queue", "-e", "GABRIEL_HERMES_QUEUE=/queue",
                    *(["-v", reviews + ":/reviews", "-e", "GABRIEL_DEVICE_QUEUE=/reviews"]
                      if args.variant in {"scoped-followup", "chained-followup", "restart-followup"} else []),
                    "-v", str(Path.cwd()) + ":/src:ro", "-w", "/src", "-e", "PYTHONPATH=/src",
                    "--entrypoint", "python", "gabriel-identity-tests:dev", "-B",
                    "testing/gabriel_browser/skill_routing.py" if args.variant == "skill-routing" else
                    "testing/gabriel_browser/transfer_routing.py" if args.variant == "transfer-routing" else
                    "testing/gabriel_browser/operation_chain.py" if args.variant == "operation-chain"
                    else "testing/gabriel_browser/timeline_followup.py" if args.variant in {"timeline-followup", "operation-restart"}
                    else "testing/gabriel_browser/scoped_followup.py" if args.variant in {"scoped-followup", "chained-followup", "restart-followup"}
                    else "testing/gabriel_browser/resume_routes.py", *modes,
                ], check=True)
                return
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
