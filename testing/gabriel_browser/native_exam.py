"""Run the sealed classroom through actual isolated Hermes sessions."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from . import incident_classroom as classroom, steady_exam
from .blind_series import fingerprint
from .focus_report import DIRECTORY
from tooling.scripts.gabriel_native_team import NativeTeam


@dataclass(frozen=True)
class Reviewer:
    path: Path
    team: NativeTeam
    role: str = "supervisor"

    @property
    def name(self):
        return self.path.name

    def read_bytes(self):
        return self.path.read_bytes()

    def for_role(self, role):
        return Reviewer(self.path,self.team,role)

    def hermes_review(self, payload):
        def generate(p):
            return original(self.path, p["task"],
                            [(v["time"],v["content"]) for v in p["observations"]],
                            p["missing"], [o["answer"] for o in p["options"]])
        try:
            return self.team.select(self.role, payload, generate)
        except (ValueError,RuntimeError,OSError,EOFError):
            return None,None


# Keep the existing retry policy inside the single-flight transport lock.
original = classroom.infer


def binding(image):
    root=Path(__file__).resolve().parents[2]
    return dict(image=image, files={name:fingerprint(root/name) for name in (
        "testing/gabriel_browser/native_exam.py","tooling/scripts/gabriel_native_team.py",
        "tooling/scripts/gabriel_local_supervisor.py","gabriel/hermes/local_supervisor.py",
        "testing/gabriel_browser/steady_exam.py","testing/gabriel_browser/guarded_exam.py")})


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model",type=Path)
    parser.add_argument("waves",type=int,nargs="+")
    args=parser.parse_args()
    prefix=DIRECTORY/f"native-{args.waves[0]}-{args.waves[-1]}"
    seal=binding(args.image)
    with TemporaryDirectory() as root, NativeTeam(args.image,args.model,root) as team:
        model=Reviewer(args.model.resolve(strict=True),team)
        if not steady_exam.exam.ready(model):
            raise RuntimeError("Native reviewer not ready")
        team.completed.clear()
        with prefix.with_suffix(".seal.json").open("x") as stream:
            json.dump(seal,stream,indent=2)
        steady_exam.run(DIRECTORY,model,args.waves)
        if binding(args.image)!=seal:
            raise RuntimeError("Reviewer changed")
        with prefix.with_suffix(".counts.json").open("x") as stream:
            json.dump(team.completed,stream,indent=2)
