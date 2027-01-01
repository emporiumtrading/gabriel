"""Start only a previously sealed pair that never got past model readiness."""
from testing.gabriel_browser import context_trial as c
from testing.gabriel_browser.blind_series import build
from pathlib import Path
import sys


def resume(image, model):
    d=c.DIRECTORY
    c.semantic_review.FILE=Path(c.__file__).with_name("candidate58.json")
    version=c.seal(image)
    if c.fingerprint(c.semantic_review.FILE)!=c.WEIGHTS:
        raise ValueError("Weights changed")
    if (d/"service-61-62.jsonl").exists() or ((d/"supervised61-62.jsonl").exists() and (d/"supervised61-62.jsonl").read_bytes()):
        raise ValueError("Existing service or attempt")
    c.steady_exam.verify(d,model,c.WAVES)
    for wave in c.WAVES:
        saved=c.load(d/f"trial{wave}-manifest.json")
        if saved["build"]!=build(model) or saved["runtime"]!=version:
            raise ValueError("Runtime changed")
    instructions={role:c.base.room.GUIDANCE.get(role,c.semantic_review.VERIFICATION.get(role,""))+" "+lesson
                  for role,lesson in c.base.legitimate_activity.LESSONS.items()}
    with c.patch.dict(c.base.room.GUIDANCE,instructions):
        with c.TemporaryDirectory() as root,c.NativeTeam(image,model,root) as team,(d/"supervised61-62.jsonl").open("a") as stream:
            def record(row):
                stream.write(c.json.dumps(row)+"\n")
                stream.flush()
            with c.patch.object(c.guarded_exam,"investigate",lambda m,r,g:c.investigate(m,r,g,record)):
                c.steady_exam.run(d,c.Reviewer(model,team),c.WAVES)
            c.write("supervised61-62.counts.json",team.completed)
        if version!=c.seal(image):
            raise ValueError("Changed runtime")
        for wave in c.WAVES:
            c.write(f"trial{wave}-scores.json",c.score(d,c.load(d/f"trial{wave}-manifest.json"),model))
        c.write("recovery61-62.json",dict(team=c.evaluate(model,c.WAVES),transport=c.service(d,c.WAVES)))


if __name__=="__main__":
    resume(sys.argv[1],Path(sys.argv[2]))
