"""Compare without exposing unpresented portions of a broken pack."""
from . import corroboration_fit as fit, continuity_audit
import sys
from pathlib import Path
import json


def compare(last, model, image):
    report = continuity_audit.audit(range(116,last+1))
    rows = fit.corpus(model, image)
    if fit.receipt(rows) != fit.load(fit.MANIFEST):
        raise ValueError("Candidate changed")
    packs = [n for n,r in report["rounds"].items() if r["complete"]]
    samples = list(fit.platform_fit.cohort(packs))
    fit.continued_fit.extend(rows, samples)
    vectors = fit.encode(samples)
    return {p.stem:fit.compare(samples, vectors, fit.load(p))
            for p in (fit.clock_fit.closed_fit.OLD, fit.clock_fit.NEW, fit.NEW)}


if __name__ == "__main__":
    last = int(sys.argv[1])
    if last not in (118,119):
        raise ValueError("Unexpected assessment")
    result = compare(last, Path(sys.argv[2]), sys.argv[3])
    with (fit.DIRECTORY / f"comparison{last}.json").open("x") as f:
        print(json.dumps(result,indent=2),file=f)
    print(result)
