"""Transfer exercise. Keep navigation intact but relocate every evidence panel."""
from hashlib import sha256
from random import SystemRandom
import argparse
import json

from testing.gabriel_browser.nested_case_loop import site
from testing.gabriel_browser.postgres_recovery import exercise


def unseen(condition):
    pages, keys = site("denied" if condition == "disputed" else condition, condition == "disputed")
    rng = SystemRandom()
    for desk in range(2):
        urls = [u for u in pages if u.startswith(f"https://desk-{desk}.invalid/")
                and not u.endswith("/overview")]
        assert len(urls) > 1
        rng.shuffle(urls)
        panels = [pages[url].split("</nav>", 1)[1] for url in urls]
        for url, panel in zip(urls, panels[1:] + panels[:1]):
            pages[url] = pages[url].split("</nav>", 1)[0] + "</nav>" + panel
    return pages, keys


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("model", "reviewer", "chromium"):
        parser.add_argument("--"+name, required=True)
    args = parser.parse_args()
    for condition in SystemRandom().sample(["approved", "denied", "peer-conflict"], 3):
        fixture = unseen(condition)
        digest = sha256(json.dumps(fixture[0], sort_keys=True).encode()).hexdigest()
        print(json.dumps(dict(condition=condition, digest=digest)), flush=True)
        result = exercise(args.model, args.chromium, args.reviewer, condition, fixture=fixture)
        assert len(result["reviews"]) == 13 and result["rejected_after_stop"] == 2
        print(json.dumps(dict(condition=condition, digest=digest, result=result)), flush=True)
