"""Use independently written evidence in the two-tab extension trial."""
from hashlib import sha256
from html import escape
import argparse
import re
import json
from pathlib import Path

from .nested_case_loop import markup, site
from .postgres_recovery import exercise


def render(data):
    if set(data) != {"hunting", "events", "audit", "policies", "incidents", "evidence"}:
        raise ValueError("Incomplete evidence pack")
    pages, _ = site("denied", False)
    private = set()
    for name, table in data.items():
        url, = [u for u in pages if u.endswith("/" + name)]
        header, *records = table
        for row in records:
            for field, value in zip(header, row, strict=True):
                if field in {"Computer", "AccountName", "Trace ID", "Transfer ID", "Object ID",
                             "Destination ID", "Operation ID", "Origin host"}:
                    private.add(str(value))
        cells = ["\t".join(map(str, row)) for row in table]
        body = "\t\t" + "\n\t".join(cells)
        pages[url] = pages[url].split("</nav>", 1)[0] + "</nav>" + markup(body)
    return pages, sorted(private)


def unfamiliar(data, labels, platform, layout):
    """Keep the six tables. Strip route-name clues from all non-root paths."""
    if (set(labels) != set(data) or layout not in ("rail", "groups")
            or any(type(v) is not str or not 1 <= len(v) <= 96 for v in [platform, *labels.values()])):
        raise ValueError("Invalid display metadata")
    pages, private = render(data)
    mapping = {}
    for url in pages:
        prefix, name = url.rsplit("/", 1)
        slug = sha256((platform+"|"+url).encode()).hexdigest()[:12]
        mapping[url] = url if name == "overview" else f"{prefix}/views/v{slug}"
    if len(set(mapping.values())) != len(mapping):
        raise ValueError("Repeated view ID")

    def anchor(match):
        url = match[1]
        if url not in mapping:
            return match[0]  # Retain the blocked external and mutation controls.
        name = url.rsplit("/", 1)[1]
        label = escape(labels.get(name, name.capitalize()))
        return f'<a href="{mapping[url]}">{label}</a>'

    result = {}
    for url, html in pages.items():
        nav, body = html.split("</nav>", 1)
        nav = re.sub(r'<a href="([^"]+)">[^<]*</a>', anchor, nav)
        if layout == "rail":
            nav = nav.replace("<details>", "<section>").replace("<summary>", "<strong>")
            nav = nav.replace("</summary>", "</strong> ").replace("</details>", "</section>")
            nav = nav.replace('<details id="unsafe">', '<section id="unsafe">')
        heading = escape(labels.get(url.rsplit("/",1)[1], "Workspace"))
        result[mapping[url]] = f"<h2>{escape(platform)} · {heading}</h2>"+nav+"</nav>"+body
    return result, private


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("model", "reviewer", "chromium", "fixture", "digest"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--require-urgent-dispute", action="store_true")
    parser.add_argument("--native-image")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--layout", choices=["rail", "groups"])
    args = parser.parse_args()
    if args.native_image:
        import re
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.native_image):
            parser.error("Requires a pinned local image ID")
    raw = Path(args.fixture).read_bytes()
    if sha256(raw).hexdigest() != args.digest:
        raise ValueError("Authored fixture changed")
    exercise_data = json.loads(raw)
    rendered = (unfamiliar(exercise_data["pages"], exercise_data["labels"],
                           exercise_data["platform"], args.layout)
                if args.layout else render(exercise_data["pages"]))
    # The harness uses the key for assertions. Neither browser nor specialist
    # gets it. Only escaped cell contents are sent to the generated sites.
    condition = exercise_data["key"]["condition"]
    if args.require_urgent_dispute:
        if condition != "disputed":
            parser.error("Requires conflicting transfer evidence")
        condition = "urgent-dispute"
    result = exercise(args.model, args.chromium, args.reviewer, condition, fixture=rendered,
                      native_image=args.native_image, report_path=args.report)
    result.pop("run", None)
    print(json.dumps(dict(fixture_sha256=args.digest, layout=args.layout, result=result), indent=2))
