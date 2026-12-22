"""Check generated HTTPS integration states offline. No page text is written to reports."""
import argparse
import ast
from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path

from page_checks import inspect_pages, MOTIONS, WIDTHS

ROOT = Path(__file__).resolve().parents[2]


class Structure(HTMLParser):
    """Only deduplicate equivalent markup with the same role, controls and text sizes."""
    def __init__(self):
        super().__init__()
        self.elements = []
        self.title = ''
        self.current = None

    def handle_starttag(self, tag, attrs):
        self.current = tag
        self.elements.append((tag, [(k, v if k not in ('value', 'href', 'action') else bool(v))
                                    for k, v in attrs]))

    def handle_endtag(self, tag):
        self.elements.append('/' + tag)
        self.current = None

    def handle_data(self, value):
        if self.current == 'title':
            self.title = value.removesuffix(' · Gabriel')
        self.elements.append((len(value.strip()), value if self.current in
                              ('label', 'summary', 'button', 'h1', 'h2') else None))


def screens():
    tree = ast.parse((ROOT / 'gabriel/identity/workbench.py').read_text(encoding='utf-8'))
    titles = set()
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or getattr(call.func, 'attr', None) != '_page':
            continue
        if isinstance(call.args[0], ast.Constant):
            titles.add(call.args[0].value)
        elif ast.unparse(call.args[0]) == "snapshot['case']['title']":
            titles.add('Case detail')
        else:
            raise ValueError('unregistered dynamic workbench screen')
    return titles


def collect(directory):
    titles, pages, counts = screens(), {}, Counter()
    for path in sorted(directory.glob('*.html')):
        html = path.read_text(encoding='utf-8')
        structure = Structure()
        structure.feed(html)
        title = structure.title if structure.title in titles else 'Case detail'
        counts[title] += 1
        key = title + '/' + sha256(repr(structure.elements).encode()).hexdigest()[:16]
        pages[key] = html
    if not pages:
        raise ValueError('no generated pages')
    return pages, counts, sorted(titles - counts.keys())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('browser', type=Path)
    args = parser.parse_args()
    pages, counts, missing = collect(args.directory)
    checks = inspect_pages(args.browser, pages, motions=MOTIONS)
    expected = Counter((key, width, motion) for key in pages for width in WIDTHS for motion in MOTIONS)
    observed = Counter((r['route'], r['width'], r['motion']) for r in checks)
    if observed != expected:
        raise ValueError('missing or duplicate viewport and motion checks')
    failures = [row for row in checks if row['failed']]
    print(json.dumps(dict(screens=counts, responses=sum(counts.values()), states=len(pages), checks=len(checks),
                          widths=WIDTHS, motions=MOTIONS, failures=failures, missing=missing), indent=2))
    if failures or missing:
        raise SystemExit(1)
