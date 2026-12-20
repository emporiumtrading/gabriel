"""Offline release status. A passing packet never grants deployment authority."""
import argparse
from html import escape
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from gabriel.identity.review_provenance import REPORTS, checked_source, hex_value, read, require, review, release_evidence, digest


def inspect(root, source, pin=None, trusted_review_sha256=None):
    hex_value(source, 40)
    rows = []

    def check(name, operation):
        try:
            detail = operation()
            status = 'passed'
        except FileNotFoundError:
            status, detail = 'missing', 'Supply the required file'
        except Stale:
            status, detail = 'stale', 'Evidence belongs to another revision'
        except (ValueError, KeyError, AttributeError, TypeError, IndexError, OSError,
                OverflowError, RecursionError, InvalidSignature):
            status, detail = 'failed', 'Inspect the original packet and regenerate the failed evidence'
        rows.append((name, status, detail))

    def bound(value):
        if value != source:
            raise Stale()

    def inventory():
        report = read(root/'implementation-review.json', limit=64*1024**2)
        bound(report['source_commit'])
        checked_source(root/'implementation-review.json', source, trusted_review_sha256)
        return '68 requirements and inventory matched the independent source review'

    def test(name):
        packet = read(root/'evidence'/name, limit=64*1024**2)
        counts = packet['counts']
        require(packet['strict'] is True and packet['status']=='PASS' and type(counts['passed']) is int
                and counts['passed']==counts['collected']>0 and all(counts[k]==0 for k in ('skipped','failed','errors')))
        return f"{counts['passed']} passed. File result only"

    def bundle():
        directory = root/'evidence'
        manifest = read(directory/'manifest.json')
        bound(manifest['source_sha'])
        runtime = next((r['image_id'] for r in manifest['images'] if r['role']=='core'), '')
        verified = release_evidence(directory, dict(subject_sha256=digest(manifest), source_sha=source,
                                                   runtime_sha256=runtime.removeprefix('sha256:')), trusted_review_sha256)
        return f"{verified['dependencies']['python_packages']} packages, component reports, scan, archive and recovery checks"

    def signed():
        if not pin:
            raise FileNotFoundError
        policy = read(root/'policy.json', limit=65536)
        require(policy['kind']=='release')
        bound(policy['source_sha'])
        result = review(root/'evidence', policy, pin, read(root/'signatures.json', limit=65536),
                        trusted_review_sha256=trusted_review_sha256)
        require(result['signatures_verified'])
        return 'Externally pinned builder and reviewer signatures verified'

    check('Source inventory', inventory)
    for name in sorted(REPORTS):
        check(name, lambda: test(name))
    check('Release consistency', bundle)
    check('Independent signatures', signed)
    return rows


class Stale(Exception):
    pass


def render(source, rows):
    result = ''.join(f'<tr><th scope="row">{escape(name)}</th><td class="{escape(state)}">'
                     f'{escape(state)}</td><td>{escape(detail)}</td></tr>' for name,state,detail in rows)
    count = sum(state=='passed' for _,state,_ in rows)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Gabriel release review</title><style>
body{{font:1rem/1.55 system-ui;margin:5vw auto;padding:0 4vw;max-width:65rem;color:#182941;background:#f5f8fb}}
h1{{margin-bottom:0}} code{{overflow-wrap:anywhere}} table{{width:100%;border-collapse:collapse;text-align:left;
background:white;overflow-wrap:anywhere}}td,th{{padding:1rem;border-bottom:1px solid #ccd5df}}
.passed{{color:#006336}}.missing,.stale{{color:#774400}}.failed{{color:#a51818}}td:nth-child(2){{font-weight:bold}}
@media(max-width:600px){{td,th{{padding:.5rem}}}}</style>
<main><h1>Gabriel release review</h1><p>Source <code>{escape(source)}</code></p>
<h2>{count} of {len(rows)} checks passed</h2><table><thead><tr><th>Evidence</th><th>Status</th><th>Detail</th></tr></thead>
<tbody>{result}</tbody></table><p>Individual test results do not verify a release. Review source and signatures together.
Production admission requires separate approval.</p></main></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--source',required=True)
    parser.add_argument('--trusted-policy-sha256')
    parser.add_argument('--trusted-review-sha256')
    args = parser.parse_args()
    rows = inspect(args.directory, args.source, args.trusted_policy_sha256, args.trusted_review_sha256)
    print(render(args.source, rows))
    return 0 if all(state=='passed' for _,state,_ in rows) else 2


if __name__ == '__main__':
    raise SystemExit(main())
