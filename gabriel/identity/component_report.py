"""Validate strict isolated-test evidence before displaying or signing a pass."""
from collections import Counter
import json


COUNT_KEYS = {'collected', 'passed', 'failed', 'skipped', 'errors'}
MAX_BYTES = 64 * 1024**2


def _require(ok):
    if not ok:
        raise ValueError('invalid_component_report')


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _invalid_number(_):
    raise ValueError('invalid_component_number')


def checked_counts(counts):
    _require(type(counts) is dict and set(counts) == COUNT_KEYS)
    _require(all(type(n) is int and n >= 0 for n in counts.values()))
    _require(counts['collected'] == sum(counts[k] for k in COUNT_KEYS - {'collected'}))
    return counts


def read_component(raw, *, allow_failed=False):
    """Only the development viewer may display an explicitly failed run."""
    _require(0 < len(raw) <= MAX_BYTES)
    try:
        report = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_invalid_number)
    except RecursionError as exc:
        raise ValueError('invalid_component_report') from exc
    _require(type(report) is dict and type(report.get('schema_version')) is int
             and report['schema_version'] == 1 and report.get('strict') is True)
    passed = report.get('status') == 'PASS'
    _require(passed or (allow_failed and report.get('status') == 'FAIL'))
    files = report.get('files')
    _require(type(files) is list and files)
    totals = Counter()
    seen = set()
    for row in files:
        _require(type(row) is dict and type(row.get('exit_code')) is int and 'evidence_error' in row)
        path = row.get('path')
        _require(type(path) is str and path.strip() and path not in seen)
        seen.add(path)
        counts = checked_counts(row.get('counts'))
        if passed:
            _require(row['exit_code'] == 0 and row['evidence_error'] is None
                     and counts['collected'] == counts['passed'] > 0)
        totals.update(counts)
    _require(dict(totals) == checked_counts(report.get('counts')))
    if passed:
        _require(report.get('reason') is None)
        coverage = report.get('coverage')
        if coverage is not None:
            _require(type(coverage) is dict and type(coverage.get('exit_code')) is int
                     and coverage['exit_code'] == 0)
    return report
