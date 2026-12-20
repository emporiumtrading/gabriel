"""Generated correlation controls. No customer observations."""
from datetime import datetime, timedelta, timezone
import pytest

from gabriel.identity.case_workflow import _timeline_pairs


@pytest.mark.parametrize('seconds', [0, 1, 899, 900, 900.000001, 901, 3600])
@pytest.mark.parametrize('shared', [None, 1, 2, 3])
def test_independence_window_and_repackaging(seconds, shared):
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    a = (at, 'a', 'login', 'a'*64, 'source1', 'report1')
    b = [at+timedelta(seconds=seconds), 'b', 'alert', 'b'*64, 'source2', 'report2']
    if shared:
        b[shared] = a[shared]
    points = [tuple(b), a, tuple(b), (*a[:4], 'source3', 'report3')]
    pairs = list(_timeline_pairs('example.test', points))
    assert len(pairs) == int(shared is None and seconds <= 900)
    assert pairs == list(_timeline_pairs('example.test', reversed(points)))
