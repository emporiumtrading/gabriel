"""Exercise concurrent, failed and blind writes to case navigation history."""
from concurrent.futures import ThreadPoolExecutor
import os
import pytest
from gabriel.identity.surface_memory import SurfaceMemory


def item(m, key):
    return dict(key=key, kind="priority", visited=True, source=m.scope, destination=None)


def test_concurrent_updates_and_restart(tmp_path):
    m=SurfaceMemory(tmp_path,"a","source")
    def update(i):
        writer=SurfaceMemory(tmp_path,"a","source")
        writer.update([item(m,"same"),item(m,str(i)),item(m,"decisions")],steps=[str(i)])
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(update,range(20)))
    state=SurfaceMemory(tmp_path,"a","source").read()
    assert state["same"]["seen"]==20
    assert set(state["decisions"]["steps"])==set(map(str, range(20)))
    assert len(state)==22
    assert not SurfaceMemory(tmp_path,"b","source").read()


def test_failed_write_and_blind_isolation(tmp_path,monkeypatch):
    m=SurfaceMemory(tmp_path,"a","source")
    m.update([item(m,"persist")])
    before=m.path.read_bytes()
    m.update([],blind=True)
    with pytest.raises(ValueError):
        m.update([item(m,"x"*256000)])
    with monkeypatch.context() as patch:
        def fail(*args):
            raise OSError("interruption")
        patch.setattr(os,"replace",fail)
        with pytest.raises(OSError):
            m.update([item(m,"other")])
    assert m.path.read_bytes()==before
    assert len(list(tmp_path.iterdir()))==2
    m.forget()
    assert not list(tmp_path.iterdir())
