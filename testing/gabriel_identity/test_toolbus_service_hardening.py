"""Bounded toolbus process collection and worker concurrency."""
import http.client
import os
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import importlib.util
from pathlib import Path
import sys
import threading

import pytest

from gabriel.identity import hermes_bridge as bridge
import gabriel.toolbus as toolbus

ROOT=Path(__file__).resolve().parents[2]


def load_module(name,path,extra_path=None):
    if extra_path is not None:sys.path.insert(0,str(extra_path))
    try:
        spec=importlib.util.spec_from_file_location(name,path)
        module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module
        spec.loader.exec_module(module)
        return module
    finally:
        if extra_path is not None:sys.path.remove(str(extra_path))


toolbox=load_module('gabriel_toolbox_server',ROOT/'gabriel/toolbox/server.py')
hermes=load_module('gabriel_hermes_server',ROOT/'gabriel/hermes/server.py',ROOT/'gabriel/hermes')
SERVERS=(toolbox,hermes)


def test_shared_process_helper_is_bound_into_hermes_runtime_digest():
    root=ROOT/'gabriel'
    parts=[(root/'hermes'/name).read_bytes() for name in ('runtime.py','server.py')]
    parts.append((root/'toolbus.py').read_bytes())
    parts.extend((root/'hermes'/name).read_bytes() for name in ('prepare_runtime.py','Dockerfile','requirements.lock'))
    assert bridge.runtime_digest()==sha256(b''.join(parts)).hexdigest()


def test_child_reaper_skips_active_bounded_processes(monkeypatch):
    monkeypatch.setattr(toolbus,'zombie_child_pids',lambda:[10,11])
    waits=[]
    def waitpid(pid,options):
        waits.append((pid,options))
        return pid,0
    monkeypatch.setattr(toolbus.os,'waitpid',waitpid)
    with toolbus._process_lock:toolbus._active_processes.add(10)
    try: assert toolbus.reap_zombie_children()==1
    finally:
        with toolbus._process_lock:toolbus._active_processes.discard(10)
    assert waits==[(11,os.WNOHANG)]


@pytest.mark.parametrize('server',SERVERS)
def test_service_main_starts_orphan_reaper_before_listening(server):
    source=(ROOT/'gabriel'/('toolbox' if server is toolbox else 'hermes')/'server.py').read_text()
    assert 'start_child_reaper()\n    server=BoundedServer' in source


@pytest.mark.parametrize('server',SERVERS)
def test_bounded_process_streams_hard_output_cap(server):
    script='import sys;sys.stdout.write("x"*33)'
    with pytest.raises(ValueError,match='process_output_limit'):
        server.bounded_process([sys.executable,'-I','-c',script],b'',32,2,cwd='/tmp',env={})


@pytest.mark.parametrize('server',SERVERS)
def test_bounded_process_deadline_covers_wall_clock(server):
    with pytest.raises(TimeoutError):
        server.bounded_process([sys.executable,'-I','-c','import time;time.sleep(5)'],b'',32,0.5,cwd='/tmp',env={})


@pytest.mark.parametrize('server',SERVERS)
def test_bounded_process_supplies_exact_stdin_and_bounded_stdout(server):
    script='import sys;data=sys.stdin.buffer.read();sys.stdout.buffer.write(str(len(data)).encode())'
    output,code=server.bounded_process([sys.executable,'-I','-c',script],b'x'*65536,16,2,cwd='/tmp',env={})
    assert code==0 and output==b'65536'


@pytest.mark.parametrize('server',SERVERS)
def test_bounded_server_serves_health_while_worker_is_busy(server):
    started=threading.Event()
    release=threading.Event()

    class BusyHandler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass

        def do_GET(self):
            if self.path=='/slow':
                started.set()
                release.wait(10)
            body=b'ok'
            self.send_response(200)
            self.send_header('Content-Length','2')
            self.end_headers()
            self.wfile.write(body)

    instance=server.BoundedServer(('127.0.0.1',0),BusyHandler,workers=2)
    thread=threading.Thread(target=instance.serve_forever,daemon=True)
    thread.start()
    port=instance.server_address[1]
    slow_error=[]

    def slow_request():
        try:
            client=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
            try:
                client.request('GET','/slow')
                client.getresponse().read()
            finally:client.close()
        except Exception as exc:slow_error.append(exc)

    slow=threading.Thread(target=slow_request,daemon=True)
    slow.start()
    assert started.wait(2)
    client=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        client.request('GET','/health')
        response=client.getresponse()
        assert response.status==200 and response.read()==b'ok'
    finally:client.close()
    release.set()
    slow.join(3)
    instance.shutdown()
    instance.server_close()
    thread.join(2)
    assert not slow_error
