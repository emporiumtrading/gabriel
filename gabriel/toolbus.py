"""Bounded HTTP workers and subprocess collection for private tool services."""
import os
import select
import signal
from http.server import HTTPServer
import socketserver
import subprocess
import threading
from time import monotonic,sleep


_process_lock=threading.Lock()
_active_processes=set()
_reaper_started=False


def zombie_child_pids():
    base='/proc'
    own=str(os.getpid())
    try: entries=os.listdir(base)
    except OSError:return []
    zombies=[]
    for entry in entries:
        if not entry.isdigit():continue
        try: lines=open(os.path.join(base,entry,'status')).read().splitlines()
        except OSError:continue
        state=parent=''
        for line in lines:
            if line.startswith('State:'):state=line.split(None,2)[1]
            elif line.startswith('PPid:'):parent=line.split()[1]
        if parent==own and state=='Z':zombies.append(int(entry))
    return zombies


def reap_zombie_children():
    count=0
    with _process_lock:
        for pid in zombie_child_pids():
            if pid in _active_processes:continue
            try: reaped,_=os.waitpid(pid,os.WNOHANG)
            except (ChildProcessError,OSError): continue
            count+=reaped==pid
    return count


def child_reaper_loop():
    while True:
        reap_zombie_children()
        sleep(1)


def start_child_reaper():
    global _reaper_started
    with _process_lock:
        if _reaper_started:return
        threading.Thread(target=child_reaper_loop,daemon=True).start()
        _reaper_started=True


def feed_stdin(pipe,data):
    try:
        pipe.write(data)
        pipe.close()
    except (BrokenPipeError,OSError):
        pass


def terminate(process):
    try: os.killpg(process.pid,signal.SIGKILL)
    except OSError:
        try: process.kill()
        except OSError: pass
    try: process.wait(timeout=1)
    except (OSError,subprocess.TimeoutExpired): pass


def bounded_process(command,data,output_limit,timeout,**options):
    started=monotonic()
    options.setdefault('start_new_session',True)
    with _process_lock:
        process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,**options)
        _active_processes.add(process.pid)
    writer=threading.Thread(target=feed_stdin,args=(process.stdin,data),daemon=True)
    writer.start()
    output=bytearray()
    try:
        while True:
            remaining=timeout-(monotonic()-started)
            if remaining<=0:raise TimeoutError
            ready,_,_=select.select([process.stdout],[],[],remaining)
            if not ready:raise TimeoutError
            chunk=os.read(process.stdout.fileno(),output_limit+1-len(output))
            if not chunk:break
            output.extend(chunk)
            if len(output)>output_limit:raise ValueError('process_output_limit')
        remaining=timeout-(monotonic()-started)
        if remaining<=0:raise TimeoutError
        try: code=process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:raise TimeoutError
        return bytes(output),code
    except (TimeoutError,ValueError):
        terminate(process)
        raise
    finally:
        with _process_lock:_active_processes.discard(process.pid)


class BoundedServer(socketserver.ThreadingMixIn,HTTPServer):
    daemon_threads=True
    request_queue_size=8

    def __init__(self,address,handler,workers=2):
        self.worker_slots=threading.BoundedSemaphore(workers)
        super().__init__(address,handler)

    def process_request(self,request,client_address):
        self.worker_slots.acquire()
        try: super().process_request(request,client_address)
        except Exception:
            self.worker_slots.release()
            raise

    def process_request_thread(self,request,client_address):
        try: super().process_request_thread(request,client_address)
        finally: self.worker_slots.release()

    def get_request(self):
        sock,address=super().get_request()
        sock.settimeout(5)
        return sock,address
