"""Bounded HTTP workers and subprocess collection for private tool services."""
import os
import select
import signal
from http.server import HTTPServer
import socketserver
import subprocess
import threading
from time import monotonic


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
    process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,**options)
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
