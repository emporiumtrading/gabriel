"""Run both Workbench queues against local Hermes and the on-device model."""
import argparse
import fcntl
from contextlib import contextmanager
import os
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity import hermes_dispatch
from tooling.scripts import gabriel_device_review
from tooling.scripts.gabriel_local_supervisor import Supervisor
from tooling.scripts.gabriel_native_team import NativeTeam


def private_queues(priority, reviews):
    if priority.resolve() == reviews.resolve():
        raise ValueError("Separate queues required")
    for directory in (priority,reviews):
        info=directory.lstat()
        if (directory.is_symlink() or not directory.is_dir() or info.st_uid!=os.getuid()
                or info.st_mode & 0o077):
            raise ValueError("Private owner-only queues required")


@contextmanager
def running(image, model, reviewer, priority, reviews, stop):
    private_queues(priority,reviews)
    with (TemporaryDirectory() as tmp,
          Supervisor(image,model,Path(tmp)/"priority",uuid4().hex,["workbench"]) as lead,
          NativeTeam(image,reviewer,Path(tmp)/"team") as team):
        errors=[]
        def loop(target,*args):
            try:
                target(*args,stop)
            except Exception as exc:
                errors.append(type(exc).__name__)
            finally:
                stop.set()
        workers=[Thread(target=loop,args=(hermes_dispatch.serve,priority,lead)),
                 Thread(target=loop,args=(gabriel_device_review.serve,reviews,team))]
        for worker in workers:
            worker.start()
        try:
            yield team
        finally:
            stop.set()
            for worker in workers:
                worker.join()
        if errors:
            raise RuntimeError("Local review stopped: "+",".join(errors))


@contextmanager
def ready(root):
    path=root/"ready"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        os.write(fd,b"gabriel-native-team-v1")
        yield
    finally:
        path.unlink(missing_ok=True)
        os.close(fd)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image",required=True)
    for field in ("model","reviewer","directory"):
        parser.add_argument("--"+field,required=True,type=Path)
    args=parser.parse_args()
    stop=Event()
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,lambda *_:stop.set())
    root=args.directory
    if not root.is_absolute() or root!=root.resolve() or "$" in str(root) or "\n" in str(root):
        parser.error("Use a new absolute private directory without links")
    root.mkdir(mode=0o700)
    for name in ("priority","reviews"):
        (root/name).mkdir(mode=0o700)
    with running(args.image,args.model,args.reviewer,root/"priority",root/"reviews",stop), ready(root):
        print("Gabriel supervisor and 13 specialist roles ready on local queues.",flush=True)
        stop.wait()
