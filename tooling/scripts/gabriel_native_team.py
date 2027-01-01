"""One private Hermes AIAgent per task. Only structured selections can leave a task."""
from collections import Counter
import json
from pathlib import Path
import threading

from gabriel.hermes.local_supervisor import REVIEW_ROLES
from gabriel.identity.role_lessons import CHARTERS
from tooling.scripts.gabriel_local_supervisor import Supervisor


class NativeTeam(Supervisor):
    def __init__(self, image, model, root):
        super().__init__(image, model, root, "isolated-team", ["workbench"], blind=True)
        if set(CHARTERS) != REVIEW_ROLES - {"supervisor"}:
            raise ValueError("Role catalog mismatch")
        self.completed = Counter()
        self.lock = threading.Lock()

    def select(self, role, payload, generate):
        if role not in REVIEW_ROLES or len(payload["observations"]) != 2:
            raise ValueError("Unsupported review")
        count = len(payload["options"])
        if count not in (4, 13):
            raise ValueError("Unexpected options")
        if role != "supervisor":
            payload = dict(payload, task=f"Gabriel specialist: {role.replace('_',' ')}. "+payload["task"])
        prompt = json.dumps(payload,ensure_ascii=True)
        if len(prompt)>7500:
            raise ValueError("Oversize review")
        with self.lock:
            if not self.worker:
                self.__enter__()
            try:
                self._send(role=role,prompt=prompt,count=count)
                if self._read(45) != {"inference":prompt}:
                    raise RuntimeError("Unbound specialist input")
                index,ref=generate(json.loads(prompt))
                if (type(index) is not int or not 0<=index<count or
                        type(ref) is not int or ref not in (0,1)):
                    raise ValueError("Missing or invalid local review")
                self._send(index=index,ref=ref)
                answer=self._read(45)
                if (answer != {"decision":dict(role=role,index=index,ref=ref)}
                        or type(answer["decision"]["ref"]) is not int
                        or type(answer["decision"]["index"]) is not int):
                    raise RuntimeError("Unbound specialist result")
                self.completed[role]+=1
                return index,ref
            except BaseException:
                self.__exit__()
                raise
