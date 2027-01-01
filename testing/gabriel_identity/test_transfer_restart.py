"""Only disposable organization preferences, no blind cases or model calls."""
import json
import secrets
import subprocess
import sys
from uuid import uuid4

import pytest

from gabriel.identity.cases import CaseService
from gabriel.identity.evidence_store import EvidenceKeys, LocalEvidenceStore
from gabriel.identity.route_learning import VERSION
from testing.gabriel_identity.test_identity_integration import database, tenant
from testing.gabriel_identity.test_memory_integration import propose, approve

pytestmark = pytest.mark.integration

READ = """
import json,sys
from pathlib import Path
from uuid import UUID
from gabriel.identity.cases import CaseService
from gabriel.identity.evidence_store import EvidenceKeys, LocalEvidenceStore
from gabriel.identity.route_learning import examples, recommendation
dsn,token,root,kid,key,case,lead,options=json.load(sys.stdin)
store=LocalEvidenceStore(Path(root),EvidenceKeys(kid,{kid:bytes.fromhex(key)},1))
references=CaseService(dsn,store).retrieve_memory(token,UUID(case))
data=examples(references,UUID(case))
print(json.dumps([len(data),recommendation(data,lead,options)]))
"""


@pytest.mark.parametrize("lead,next_role", [
    ("alert_triage", "threat_hunting"),
    ("threat_hunting", "threat_intelligence"),
    ("threat_intelligence", "alert_triage"),
])
def test_new_process_respects_review_and_forgetting(tenant, tmp_path, lead, next_role):
    root = tmp_path / "objects"
    root.mkdir(mode=0o700)
    kid, key = "k_" + uuid4().hex, secrets.token_bytes(32)
    service = CaseService(tenant.db.app, LocalEvidenceStore(root, EvidenceKeys(kid, {kid:key}, 1)))
    target = service.create_case(tenant.token, "Offline routing test")["id"]

    def read():
        # Ephemeral test credentials travel over stdin only.
        payload = [tenant.db.app, tenant.token, str(root), kid, key.hex(), str(target),
                   lead, ["identity_access", next_role]]
        reply = subprocess.run([sys.executable, "-B", "-c", READ], text=True,
                               input=json.dumps(payload), capture_output=True, timeout=20)
        assert reply.returncode == 0
        return json.loads(reply.stdout)

    for i in range(4):
        source = service.create_case(tenant.token, "Generated source")
        evidence = service.acquire(tenant.token, source["id"], uuid4(),
            json.dumps([VERSION, lead, next_role]), "Synthetic preference", approved=True)
        row = propose(tenant, service, source, evidence, scope="organization",
                      kind="preference", topic=f"routing.restart.{i}")
        if i == 3:
            assert read() == [3, None]
        approve(tenant, service, row)
    assert read() == [4, next_role]
    service.forget_memory(tenant.token, row["id"])
    assert read() == [3, None]
