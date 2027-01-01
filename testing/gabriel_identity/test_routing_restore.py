"""Restore a quiesced synthetic database copy and separate encrypted objects."""
import json
import secrets
import shutil
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo, conninfo_to_dict
import pytest

from gabriel.identity.cases import CaseService
from gabriel.identity.evidence_store import EvidenceError, EvidenceKeys, LocalEvidenceStore
from gabriel.identity.route_learning import VERSION, examples, recommendation
from gabriel.identity.specialist_contracts import ROLES
from testing.gabriel_identity.test_browser_monitoring_integration import database
from testing.gabriel_identity.test_identity_integration import tenant
from testing.gabriel_identity.test_memory_integration import propose, approve

pytestmark = pytest.mark.integration


def test_all_specialists_recover_with_verified_evidence(tenant, tmp_path):
    source = conninfo_to_dict(tenant.db.owner)["dbname"]
    assert source.startswith("gabriel_monitor_")
    replica = "gabriel_drill_" + uuid4().hex
    admin = make_conninfo(tenant.db.owner, dbname="postgres")
    root = tmp_path / "original"
    root.mkdir(mode=0o700)
    kid = "k_" + uuid4().hex
    keys = EvidenceKeys(kid, {kid:secrets.token_bytes(32)}, 1)
    service = CaseService(tenant.db.app, LocalEvidenceStore(root, keys))
    target = service.create_case(tenant.token, "Synthetic routing destination")["id"]
    for n in range(5):
        prior = service.create_case(tenant.token, "Synthetic routing history")
        for i, lead in enumerate(ROLES):
            recipient = ROLES[(i + (1 if n < 4 else 2)) % len(ROLES)]
            raw = json.dumps([VERSION, lead, recipient])
            item = service.acquire(tenant.token, prior["id"], uuid4(), raw, "Exercise", approved=True)
            pref = propose(tenant, service, prior, item, scope="organization",
                           kind="preference", topic=f"routing.restore.{n}.{i}")
            approve(tenant, service, pref)
            if n == 4:
                service.forget_memory(tenant.token, pref["id"])

    def decisions(reader):
        rows = examples(reader.retrieve_memory(tenant.token, target), target)
        assert len(rows) == 4 * len(ROLES)
        return [recommendation(rows, lead, [ROLES[(i+2)%len(ROLES)], ROLES[(i+1)%len(ROLES)]])
                for i, lead in enumerate(ROLES)]

    expected = list(ROLES[1:] + ROLES[:1])
    assert decisions(service) == expected
    restored = tmp_path / "restored"
    shutil.copytree(root, restored)
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
            sql.Identifier(replica), sql.Identifier(source)))
        try:
            reader = CaseService(make_conninfo(tenant.db.app, dbname=replica),
                                 LocalEvidenceStore(restored, keys))
            assert decisions(reader) == expected
            with pytest.raises(EvidenceError):
                wrong = EvidenceKeys(kid, {kid:secrets.token_bytes(32)}, 1)
                decisions(CaseService(make_conninfo(tenant.db.app, dbname=replica),
                                      LocalEvidenceStore(restored, wrong)))
            for obj in restored.glob("*.gbe"):
                obj.rename(obj.with_suffix(".unavailable"))
            with pytest.raises(EvidenceError):
                decisions(reader)
        finally:
            conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(replica)))
