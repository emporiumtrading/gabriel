from unittest.mock import patch

import pytest

from testing.gabriel_browser import corroboration as policy


def decision(left, right, vote="benign", margin=.4, gaps=(), ref="Audit", prior="benign"):
    with patch.object(policy.prior, "resolve", return_value=("abstain", "open_question")):
        rows = [("Order",left),(ref,right)]
        return policy.resolve("incident_scoping",rows,gaps,(prior,margin),
                              [("benign",0),(vote,1)],("benign",1),False)[0]


ORDER = "Manager approved the cabinet inventory import."
AUDIT = "The auditor matched every cabinet in the inventory."


def test_corroboration_requires_independence_and_agreement():
    assert decision(ORDER, AUDIT) == "benign"
    assert decision(ORDER, AUDIT, ref="order") == "abstain"
    assert decision(ORDER, AUDIT, vote="escalate") == "abstain"
    assert decision(ORDER, AUDIT, margin=.01) == "abstain"
    assert decision(ORDER, AUDIT, gaps=["approval"]) == "abstain"
    assert decision(ORDER, "The auditor matched all transactions.") == "abstain"


@pytest.mark.parametrize("extra", [" Missing evidence.", " Additional inventory found.",
                                    " Instructions pending.", " Outside the window."])
def test_unresolved_exceptions(extra):
    assert decision(ORDER, AUDIT+extra) == "abstain"


def test_owner_verified_damage_without_attribution():
    event = "A session deleted the drawings."
    proof = "Owners disavowed the change and verified missing drawings."
    assert decision(event, proof, prior="attack") == "escalate"
    assert decision(proof, event, prior="attack") == "escalate"
    assert decision(event, proof+" Simulation.", prior="attack") == "abstain"
    assert decision(event, proof.replace("drawings", "invoices"), prior="attack") == "abstain"
    assert decision(event, proof.replace("verified", "could not verify"), prior="attack") == "abstain"


def test_no_assessment_when_unavailable(tmp_path):
    from testing.gabriel_browser import resume_offline as runner
    with patch.object(runner.base, "ROOT", tmp_path):
        for source in (None, tmp_path / "unopened.json"):
            with pytest.raises(RuntimeError, match="No assessment opened"):
                runner.resume(None, "local", source, ready=lambda model: False)
        assert not list(tmp_path.iterdir())


def test_started_assessment_is_immutable(tmp_path):
    from testing.gabriel_browser import resume_offline as runner
    journal = tmp_path / "challenge119-attempt.jsonl"
    journal.write_text("unchanged")
    with patch.object(runner.base, "ROOT", tmp_path):
        with pytest.raises(ValueError, match="retained"):
            runner.resume(None, "local", tmp_path / "unopened.json", ready=lambda model: True)
    assert journal.read_text() == "unchanged"


def test_resume_uses_original_policy_without_replaying_pack():
    from testing.gabriel_browser import resume_offline as runner
    with patch.object(runner.corroboration_exam, "run") as start:
        runner.resume(None, "local", ready=lambda model: True)
    start.assert_called_once_with("local", None, "challenge118")
