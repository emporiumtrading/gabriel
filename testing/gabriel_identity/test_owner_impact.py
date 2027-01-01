from unittest.mock import patch
import pytest
from testing.gabriel_browser import owner_impact as policy


CHANGE = "A cancellation deleted the north crane bookings."
REPORT = "The north crane owners reported their teams turned away and denied authorizing these cancellations."


def resolve(proof=REPORT, votes=(("escalate",0),("escalate",0)), gaps=(), source="Operations"):
    with patch.object(policy.previous, "resolve", return_value=("abstain", "open_question")):
        return policy.resolve("incident_scoping",[("Scheduler",CHANGE),(source,proof)],gaps,
                              ("benign",.3),votes,("abstain",1),False)[0]


def test_independent_effect_can_override_a_benign_classifier():
    assert resolve() == "escalate"


@pytest.mark.parametrize("old,new", [
    ("turned away","were on standby"), ("turned away","were not turned away"),
    ("denied authorizing","approved"), ("reported","imagined"),
    ("turned away","might be turned away"), ("north crane","unrelated crane"),
])
def test_independent_owner_evidence_is_required(old, new):
    assert resolve(REPORT.replace(old,new)) == "abstain"


def test_preserve_unresolved_cases():
    assert resolve(source=" Scheduler ") == "abstain"
    assert resolve(gaps=["impact"]) == "abstain"
    assert resolve(votes=[("escalate",0),("benign",1)]) == "abstain"


def test_resumed_score_rejects_wrong_suffix_fingerprint(tmp_path):
    import json
    import shutil
    from testing.gabriel_browser import resumed_results
    from testing.gabriel_browser.focus_report import DIRECTORY
    for name in ("manifest.json","key.json","pack.json","attempt.jsonl","tail.json","tail.jsonl"):
        filename = "challenge118-" + name
        shutil.copyfile(DIRECTORY/filename, tmp_path/filename)
    with patch.object(resumed_results, "DIRECTORY", tmp_path):
        assert resumed_results.suffix()["score"]["cases"] == 11
        receipt = tmp_path/"challenge118-tail.json"
        data = json.loads(receipt.read_text())
        data["tail"] = "0"*64
        receipt.write_text(json.dumps(data))
        with pytest.raises(ValueError, match="binding"):
            resumed_results.suffix()


def test_finalization_preserves_a_saved_score(tmp_path):
    from testing.gabriel_browser import finish_assessment
    original = tmp_path/"challenge120-scores.json"
    original.write_text("original")
    with patch.object(finish_assessment.base, "ROOT", tmp_path), pytest.raises(ValueError, match="Score already present"):
        finish_assessment.finish(120, None)
    assert original.read_text() == "original"
