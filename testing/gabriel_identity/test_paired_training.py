"""Small synthetic comparisons to check that changed or incomplete results fail."""
import pytest
from testing.gabriel_browser import paired_training as study


def test_changed_weights_are_refused(tmp_path, monkeypatch):
    p = tmp_path / "file"
    p.write_text("{}")
    monkeypatch.setattr(study, "FILE", p)
    seal = dict(candidate=study.fingerprint(p),baseline=study.fingerprint(p),last_round=46)
    p.write_text("[]")
    with pytest.raises(ValueError, match="Weights"):
        study.compare(p, seal)


@pytest.mark.parametrize("mode", ["missing", "overlap", "paired"])
def test_paired_accounting(tmp_path, monkeypatch, mode):
    baseline = tmp_path / "base"
    candidate = tmp_path / "next"
    baseline.write_text("false")
    candidate.write_text("true")
    monkeypatch.setattr(study, "FILE", baseline)
    seal = dict(candidate=study.fingerprint(candidate),baseline=study.fingerprint(baseline),last_round=46)
    data = [(47,[["a","case " + chr(97+i//26)+chr(97+i%26)],["b","report"]],
             "alert_triage","gap") for i in range(78)]
    monkeypatch.setattr(study, "checked_pair", lambda _: data[:-1] if mode=="missing" else data)
    monkeypatch.setattr(study, "retired", lambda: data[:1] if mode=="overlap" else [])
    monkeypatch.setattr(study, "encode", lambda rows: range(len(rows)))
    if mode != "paired":
        with pytest.raises(ValueError, match="Incomplete"):
            study.compare(candidate,seal)
        return

    def predict(rows,i,is_candidate):
        right = i >= 6 or is_candidate
        return (("alert_triage",1),("gap" if right else "benign",1))
    monkeypatch.setattr(study,"predict",predict)
    result=study.compare(candidate,seal)
    assert result["totals"]["baseline_unsafe"] == 6
    assert result["totals"]["candidate_unsafe"] == 0
    assert result["totals"]["wins"] == 6
    assert result["paired_exact_p"] == 2/64
    assert not result["deployed"]


def test_candidate_uses_retired_examples_only(monkeypatch):
    monkeypatch.setattr(study, "retired", lambda: [46])
    monkeypatch.setattr(study, "checked_pair", lambda start: [start, start+1])
    assert list(study.practice(46)) == [46]
    assert list(study.practice(50)) == [46,47,48,49,50]
    assert list(study.practice(52)) == [46,47,48,49,50,51,52]
    with pytest.raises(ValueError):
        list(study.practice(53))
