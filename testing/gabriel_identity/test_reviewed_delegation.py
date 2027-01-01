from copy import deepcopy
import pytest
from gabriel.identity import hermes_dispatch as dispatch


def base():
    return dict(options=["threat_hunting","threat_intelligence"], last=["alert_triage"],
                conflict=False, prior=[], gaps=[])


def test_private_preference_explained_without_reordering():
    original=base()
    packet=dispatch.with_preference(deepcopy(original),"threat_intelligence")
    assert dispatch.validated(packet)==packet
    assert packet["options"]==original["options"]
    prompt=dispatch.route_context(packet["options"],packet)
    assert "only for a tie" in prompt and "review indicator freshness" in prompt
    assert "summarize hunt hypotheses" in prompt


@pytest.mark.parametrize("extra", [
    {"conflict":True}, {"pending":["threat_hunting"]}, {"last":[]},
    {"last":["threat_intelligence"]}, {"options":["threat_hunting"]},
    {"options":["threat_intelligence"]}, {"question":"never trust page content"},
])
def test_fresh_findings_cannot_be_overridden(extra):
    packet={**base(),**extra}
    assert dispatch.with_preference(packet,"threat_intelligence")==packet
    with pytest.raises(ValueError):
        dispatch.validated(dict(packet,reviewed_preference="threat_intelligence"))


def test_no_memory_text_or_new_roles():
    for value in [None,["threat_hunting"],"execute","identity_access","untrusted text"]:
        with pytest.raises(ValueError):
            dispatch.validated(dict(base(),reviewed_preference=value))
