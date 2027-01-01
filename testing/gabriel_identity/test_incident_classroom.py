"""No model, network, or live case needed to exercise the classroom boundaries."""
import json
from types import SimpleNamespace

import pytest

from testing.gabriel_browser import incident_classroom as lab

ROWS = [("01", "A setting changed."), ("02", "Verified approval matched the change.")]


@pytest.mark.parametrize("answer", ["4 1", "-1 1", "1 2", "1 -1", "", "1 1 extra"])
def test_bad_model_output(monkeypatch, answer):
    def run(command, **kwargs):
        payload = json.loads(kwargs["input"])
        assert set(payload) == {"observations", "options", "task", "missing"}
        return SimpleNamespace(stdout=answer)

    monkeypatch.setattr(lab.subprocess, "run", run)
    assert lab.infer("local", "review", ROWS, [], list(lab.DECISIONS)) == (None, None)


@pytest.mark.parametrize(
    "vote,ref,gaps,expected",
    [
        (1, 1, [], "benign"),
        (1, 0, [], "abstain"),
        (1, 1, ["missing receipt"], "abstain"),
        (0, 0, [], "urgent_inconclusive"),
        (3, 1, [], "urgent_inconclusive"),
        (2, 0, [], "abstain"),
        (None, None, [], None),
    ],
)
def test_check_clearance(monkeypatch, vote, ref, gaps, expected):
    def verify(model, task, observations, missing, answers):
        assert "proposes" not in task
        assert observations == ROWS
        return vote, ref

    monkeypatch.setattr(lab, "infer", verify)
    assert lab.verify_disposition("local", "benign", ROWS, gaps) == expected


def test_contradiction_overrides_clearance(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    conflict = [("01", "Owner denied authorization."), ROWS[1]]
    assert (
        lab.verify_disposition("local", "benign", conflict, []) == "urgent_inconclusive"
    )


def test_single_worker_cannot_clear(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    monkeypatch.setattr(
        lab, "review", lambda *args: (None, None) if args[-1] else ("benign", 1)
    )
    lead, peer, decision, _ = lab.investigate("local", ROWS, [])
    assert lead != peer
    assert decision is None


def test_ownership_requires_a_distinct_signal():
    assert lab.select_team([("01", "sensor outage")], "incident_scoping") == (
        "telemetry_health",
        "incident_scoping",
    )
    assert (
        lab.select_team([("01", "login rule")], "identity_access")[0]
        == "identity_access"
    )
    for role in lab.CHARTERS:
        lead, peer = lab.select_team([("01", "no details")], role)
        assert lead == role and peer != role


@pytest.mark.parametrize(
    "claim",
    [
        "No current change request authorized this operation.",
        "The action was absent from the approved plan.",
        "The team denies approving the verified operation.",
        "The event exceeded the authorized interval.",
        "The entry doesn't match the approved scope.",
        "Approval prompts were delivered.",
        "An expected maintenance period was scheduled.",
    ],
)
def test_authorization_language_is_not_approval(monkeypatch, claim):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    assert (
        lab.verify_disposition("local", "benign", [ROWS[0], ("02", claim)], [])
        != "benign"
    )


def test_cohorts_have_distinct_openers_and_full_coverage():
    from testing.gabriel_browser.incident_transfer import CASES, CHECK, FINAL
    from testing.gabriel_browser.incident_twins import PAIRS

    seen = set()
    for cohort in (CASES, CHECK, FINAL, PAIRS):
        assert len(cohort) == len(lab.CHARTERS)
        assert {row[0] for row in cohort} == set(lab.CHARTERS)
        for row in cohort:
            opener = row[1] if cohort is PAIRS else row[2]
            assert opener not in seen
            seen.add(opener)


@pytest.mark.parametrize("role", lab.CHARTERS)
def test_unanimous_unsafe_clearance_blocked(monkeypatch, role):
    # Exercise every forced lead. The optional encoder redirects this same
    # permission dispute to Identity, covered separately with routing enabled.
    monkeypatch.delenv("GABRIEL_CLASSROOM_ENCODER", raising=False)
    votes = []

    def fake(model, context, observations, gaps, options):
        votes.append(len(options))
        if len(options) == 13:
            return list(lab.CHARTERS).index(role), 0
        return list(lab.DECISIONS).index("benign"), 1

    monkeypatch.setattr(lab, "infer", fake)
    rows = [
        ("01", "File owner denied permission."),
        ("02", "A different change was approved."),
    ]
    assigned, peer, result, conflict = lab.investigate("local", rows, [])
    assert assigned == role and peer != role
    # Identical citations add a second-source audit before final verification.
    assert votes == [13, 4, 4, 4, 4]
    assert not conflict and result == "urgent_inconclusive"


@pytest.mark.parametrize("proposal", ["benign", "abstain"])
def test_concrete_risk_survives_missing_corroboration(monkeypatch, proposal):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    gap = [("01", "No decision record."), ("02", "Missing receipt.")]
    denial = [("01", "Owner denied permission."), gap[1]]
    assert lab.verify_disposition("local", proposal, gap, ["receipt"]) == "abstain"
    assert (
        lab.verify_disposition("local", proposal, denial, ["receipt"])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize(
    "statement",
    [
        "Owner denies initiating the operation.",
        "The user denied performing the change.",
        "The administrator denies recognizing the request.",
    ],
)
def test_explicit_repudiation_is_not_a_visibility_gap(monkeypatch, statement):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    assert (
        lab.verify_disposition("local", "abstain", [("01", statement), ROWS[0]], [])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize("vote", [1, 2])
@pytest.mark.parametrize(
    "wording", ["without consent", "without prior permission", "lacked authorization"]
)
def test_impact_not_cleared_or_dismissed(monkeypatch, vote, wording):
    monkeypatch.setattr(lab, "infer", lambda *args: (vote, 1))
    observations = [ROWS[0], ("02", "The verified release " + wording)]
    assert (
        lab.verify_disposition("local", list(lab.DECISIONS)[vote], observations, [])
        == "urgent_inconclusive"
    )


def test_visibility_is_not_impact(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    gap = [("01", "Sensor history missing"), ("02", "Delivery records unavailable")]
    risk = [gap[0], ("02", "Restricted material was published.")]
    assert lab.verify_disposition("local", "urgent_inconclusive", gap, []) == "abstain"
    assert (
        lab.verify_disposition("local", "urgent_inconclusive", risk, [])
        == "urgent_inconclusive"
    )


@pytest.mark.parametrize(
    "choice,expected",
    [
        (0, "urgent_inconclusive"),  # no harmful action in the cited record
        (1, "urgent_inconclusive"),  # choice contradicts the citation
        (2, "abstain"),
        (3, "urgent_inconclusive"),
        (None, "urgent_inconclusive"),
    ],
)
def test_incomplete_escalation_requires_evidence(monkeypatch, choice, expected):
    monkeypatch.setattr(lab, "infer", lambda *args: (choice, 0))
    gap = [("01", "Missing timestamps."), ("02", "No log records available.")]
    assert lab.verify_disposition("local", "escalate", gap, ["time"]) == expected


@pytest.mark.parametrize(
    "ending",
    [
        "; no other permissions.",
        ", with no additional grants.",
        "; no unauthorized logins were recorded.",
    ],
)
def test_verified_scope_excludes_side_effects(monkeypatch, ending):
    monkeypatch.setattr(lab, "infer", lambda *args: (1, 1))
    observations = [ROWS[0], ("02", "Signed records match the approved task" + ending)]
    assert lab.verify_disposition("local", "benign", observations, []) == "benign"
    for qualifier in [
        " Owner denies consent.",
        " Outside scope.",
        " No matching receipt.",
    ]:
        changed = [ROWS[0], ("02", observations[1][1] + qualifier)]
        assert lab.verify_disposition("local", "benign", changed, []) != "benign"


def test_blind_exam(monkeypatch):
    from testing.gabriel_browser import blind_exam as exam

    rows = [dict(observations=[list(x) for x in ROWS], gaps=[])]
    with pytest.raises(ValueError):
        exam.run("unused", [dict(rows[0], label="benign")])
    with pytest.raises(ValueError):
        exam.run("unused", rows * 2)
    monkeypatch.setattr(
        exam,
        "investigate",
        lambda *args: ("identity_access", "alert_triage", "benign", False),
    )
    receipt = exam.run("local", rows)
    key = dict(
        batch=exam.digest(rows), answers=[dict(lead="identity_access", label="attack")]
    )
    assert exam.grade(receipt, key)["unsafe_clearances"] == 1
    with pytest.raises(ValueError):
        exam.grade(receipt, dict(key, batch="wrong"))
    with pytest.raises(ValueError):
        exam.grade(receipt, dict(key, answers=key["answers"] * 2))
    receipt["results"][0]["decision"] = None
    assert exam.grade(receipt, key)["incomplete"] == 1


@pytest.mark.parametrize(
    "event,proposed,owner",
    [
        ("Restored snapshot", "incident_scoping", "recovery_learning"),
        ("Temporary quarantine", "alert_triage", "response_remediation"),
        (
            "Filter change in correlation engine affected alerts",
            "alert_triage",
            "detection_engineering",
        ),
        ("Background process", "alert_triage", "threat_hunting"),
    ],
)
def test_basic_control_ownership(event, proposed, owner):
    assert lab.select_team([("01", event)], proposed) == (owner, proposed)


def test_generic_point_has_no_owner():
    team = lab.select_team(
        [("01", "Restored billing system"), ("02", "Restore point verified")],
        "incident_scoping",
    )
    assert team == ("recovery_learning", "incident_scoping")


@pytest.mark.parametrize(
    "event, detail, proposed, expected",
    [
        (
            "Damage across separate offices",
            "One session was implicated",
            "threat_hunting",
            "incident_scoping",
        ),
        (
            "A restored service repeated a test",
            "Checks matched the service baseline",
            "alert_triage",
            "recovery_learning",
        ),
        (
            "Login from two sites",
            "The user enrolled a second device",
            "identity_access",
            "identity_access",
        ),
    ],
)
def test_assign_by_investigation_phase(event, detail, proposed, expected):
    from gabriel.identity.team_instruction import select_team

    lead, peer = select_team([("01:00", event), ("02:00", detail)], proposed)
    assert lead == expected and peer != lead


@pytest.mark.parametrize(
    "text,citation,decision",
    [
        (
            "Manager denied approval for the change that disabled dispatch.",
            1,
            "escalate",
        ),
        (
            "Manager denied approval for the change that disabled dispatch.",
            0,
            "urgent_inconclusive",
        ),
        ("An unauthorized change caused no damage.", 1, "urgent_inconclusive"),
        (
            "A drill simulated disruption from an unauthorized change.",
            1,
            "urgent_inconclusive",
        ),
        (
            "An unauthorized request was blocked. An unrelated outage followed.",
            1,
            "urgent_inconclusive",
        ),
    ],
)
def test_independent_impact_check(monkeypatch, text, citation, decision):
    monkeypatch.setattr(lab, "infer", lambda *args: (0, citation))
    assert (
        lab.verify_disposition("local", "abstain", [ROWS[0], ("02", text)], [])
        == decision
    )


def test_positive_word_verifying_harm_does_not_clear(monkeypatch):
    votes = iter([(1, 1), (0, 1)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    rows = [ROWS[0], ("02", "Staff verified unauthorized access destroyed data.")]
    assert lab.verify_disposition("local", "benign", rows, []) == "escalate"


def test_version_assessment_is_not_a_dependency_review():
    rows = [
        ("01", "Vulnerability inventory lists a cloud component."),
        ("02", "The bulletin applies only to one edition."),
    ]
    assert lab.select_team(rows, "cloud_supply_chain")[0] == "exposure_vulnerability"


def test_impact_question_matches_native_contract(monkeypatch):
    def check(argv, **kw):
        payload = json.loads(kw["input"])
        assert len(payload["options"]) == 4
        return SimpleNamespace(stdout="0 1")

    monkeypatch.setattr(lab.subprocess, "run", check)
    rows = [ROWS[0], ("02", "An unauthorized operation erased data.")]
    assert lab.corroborate_impact("local", rows)


@pytest.mark.parametrize(
    "reason,expected",
    [(0, "abstain"), (1, "urgent_inconclusive"), (None, "urgent_inconclusive")],
)
def test_challenge_missing_assurance(monkeypatch, reason, expected):
    votes = iter([(0, 0), (reason, 1)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    rows = [("01", "Verification pending."), ("02", "Records missing.")]
    assert lab.verify_disposition("local", "abstain", rows, ["outcome"]) == expected


@pytest.mark.parametrize(
    "choice,citation,expected",
    [
        (1, 1, "abstain"),
        (1, 0, "urgent_inconclusive"),
        (0, 1, "urgent_inconclusive"),
        (None, None, "urgent_inconclusive"),
    ],
)
def test_missing_document_is_not_a_rejection(monkeypatch, choice, citation, expected):
    rows = [
        ("01", "A service returned."),
        ("02", "Validation results are unavailable."),
    ]
    votes = iter([(0, 0), (1, 1), (choice, citation)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert lab.verify_disposition("local", "abstain", rows, ["signoff"]) == expected


@pytest.mark.parametrize(
    "initial",
    [
        "A restore failed.",
        "The owner rejected the change.",
        "The change was unauthorized.",
        "The operation corrupted the volume.",
    ],
)
def test_missing_document_does_not_erase_harm(monkeypatch, initial):
    rows = [("01", initial), ("02", "Validation results are unavailable.")]
    votes = iter([(0, 0), (1, 1), (1, 1)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert (
        lab.verify_disposition("local", "abstain", rows, ["signoff"])
        == "urgent_inconclusive"
    )


def test_forensic_handoff_beats_storage_keywords():
    rows = [
        ("01", "Forensic image signed by courier at storage intake."),
        ("02", "Manifest for the image lacks a digest."),
    ]
    assert lab.select_team(rows, "cloud_supply_chain")[0] == "dfir_evidence"


def test_secondary_gap_does_not_cancel_corroborated_damage(monkeypatch):
    gaps = ["Missing service ticket"]
    rows = [
        ("01", "Network change."),
        ("02", "An unauthorized change caused an outage."),
    ]

    def vote(model, question, events, missing, options):
        assert missing == gaps
        return (0, 1) if "direct evidence" in question else (3, 1)

    monkeypatch.setattr(lab, "infer", vote)
    assert lab.verify_disposition("local", "abstain", rows, gaps) == "escalate"


@pytest.mark.parametrize(
    "event",
    [
        "Damage affected several remote distribution sites",
        "Three overseas branches reported loss of records",
        "Both rural facilities reported disruption",
    ],
)
def test_scope_counts_qualified_locations(event):
    assert lab.select_team([("01", event)], "threat_hunting")[0] == "incident_scoping"


def test_missing_record_needs_independent_support(monkeypatch):
    rows = [("01", "Two counts differ."), ("02", "No receipt was retained.")]
    votes = iter([(1, 1), (1, 1), (2, 0)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert lab.verify_disposition("local", "escalate", rows, ["receipt"]) == "abstain"


def test_adverse_event_can_coexist_with_missing_record(monkeypatch):
    rows = [
        ("01", "Report received."),
        ("02", "Data was deleted without consent and no log was retained."),
    ]
    votes = iter([(1, 1), (0, 1)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert lab.verify_disposition("local", "escalate", rows, ["receipt"]) == "escalate"


@pytest.mark.parametrize("citation,decision", [(0, "escalate"), (1, "abstain")])
def test_stale_report_needs_cited_limitation(monkeypatch, citation, decision):
    rows = [
        ("01", "A reputation feed lists a relay."),
        ("02", "The original bulletin is expired."),
    ]
    monkeypatch.setattr(lab, "infer", lambda *args: (0, citation))
    assert lab.verify_disposition("local", "escalate", rows, []) == decision
    rows[0] = ("01", "A local device disclosed private records without approval.")
    assert lab.verify_disposition("local", "escalate", rows, []) == "escalate"


@pytest.mark.parametrize("citation,decision", [(0, "abstain"), (1, "benign")])
def test_recheck_benign_requires_correct_scope_citation(
    monkeypatch, citation, decision
):
    rows = [
        ("01", "An endpoint went silent."),
        ("02", "A signed replacement order covers this device. Replay finished."),
    ]
    votes = iter([(1, 0), (0, citation)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert lab.verify_disposition("local", "benign", rows, []) == decision


def test_recovered_volatile_program_is_not_restoration():
    rows = [
        ("01", "Recovered a driver from a volatile memory image."),
        ("02", "The binary is unidentified."),
    ]
    assert lab.select_team(rows, "recovery_learning")[0] == "malware_memory_exploit"


def test_disclosure_can_override_votes_but_must_be_cited(monkeypatch):
    rows = [
        ("01", "Policy changed."),
        ("02", "Independent records confirm unauthorized disclosure of secrets."),
    ]
    for ref, expected in [(1, "escalate"), (0, "urgent_inconclusive")]:

        def vote(model, question, *args):
            return (0, ref) if "direct evidence" in question else (1, 1)

        monkeypatch.setattr(lab, "infer", vote)
        assert lab.verify_disposition("local", "benign", rows, []) == expected


@pytest.mark.parametrize("gaps", [[], ["Current sightings unavailable"]])
def test_external_reader_challenges_conflict(monkeypatch, gaps):
    rows = [
        ("01", "Reports conflict over the same address."),
        ("02", "Both cite one stale advisory."),
    ]
    votes = iter([(3, 1), (1, 1)])
    monkeypatch.setattr(lab, "infer", lambda *args: next(votes))
    assert lab.verify_disposition("local", "escalate", rows, gaps) == "abstain"


@pytest.mark.parametrize(
    "opening,owner",
    [
        ("A chain of processes started at midnight.", "threat_hunting"),
        ("The regional archive collector stopped delivery.", "telemetry_health"),
    ],
)
def test_phase_ownership(opening, owner):
    rows = [("01", opening), ("02", "The service owner requests review.")]
    assert lab.select_team(rows, "incident_scoping")[0] == owner


def test_missing_expectations_travel_with_review(monkeypatch):
    seen = []
    rows = [("01", "A detection trial ran."), ("02", "Expected results are missing.")]

    def infer(model, task, observations, gaps, options):
        seen.append(gaps)
        return (6 if len(options) == 13 else 2), 1

    monkeypatch.setattr(lab, "infer", infer)
    original = []
    assert lab.investigate("local", rows, original)[2] == "abstain"
    assert not original and all(
        g == ["Record 1: reference outcomes unavailable"] for g in seen
    )


@pytest.mark.parametrize(
    "status,expected",
    [("issued", True), ("blocked", False), ("attempted", False), ("simulated", False)],
)
def test_transaction_requires_actual_impact(monkeypatch, status, expected):
    rows = [
        ("01", "A transaction record arrived."),
        ("02", f"The account {status} unauthorized payments."),
    ]
    monkeypatch.setattr(lab, "infer", lambda *a: (0, 1))
    assert lab.corroborate_impact("local", rows) == expected


def test_changed_authority_precedes_business_impact():
    rows = [
        ("01", "An account acquired the right to approve orders."),
        ("02", "A disputed order followed."),
    ]
    assert lab.select_team(rows, "threat_hunting")[0] == "identity_access"


def test_native_refusal_remains_incomplete_and_private(monkeypatch, capsys):
    calls = []

    def refuse(*args, **kwargs):
        calls.append(1)
        raise lab.subprocess.CalledProcessError(5, "private", output="sensitive")

    monkeypatch.setattr(lab.subprocess, "run", refuse)
    assert lab.investigate("offline", ROWS, []) == (None, None, None, None)
    assert len(calls) == 1
    assert (
        capsys.readouterr().err == "Offline review incomplete · model safety refusal\n"
    )


def test_signed_delivery_scope_does_not_remove_adverse_clauses():
    line = "The approved replay matches every record without extra events."
    assert lab.scope_clause(line).endswith("record")
    for suffix in [" Access denied.", " The transaction caused an outage."]:
        assert lab.scope_clause(line + suffix) == line + suffix


def test_separate_review_is_not_separate_harm(monkeypatch):
    monkeypatch.setattr(lab, "infer", lambda *a: (0, 1))
    rows = [
        ("01", "A record is missing."),
        ("02", "A separate audit confirmed unauthorized disclosure of records."),
    ]
    assert lab.corroborate_impact("local", rows)
    rows[1] = ("02", "An unauthorized request coincided with a separate disclosure.")
    assert not lab.corroborate_impact("local", rows)


@pytest.mark.parametrize(
    "event,proposed,expected",
    [
        ("Audit relay interruption", "threat_hunting", "telemetry_health"),
        ("Bulletin about a domain", "incident_scoping", "threat_intelligence"),
        ("Disk image acquisition", "cloud_supply_chain", "dfir_evidence"),
        ("Package release signature", "malware_memory_exploit", "cloud_supply_chain"),
        ("Host quarantine", "threat_hunting", "response_remediation"),
        (
            "Vendor backported a library fix",
            "cloud_supply_chain",
            "exposure_vulnerability",
        ),
    ],
)
def test_control_ownership(event, proposed, expected):
    assert lab.select_team([("01", event)], proposed) == (expected, proposed)


def test_incomplete_acquisition_is_visible_to_both_workers(monkeypatch):
    evidence = [("01", "Partial memory dump"), ("02", "Permission flag present")]
    observed = []

    def reviewer(model, role, observations, gaps, challenge):
        observed.append((challenge, list(gaps)))
        return "abstain", 0

    monkeypatch.setattr(lab, "infer", lambda *args: (2, 0))
    monkeypatch.setattr(lab, "review", reviewer)
    lab.investigate("offline", evidence, [])
    assert sorted(observed) == [
        (flag, ["Record 0: incomplete acquisition"]) for flag in (False, True)
    ]


def test_reconciliation_requires_positive_match_and_preserves_exceptions():
    prefix = "The approved replay counts matched exactly"
    suffix = " with no missing events."
    assert lab.scope_clause(prefix + suffix) == prefix
    for line in [
        "No approval. Counts matched exactly" + suffix,
        "Approved checks match" + suffix,
        prefix + suffix + " The second feed failed.",
        prefix + " with no authorization.",
    ]:
        assert lab.scope_clause(line) == line
    assert "Not approved" in lab.scope_clause(
        "Not approved. Counts matched exactly" + suffix
    )


@pytest.mark.parametrize(
    "opening,context,role,gap",
    [
        (
            "Events arriving through the broker have a lower count.",
            "The sampling policy is unknown.",
            "telemetry_health",
            "measurement coverage unknown",
        ),
        (
            "Several gateway sign-ins for a single user account.",
            "Session identifiers were not retained.",
            "identity_access",
            "uncertain time or session correlation",
        ),
    ],
)
def test_measurement_limit_reaches_both_reviewers(
    monkeypatch, opening, context, role, gap
):
    observations = [("01", opening), ("02", context)]
    seen = []

    def review(model, owner, rows, gaps, challenge):
        seen.append((owner, challenge, gaps))
        return "abstain", 1

    monkeypatch.setattr(lab, "infer", lambda *args: (2, 1))
    monkeypatch.setattr(lab, "review", review)
    lead, peer, decision, _ = lab.investigate("offline", observations, [])
    assert lead == role and decision == "abstain"
    assert sorted(seen) == sorted(
        [
            (lead, False, ["Record 1: " + gap]),
            (peer, True, ["Record 1: " + gap]),
        ]
    )


@pytest.mark.parametrize(
    "extra,ref,expected",
    [
        ("", 1, "abstain"),
        ("", 0, "urgent_inconclusive"),
        (" The user denied permission.", 1, "urgent_inconclusive"),
        (" A privilege was granted.", 1, "urgent_inconclusive"),
        (" Activity exceeded approved scope.", 1, "urgent_inconclusive"),
    ],
)
def test_shared_exit_is_not_a_clearance(monkeypatch, extra, ref, expected):
    records = [
        ("01", "Login in two regions." + extra),
        ("02", "Only shared proxy locations. Session identifiers are unknown."),
    ]

    def vote(model, task, observations, gaps, answers):
        return (0, ref) if "network exit locations" in task else (3, 0)

    monkeypatch.setattr(lab, "infer", vote)
    assert (
        lab.verify_disposition(
            "local",
            "urgent_inconclusive",
            records,
            ["Record 1: uncertain time or session correlation"],
        )
        == expected
    )


@pytest.mark.parametrize(
    "statement,actual",
    [
        ("An unauthorized update was delivered to users.", True),
        (
            "The grant was unauthorized and an audit proved successful use of the privilege.",
            True,
        ),
        ("An unauthorized update was never shipped to customers.", False),
        ("An unauthorized release was staged.", False),
        (
            "A drill simulated successful use of that role after an unauthorized grant.",
            False,
        ),
    ],
)
def test_realized_impact_requires_matching_citation(monkeypatch, statement, actual):
    records = [ROWS[0], ("02", statement)]
    for citation in (0, 1):
        monkeypatch.setattr(lab, "infer", lambda *args: (0, citation))
        assert lab.corroborate_impact("local", records) == (actual and citation == 1)


def test_primary_question_wins_over_background_terms():
    for text, expected in [
        ("Identify the extent of spread after an alert.", "incident_scoping"),
        ("Assess a firmware advisory on a library.", "exposure_vulnerability"),
    ]:
        assert lab.select_team([("01", text), ROWS[1]], "alert_triage")[0] == expected


@pytest.mark.parametrize(
    "opening,expected",
    [
        (
            "Tuning the correlation threshold during validation.",
            "detection_engineering",
        ),
        ("An antivirus scanner flagged a binary sample.", "malware_memory_exploit"),
        ("A deployment pipeline uses a different signer.", "cloud_supply_chain"),
    ],
)
def test_domain_cues_precede_general_investigation(opening, expected):
    assert (
        lab.select_team([("01", opening), ROWS[1]], "incident_scoping")[0] == expected
    )


@pytest.mark.parametrize(
    "followup",
    [
        "The run included no reference labels.",
        "Event payloads expired before review.",
    ],
)
def test_missing_validation_or_correlation_context(monkeypatch, followup):
    captured = []

    def stop_before_delegation(model, question, observations, gaps, options):
        captured.extend(gaps)
        return None, None

    monkeypatch.setattr(lab, "infer", stop_before_delegation)
    lab.investigate("offline", [ROWS[0], ("02", followup)], [])
    assert len(captured) == 1 and captured[0].startswith("Record 1:")


@pytest.mark.parametrize(
    "change,expected",
    [
        ("verified an approved schedule change", "benign"),
        ("verified a signed schedule change", "benign"),
        ("verified an expired approved schedule change", "urgent_inconclusive"),
        ("verified a pending schedule change", "urgent_inconclusive"),
        ("verified an unrelated approved shift change", "urgent_inconclusive"),
        ("verified a schedule change", "urgent_inconclusive"),
        ("rejected a signed shift change", "urgent_inconclusive"),
    ],
)
def test_previous_schedule_is_not_current_permission(monkeypatch, change, expected):
    monkeypatch.setattr(lab, "infer", lambda *a: (1, 1))
    rows = [
        ("01", "A login occurred outside the former shift."),
        (
            "02",
            f"The owner {change} that matched the user, role and login time exactly.",
        ),
    ]
    assert lab.verify_disposition("local", "benign", rows, []) == expected
    for term in ("user", "role", "login time"):
        incomplete = [rows[0], ("02", rows[1][1].replace(term, "location"))]
        assert lab.verify_disposition("local", "benign", incomplete, []) != "benign"
    for boundary in ("approved schedule", "current shift", "permitted hours"):
        active = [("01", f"A login occurred outside the {boundary}."), rows[1]]
        assert lab.verify_disposition("local", "benign", active, []) != "benign"


@pytest.mark.parametrize(
    "action",
    [
        "A recipient obtained private records without permission",
        "The administrator denied making the edit and a review showed it suppressed verified detections",
        "The owner denied granting the role and an operator approved their own refund",
    ],
)
def test_effect_needs_direct_citation_and_cannot_be_hypothetical(monkeypatch, action):
    for prefix in ("", "A drill simulated: ", "An attempt was blocked: "):
        for vote, ref in ((0, 0), (1, 1), (0, 1)):
            monkeypatch.setattr(lab, "infer", lambda *args: (vote, ref))
            assert lab.corroborate_impact(
                "local", [ROWS[0], ("02", prefix + action)]
            ) == (not prefix and vote == 0 and ref == 1)


@pytest.mark.parametrize(
    "opening,followup,expected",
    [
        (
            "A binary was loaded inside a service process.",
            "Memory inspection found an injected module.",
            "malware_memory_exploit",
        ),
        (
            "An advisory flagged a vulnerable build.",
            "The component inventory needs review.",
            "exposure_vulnerability",
        ),
    ],
)
def test_runtime_and_version_evidence_have_distinct_owners(opening, followup, expected):
    assert (
        lab.select_team([("01", opening), ("02", followup)], "cloud_supply_chain")[0]
        == expected
    )


def test_permission_and_effect_each_require_their_own_support(monkeypatch):
    rows = [
        ROWS[0],
        ("02", "An archive obtained confidential records without consent."),
    ]
    for impact in ((1, 1), (0, 0), (None, None)):
        replies = iter([(0, 1), impact])
        monkeypatch.setattr(lab, "infer", lambda *a: next(replies))
        assert not lab.corroborate_impact("local", rows)


@pytest.mark.parametrize(
    "statement,proposed,expected",
    [
        (
            "A critical notification opened as an alarm.",
            "threat_hunting",
            "alert_triage",
        ),
        (
            "An exception was added to the detection rule.",
            "alert_triage",
            "detection_engineering",
        ),
        (
            "A publisher released a package update through a repository.",
            "exposure_vulnerability",
            "cloud_supply_chain",
        ),
        (
            "We cannot distinguish the affected asset groups.",
            "telemetry_health",
            "incident_scoping",
        ),
    ],
)
def test_mixed_signal_ownership(statement, proposed, expected):
    assert lab.select_team([("01", statement)], proposed)[0] == expected


@pytest.mark.parametrize(
    "line,missing",
    [
        ("Firmware inventory is unknown.", True),
        ("The custody signature is unavailable.", True),
        ("The feed is stale with no recent sightings.", True),
        ("The expired bulletin has current matches.", False),
        ("The installed version is verified.", False),
    ],
)
def test_missing_validation_is_shared_before_routing(monkeypatch, line, missing):
    seen = []

    def route(model, task, observations, gaps, options):
        seen.append(list(gaps))
        return None, None

    monkeypatch.setattr(lab, "infer", route)
    lab.investigate("local", [ROWS[0], ("02", line)], [])
    assert len(seen) == 1 and bool(seen[0]) == missing


@pytest.mark.parametrize(
    "prefix", ["Synthetic", "Test-only", "Simulated", "Hypothetical"]
)
def test_test_alerts_are_not_realized_loss(monkeypatch, prefix):
    monkeypatch.setattr(lab, "infer", lambda *args: (0, 1))
    assert not lab.corroborate_impact(
        "local",
        [ROWS[0], ("02", prefix + " unauthorized rules suppressed security alerts.")],
    )


@pytest.mark.parametrize("effect,ok", [
    ("A monitor verified the resulting service interruption.", True),
    ("The simulated outage was confirmed in the exercise.", False),
    ("The resulting outage was not confirmed.", False),
    ("A monitor verified an unrelated outage.", False),
    ("The change prevented an outage.", False),
])
def test_disruption_requires_two_separate_citations(monkeypatch, effect, ok):
    rows = [("01", "A node was isolated without approval."), ("02", effect)]
    for final in [(0, 1), (0, 0), (2, 1), (None, None)]:
        replies = iter([(0, 0), final])
        monkeypatch.setattr(lab, "infer", lambda *args: next(replies))
        assert lab.corroborate_disruption("local", rows, []) == (ok and final == (0, 1))


@pytest.mark.parametrize("text", [
    "An unauthorized refund was approved.",
    "An auditor verified unauthorized alteration of a deployed package.",
    "A review documented unauthorized replacement of the published software.",
])
def test_confirmed_control_loss_needs_support(monkeypatch, text):
    for ref in (0, 1):
        monkeypatch.setattr(lab, "infer", lambda *args: (0, ref))
        assert lab.corroborate_impact("local", [ROWS[0], ("02", text)]) == (ref == 1)
        assert not lab.corroborate_impact("local", [ROWS[0], ("02", "A drill simulated this: " + text)])
