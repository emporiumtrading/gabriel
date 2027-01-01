"""Offline controls for reconstructed specialist assignments."""
from uuid import uuid4

from gabriel.identity.device_review import QUESTIONS, SKILL_INPUTS
from gabriel.identity.investigation_report import replay_questions


def check():
    role = "alert_triage"
    case, subject, alert, ref, other = [str(uuid4()) for _ in range(5)]
    question = dict(sender=role, step=QUESTIONS[role][3], recipient=role)
    plan = dict(specialist_question=question, referral_basis=[ref])
    run = dict(name=SKILL_INPUTS[role][0], executed=True, evidence=[ref, other])
    result = dict(skill=run, additional_skills=[], priority="review")
    report = dict(roles={role: result})

    def sample(key, entity, alarm):
        fact = dict(type="alert", id=key, entity_id=entity, data={})
        return dict(evidence=key, alert_rows=[(alarm, entity)], facts=[fact], fact_keys={},
                    routing=dict(supervision=plan) if key == ref else {})

    def verify(entity, alarm, match):
        samples = [sample(ref, subject, alert), sample(other, entity, alarm)]
        row = replay_questions(case, samples, report)[ref]
        assert row["evidence"] == ([ref, other] if match else [ref])
        assert row["summary"].startswith("Additional checks" if match else "Open question")

    verify(subject, alert, True)
    verify(subject, str(uuid4()), False)
    verify(str(uuid4()), alert, False)
    run["evidence"] = [ref]
    verify(subject, alert, False)
    run["evidence"] = [other]
    verify(subject, alert, False)
    print("5 replay controls passed")


if __name__ == "__main__":
    check()
