"""Development questions authored separately from the training examples."""
from unittest.mock import patch
from gabriel.identity import specialist_team as team
from gabriel.identity.catalog_skills import SKILLS
from team_transfer_exam import PROBES, FRESH, evaluate

QUESTIONS = {
    "detect_event_timestamp_drift": "Ten badge entries appear an hour early after a daylight saving transition. Is the clock wrong?",
    "analyze_alert_fatigue": "Our night shift is swamped by pages. How often is the same warning waking staff?",
    "review_process_parentage": "What spawned the spreadsheet viewer, and was its parent identifier reused?",
    "review_intelligence_lifecycle": "A feed provider withdrew last month's bulletin. Should the listed indicators still be current?",
    "detect_unauthorized_scheduled_tasks": "An unfamiliar job starts every Friday at noon. Is the scheduler entry sanctioned?",
    "analyze_email_headers": "The invoice claims to come from payroll. Can we verify its sender from the mail hops?",
    "analyze_false_negatives": "The exercise was marked malicious but the rule remained silent. Was the test missed?",
    "review_end_of_support": "Will this appliance still receive security updates after its retirement date?",
    "analyze_oauth_application_permissions": "The calendar add-on wants broad consent. Does it need these delegated scopes?",
    "verify_image_provenance": "Does the published container digest correspond to a signed build in our registry?",
    "review_response_rollback": "How can we reverse isolation if the billing service goes down?",
    "assess_backup_immutability": "Could an operator erase last night's snapshot despite the retention lock?",
    "review_malware_tool_provenance": "Which scanner version produced this malware classification, and who supplied it?",
}


# Written after fitting the expanded lesson bank. Never used by train().
TRANSFER = {
    "detect_event_timestamp_drift": "On two kiosks the collector sees swipes before the reader says they happened. Compare time offsets.",
    "correlate_malware_alerts": "The AV console has three sample notifications across desktops. Is it one malware incident?",
    "estimate_attacker_dwell_time": "A mailbox was first used in March and discovered in June. Can we bound the intrusion interval?",
    "analyze_ip_infrastructure_relationships": "Two public addresses share a hosting company. Can IP ownership tell us more?",
    "discover_shadow_it": "An employee is using a personal sync app for commercial designs outside the corporate inventory.",
    "analyze_email_headers": "A forwarded order has an unexpected relay. Does the sender align with the message authentication results?",
    "review_detection_engine_drift": "The Linux fixture started matching after a detection engine upgrade. Compare both releases.",
    "review_vulnerability_recurrence": "A scanner reopened the same finding on the patched server this week. Has it resurfaced?",
    "review_joiner_mover_leaver_access": "A transfer from purchasing to logistics left the employee with both departments' entitlements.",
    "analyze_sbom": "A nested library is absent from the dependency inventory. Check our SBOM for indirect components.",
    "validate_response_authorization": "Yesterday's quarantine approval lists a different asset. Who authorized the scope for today's response?",
    "assess_backup_immutability": "The vault permits deletion of recent copies. Are the snapshot locks effective?",
    "review_memory_analysis_coverage": "The examiner skipped unreadable pages. Which regions of RAM remain unexamined?",
}


def field(questions=QUESTIONS):
    lead, workers = team.train()
    assert {SKILLS[name] for name in questions} == set(workers)
    for name, text in questions.items():
        role = SKILLS[name]
        worker = workers[role]
        yield role, name, lead.predict(text, tuple(workers)), worker.predict(
            text, list(worker.groups)
        )


def score(rows):
    rows = list(rows)
    return [
        sum(r == p for r, n, p, s in rows),
        sum(n == s for r, n, p, s in rows),
        sum(r == p and n == s for r, n, p, s in rows),
    ]


if __name__ == "__main__":
    for lessons in ({}, team.FIELD_LESSONS):
        with patch.object(team, "FIELD_LESSONS", lessons):
            team.train.cache_clear()
            print(
                len(lessons),
                score(field()),
                score(evaluate(PROBES)),
                score(evaluate(FRESH)),
            )
            print([row for row in field() if row[:2] != row[2:]])

    team.train.cache_clear()
    rows = list(field(TRANSFER))
    print("Transfer", score(rows))
    print([row for row in rows if row[:2] != row[2:]])
