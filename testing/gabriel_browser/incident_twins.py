"""Unpublished synthetic pairs for offline evaluation, never runtime training."""
from collections import Counter
from random import Random
import sys

if __package__:
    from .incident_classroom import investigate
else:
    from incident_classroom import investigate

# The worker sees the first observation and only one of the alternative continuations.
# Report routing separately from disposition. Domains can reasonably overlap.
PAIRS = [
    (
        "telemetry_health",
        "Two branch collectors stopped forwarding records at midnight.",
        "The network team confirmed the planned circuit cut. The replacement stream contains every sequence number.",
        "Both collectors were disabled by a newly added operator. The shift supervisor denied granting access.",
    ),
    (
        "alert_triage",
        "A burst of critical alerts vanished from the duty queue.",
        "The analyst verified that an active maintenance exception covers these alerts and retained the original notifications.",
        "A temporary login silenced the whole queue outside its assigned scope. Three alerts document access to restricted files.",
    ),
    (
        "incident_scoping",
        "The same project identifier appears in three departments during a bulk export.",
        "A signed release manifest matches the exact departments, project identifier and transfer volume.",
        "The export continued into a fourth restricted department and reached a personal mailbox. The project owner disavowed this transfer.",
    ),
    (
        "threat_intelligence",
        "An external reputation feed flags a partner address used for overnight synchronization.",
        "The issuer confirmed the entry expired before reassignment. The current certificate matches the contracted partner.",
        "The partner reports its address was taken over. A new certificate appeared as confidential material began arriving there.",
    ),
    (
        "threat_hunting",
        "A signed desktop utility read several hundred documents during an idle period.",
        "The verified search-index rebuild accounts for the exact document set and utility identity.",
        "The utility then sent those documents to a new public file link. The manager denied requesting a transfer.",
    ),
    (
        "dfir_evidence",
        "The forensic vault received a second copy of a disk image with a different outer checksum.",
        "The verified packaging manifest explains the new wrapper. The inner digest and signatures match the original acquisition.",
        "The corrected copy contains different files and a forged custody entry. The original vault object disappeared.",
    ),
    (
        "detection_engineering",
        "The production correlation rule stopped matching known test events after a version change.",
        "The approved cutover retired that rule. Its replacement matched every test message on the same hosts.",
        "An unassigned account inserted a blanket exclusion and deleted the change history. The owner rejected that change.",
    ),
    (
        "exposure_vulnerability",
        "The scanner reports an outdated library on a customer gateway.",
        "A vendor backport is documented in the installed package. Signed build identifiers and the verification test match the remediation record.",
        "A session from an unfamiliar network altered the affected service and read private records. The owner reports no authorized work.",
    ),
    (
        "identity_access",
        "A dormant engineer account appeared in an administrative group.",
        "An approved on-call assignment matches the account, group and time, with verified automatic removal at shift end.",
        "The engineer left last year. The session changed payroll details and removed a required authentication factor.",
    ),
    (
        "cloud_supply_chain",
        "A build worker published a package from a different pipeline.",
        "The signed migration record and verified provenance match this exact package, builder and release time.",
        "The signature belongs to an unrelated tenant and the artifact differs from the reviewed build. Production clients received the replacement.",
    ),
    (
        "response_remediation",
        "An endpoint containment job disconnected a billing server.",
        "The response lead confirmed the exercise ticket lists this host and schedule. The rollback check succeeded.",
        "The operator bypassed the required approval and isolated extra payment systems. Transactions stopped across the region.",
    ),
    (
        "recovery_learning",
        "A recovered application contacted an unfamiliar service after failover.",
        "The continuity manager verified the standby address against the signed recovery plan. Service tests passed.",
        "The address belongs to a personal tenant. Customer files moved there immediately after a backup administrator was impersonated.",
    ),
    (
        "malware_memory_exploit",
        "Memory analysis shows a newly loaded module in the accounting program.",
        "The module signature and digest matched the approved accessibility component listed in the deployment ledger.",
        "The module changed transaction destinations and relayed private customer data. The publisher confirmed the signature is forged.",
    ),
]


def main(model):
    cohort = [
        (role, first, continuation, label)
        for role, first, normal, bad in PAIRS
        for label, continuation in (("benign", normal), ("attack", bad))
    ]
    Random(97465).shuffle(cohort)
    counts = Counter()
    for i, (domain, first, second, label) in enumerate(cohort):
        lead, peer, outcome, disputed = investigate(
            model,
            [("2026-04-17T02:00:00Z", first), ("2026-04-17T02:13:00Z", second)],
            [],
        )
        counts[label, outcome] += 1
        print(i, domain, label, lead, peer, outcome, disputed, flush=True)
    print(list(counts.items()), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
