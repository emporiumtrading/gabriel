"""Historical console lab evidence; this registry never supplies runtime authority."""

LAB_SOURCE = '2f50471f63d0d98050904feced70c3910fbd682d'
LAB_RUN = 47722716101
REGISTRY_VERSION = 1
# An accepted adapter needs separate product review. No adapter is admitted here.
ADMITTED_ADAPTERS = ()
LAB_CANDIDATES = (
    ('Wazuh', 'v4.14.9', 'Generated viewer and rendered alert views; native generated event reconciled.'),
    ('DFIR-IRIS', 'v2.4.24', 'Generated viewer and rendered list and assigned case detail.'),
)

REVIEW_REQUIREMENTS = (
    'Name an accountable owner and record the exact console, browser, extension and Gabriel build.',
    'Record approved read-only permissions, supported pages and explicit exclusions.',
    'Verify denial on write controls, unauthorized pages and changed tabs or account scope.',
    'Record a rollback and retest plan. Changes to a tested version or permissions make the prior result historical.',
)
