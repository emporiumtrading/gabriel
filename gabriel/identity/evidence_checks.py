"""Additional checks for local specialist review of defensive evidence."""

CHECKS = {
    "detection_engineering": (
        "Verify that examples actually exercise the rule's trigger, boundary and reset. "
        "If a required condition was never tested, coverage remains unknown. "
        "Distinguish absent testing from a documented failure on a real incident."
    ),
    "malware_memory_exploit": (
        "Correlate a confirmed implant with actual changes made by the affected process. "
        "A clean reference build can corroborate tampering. Separate a mere signature "
        "or simulation from verified effects on the running system."
    ),
}
