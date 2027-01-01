"""Role guidance shared by Gabriel's local Workbench and offline exercises."""

LESSONS = {
    "threat_intelligence": (
        "Compare the indicator's original owner and dates to the ownership at contact. "
        "Verify a changed registration with current service evidence. An expired domain "
        "can have a new legitimate operator. Check for any continuing abuse."
    ),
    "identity_access": (
        "Check when the owner approved a renewal, the exact privileges and when access "
        "stopped. Expiry at the agreed end supports compliance. Use after expiry or "
        "authority granted after the action does not."
    ),
    "response_remediation": (
        "Verify the fault, the change made and the measured result after the change. "
        "A scoped, successful retest can explain an anomaly. A proposed fix, failed "
        "retest or separate adverse effect leaves the question open."
    ),
}
