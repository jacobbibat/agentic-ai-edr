VALID_STATUSES = {
    "New",
    "In Progress",
    "Resolved",
}

VALID_CLASSIFICATIONS = {
    "Unclassified",
    "True Positive",
    "False Positive",
    "Benign Positive",
}


def validate_alert_update(data: dict) -> dict:
    """Validate alert management information."""

    if not isinstance(data, dict):
        raise ValueError("Invalid request data.")

    status = data.get("status")
    classification = data.get("classification")
    analyst_notes = data.get("analyst_notes", "")

    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise ValueError("Invalid alert status.")

    if (
        not isinstance(classification, str)
        or classification not in VALID_CLASSIFICATIONS
    ):
        raise ValueError("Invalid alert classification.")

    if not isinstance(analyst_notes, str):
        raise ValueError("Analyst notes must be a string.")

    return {
        "status": status,
        "classification": classification,
        "analyst_notes": analyst_notes.strip(),
    }