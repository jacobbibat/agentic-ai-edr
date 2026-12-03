import pytest

from database.connection import initialise_database
from database.repository import SecurityRepository


# Create a temporary repository for each test.
@pytest.fixture
def repository(tmp_path):

    database_path = tmp_path / "test_edr.db"

    initialise_database(database_path)

    return SecurityRepository(database_path)


# Create a sample security event and alert.
@pytest.fixture
def alert_id(repository):

    event = {
        "EventID": 1,
        "UtcTime": "2026-12-03 12:00:00.000",
        "Computer": "TEST-ENDPOINT",
        "Image": "powershell.exe",
        "ParentImage": "winword.exe",
        "CommandLine": "powershell.exe -NoProfile",
    }

    alerts = [
        {
            "rule_id": "EDR-001",
            "rule_name": "Word spawning PowerShell",
            "severity": "High",
            "status": "New",
            "evidence": {"Image": "powershell.exe", "ParentImage": "winword.exe"},
        }
    ]

    repository.save_event_with_alerts(event, alerts)

    return repository.get_all_alerts()[0]["id"]


# Test default alert management values.
def test_default_alert_values(repository, alert_id):

    alert = repository.get_all_alerts()[0]

    assert alert["id"] == alert_id
    assert alert["status"] == "New"
    assert alert["classification"] == "Unclassified"
    assert alert["analyst_notes"] == ""
    assert alert["updated_at"] is None


# Test successful alert updates.
def test_update_alert(repository, alert_id):

    updated = repository.update_alert(
        alert_id,
        status="Resolved",
        classification="True Positive",
        analyst_notes="Suspicious activity confirmed.",
    )

    assert updated is True

    alert = repository.get_all_alerts()[0]

    assert alert["status"] == "Resolved"
    assert alert["classification"] == "True Positive"
    assert alert["analyst_notes"] == "Suspicious activity confirmed."


# Test updating an alert without notes.
def test_update_without_notes(repository, alert_id):

    repository.update_alert(
        alert_id, status="In Progress", classification="Unclassified", analyst_notes=""
    )

    alert = repository.get_all_alerts()[0]

    assert alert["status"] == "In Progress"
    assert alert["analyst_notes"] == ""


# Test updating an alert that does not exist.
def test_update_nonexistent_alert(repository):

    updated = repository.update_alert(
        9999, status="Resolved", classification="False Positive", analyst_notes=""
    )

    assert updated is False


# Test that severity remains unchanged.
def test_severity_remains_unchanged(repository, alert_id):

    repository.update_alert(
        alert_id,
        status="Resolved",
        classification="False Positive",
        analyst_notes="Authorised activity.",
    )

    alert = repository.get_all_alerts()[0]

    assert alert["severity"] == "High"


# Test that the update timestamp is recorded.
def test_updated_timestamp(repository, alert_id):

    repository.update_alert(
        alert_id, status="In Progress", classification="Unclassified", analyst_notes=""
    )

    alert = repository.get_all_alerts()[0]

    assert alert["updated_at"] is not None


# Test replacing existing analyst notes.
def test_replace_analyst_notes(repository, alert_id):

    repository.update_alert(
        alert_id,
        status="In Progress",
        classification="Unclassified",
        analyst_notes="Initial investigation.",
    )

    repository.update_alert(
        alert_id,
        status="Resolved",
        classification="True Positive",
        analyst_notes="Investigation completed.",
    )

    alert = repository.get_all_alerts()[0]

    assert alert["analyst_notes"] == "Investigation completed."


# Test removing existing analyst notes.
def test_remove_analyst_notes(repository, alert_id):

    repository.update_alert(
        alert_id,
        status="In Progress",
        classification="Unclassified",
        analyst_notes="Initial investigation.",
    )

    repository.update_alert(
        alert_id, status="In Progress", classification="Unclassified", analyst_notes=""
    )

    alert = repository.get_all_alerts()[0]

    assert alert["analyst_notes"] == ""


# Test that updates persist in the database.
def test_alert_update_persistence(repository, alert_id):

    repository.update_alert(
        alert_id,
        status="Resolved",
        classification="Benign Positive",
        analyst_notes="Expected administrative activity.",
    )

    another_repository = SecurityRepository(repository.database_path)

    alert = another_repository.get_all_alerts()[0]

    assert alert["status"] == "Resolved"
    assert alert["classification"] == "Benign Positive"
    assert alert["analyst_notes"] == "Expected administrative activity."


# Test updated information in paginated alerts.
def test_paginated_alert_updates(repository, alert_id):

    repository.update_alert(
        alert_id,
        status="Resolved",
        classification="False Positive",
        analyst_notes="Activity confirmed as legitimate.",
    )

    result = repository.get_paginated_alerts(page=1, limit=10)

    alert = result["items"][0]

    assert alert["id"] == alert_id
    assert alert["status"] == "Resolved"
    assert alert["classification"] == "False Positive"
    assert alert["analyst_notes"] == "Activity confirmed as legitimate."
    assert alert["updated_at"] is not None


# Test that updating an alert does not modify detection evidence.
def test_detection_evidence_unchanged(repository, alert_id):

    original_alert = repository.get_all_alerts()[0]

    repository.update_alert(
        alert_id,
        status="Resolved",
        classification="True Positive",
        analyst_notes="Investigation completed.",
    )

    updated_alert = repository.get_all_alerts()[0]

    assert updated_alert["evidence"] == original_alert["evidence"]
    assert updated_alert["rule_id"] == original_alert["rule_id"]
    assert updated_alert["rule_name"] == original_alert["rule_name"]
    assert updated_alert["event_id"] == original_alert["event_id"]
    assert updated_alert["created_at"] == original_alert["created_at"]
