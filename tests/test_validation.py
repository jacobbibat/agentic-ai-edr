import pytest

from api.validation import validate_alert_update


# Test valid alert management information.
def test_valid_alert_update():

    data = {
        "status": "Resolved",
        "classification": "True Positive",
        "analyst_notes": "Suspicious activity confirmed.",
    }

    result = validate_alert_update(data)

    assert result == data


# Test all supported alert statuses.
@pytest.mark.parametrize("status", ["New", "In Progress", "Resolved"])
def test_valid_statuses(status):

    data = {"status": status, "classification": "Unclassified"}

    result = validate_alert_update(data)

    assert result["status"] == status


# Test all supported alert classifications.
@pytest.mark.parametrize(
    "classification",
    ["Unclassified", "True Positive", "False Positive", "Benign Positive"],
)
def test_valid_classifications(classification):

    data = {"status": "New", "classification": classification}

    result = validate_alert_update(data)

    assert result["classification"] == classification


# Test an unsupported alert status.
def test_invalid_status():

    data = {"status": "Invalid", "classification": "Unclassified"}

    with pytest.raises(ValueError, match="Invalid alert status"):
        validate_alert_update(data)


# Test an unsupported alert classification.
def test_invalid_classification():

    data = {"status": "New", "classification": "Invalid"}

    with pytest.raises(ValueError, match="Invalid alert classification"):
        validate_alert_update(data)


# Test missing status.
def test_missing_status():

    data = {"classification": "Unclassified"}

    with pytest.raises(ValueError, match="Invalid alert status"):
        validate_alert_update(data)


# Test missing classification.
def test_missing_classification():

    data = {"status": "New"}

    with pytest.raises(ValueError, match="Invalid alert classification"):
        validate_alert_update(data)


# Test that analyst notes are optional.
def test_optional_analyst_notes():

    data = {"status": "Resolved", "classification": "False Positive"}

    result = validate_alert_update(data)

    assert result["analyst_notes"] == ""


# Test empty analyst notes.
def test_empty_analyst_notes():

    data = {"status": "New", "classification": "Unclassified", "analyst_notes": ""}

    result = validate_alert_update(data)

    assert result["analyst_notes"] == ""


# Test removal of unnecessary whitespace.
def test_analyst_notes_whitespace():

    data = {
        "status": "Resolved",
        "classification": "True Positive",
        "analyst_notes": "  Investigation completed.  ",
    }

    result = validate_alert_update(data)

    assert result["analyst_notes"] == "Investigation completed."


# Test incorrectly formatted analyst notes.
@pytest.mark.parametrize("notes", [123, None, [], {}, True])
def test_invalid_analyst_notes(notes):

    data = {"status": "New", "classification": "Unclassified", "analyst_notes": notes}

    with pytest.raises(TypeError, match="Analyst notes must be a string"):
        validate_alert_update(data)


# Test incorrectly formatted request data.
@pytest.mark.parametrize("data", [None, [], "Invalid", 123])
def test_invalid_request_data(data):

    with pytest.raises(TypeError, match="Invalid request data"):
        validate_alert_update(data)
