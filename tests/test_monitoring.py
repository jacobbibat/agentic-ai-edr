import sqlite3
import sys
from unittest.mock import Mock

import pytest

import main


class FakeWindowsError(Exception):
    """Simulate a Windows API error."""

    def __init__(self, winerror):
        self.winerror = winerror
        super().__init__(f"Windows error: {winerror}")


@pytest.fixture
def monitoring_setup(monkeypatch):
    """Prepare an isolated monitoring environment."""

    monkeypatch.setattr(main, "cleanup_events", Mock())

    # Simulate the Windows-specific dependency.
    fake_pywintypes = Mock()
    fake_pywintypes.error = FakeWindowsError

    monkeypatch.setitem(
        sys.modules,
        "pywintypes",
        fake_pywintypes,
    )

    # Prevent interaction with the real database.
    monkeypatch.setattr(
        main,
        "initialise_database",
        Mock(),
    )

    # Mock event processing.
    mock_process = Mock()

    monkeypatch.setattr(
        main,
        "process_events",
        mock_process,
    )

    # Prevent actual waiting during tests.
    mock_sleep = Mock()

    monkeypatch.setattr(
        main.time,
        "sleep",
        mock_sleep,
    )

    return mock_process, mock_sleep


def test_database_locked_retries(monitoring_setup):
    """Verify that monitoring retries after a database lock."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = [
        sqlite3.OperationalError("database is locked"),
        KeyboardInterrupt(),
    ]

    main.main([])

    assert mock_process.call_count == 2

    mock_sleep.assert_called_once_with(main.RETRY_INTERVAL)


def test_access_denied_stops_monitoring(
    monitoring_setup,
    capsys,
):
    """Verify that access denied stops monitoring."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = FakeWindowsError(5)

    main.main([])

    assert mock_process.call_count == 1

    mock_sleep.assert_not_called()

    output = capsys.readouterr().out

    assert "Access denied" in output


def test_rpc_unavailable_retries(monitoring_setup):
    """Verify that an unavailable RPC server triggers a retry."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = [
        FakeWindowsError(1722),
        KeyboardInterrupt(),
    ]

    main.main([])

    assert mock_process.call_count == 2

    mock_sleep.assert_called_once_with(main.RETRY_INTERVAL)


def test_unexpected_database_error(monitoring_setup):
    """Verify that unexpected database errors are raised."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = sqlite3.OperationalError("no such table")

    with pytest.raises(sqlite3.OperationalError):
        main.main([])

    mock_sleep.assert_not_called()


def test_unexpected_windows_error(monitoring_setup):
    """Verify that unexpected Windows errors are raised."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = FakeWindowsError(9999)

    with pytest.raises(FakeWindowsError):
        main.main([])

    mock_sleep.assert_not_called()


def test_keyboard_interrupt(
    monitoring_setup,
    capsys,
):
    """Verify that Ctrl+C gracefully stops monitoring."""

    mock_process, mock_sleep = monitoring_setup

    mock_process.side_effect = KeyboardInterrupt()

    main.main([])

    output = capsys.readouterr().out

    assert "EDR monitoring stopped." in output

    mock_sleep.assert_not_called()


def test_default_collection_mode():
    """Verify that resume mode is enabled by default."""

    args = main.parse_arguments([])

    assert args.fresh is False


def test_fresh_collection_mode():
    """Verify that the fresh argument is recognised."""

    args = main.parse_arguments(["--fresh"])

    assert args.fresh is True


def test_invalid_argument():
    """Verify that unsupported arguments are rejected."""

    with pytest.raises(SystemExit) as error:
        main.parse_arguments(["--invalid"])

    assert error.value.code == 2


def test_fresh_checkpoint_initialisation(monkeypatch):
    """Verify that fresh mode saves the latest record ID."""

    repository = Mock()
    repository.get_checkpoint.return_value = 3000

    monkeypatch.setattr(
        main,
        "get_latest_record_id",
        Mock(return_value=8000),
    )

    main.initialise_fresh_checkpoint(
        repository,
        "TEST-ENDPOINT",
        "Microsoft-Windows-Sysmon/Operational",
    )

    repository.save_checkpoint.assert_called_once_with(
        "TEST-ENDPOINT",
        "Microsoft-Windows-Sysmon/Operational",
        8000,
    )


# Empty Sysmon log
def test_fresh_checkpoint_empty_log(monkeypatch):
    """Verify fresh mode when the Sysmon log is empty."""

    repository = Mock()
    repository.get_checkpoint.return_value = 3000

    monkeypatch.setattr(
        main,
        "get_latest_record_id",
        Mock(return_value=0),
    )

    main.initialise_fresh_checkpoint(
        repository,
        "TEST-ENDPOINT",
        "Microsoft-Windows-Sysmon/Operational",
    )

    repository.save_checkpoint.assert_called_once_with(
        "TEST-ENDPOINT",
        "Microsoft-Windows-Sysmon/Operational",
        0,
    )


# Test Sysmon initialises once
def test_fresh_mode_initialises_once(
    monitoring_setup,
    monkeypatch,
):
    """Verify that fresh mode resets the checkpoint only once."""

    mock_process, _mock_sleep = monitoring_setup

    mock_initialise = Mock()

    monkeypatch.setattr(
        main,
        "initialise_fresh_checkpoint",
        mock_initialise,
    )

    mock_process.side_effect = [
        0,
        0,
        KeyboardInterrupt(),
    ]

    main.main(["--fresh"])

    mock_initialise.assert_called_once()

    assert mock_process.call_count == 3


def test_resume_mode_preserves_checkpoint(
    monitoring_setup,
    monkeypatch,
):
    """Verify that resume mode does not reset the checkpoint."""

    mock_process, _mock_sleep = monitoring_setup

    mock_initialise = Mock()

    monkeypatch.setattr(
        main,
        "initialise_fresh_checkpoint",
        mock_initialise,
    )

    mock_process.side_effect = KeyboardInterrupt()

    main.main([])

    mock_initialise.assert_not_called()


def test_fresh_checkpoint_retrieval_failure(monkeypatch):
    """Verify that failed retrieval does not overwrite the checkpoint."""

    repository = Mock()
    repository.get_checkpoint.return_value = 3000

    monkeypatch.setattr(
        main,
        "get_latest_record_id",
        Mock(side_effect=FakeWindowsError(5)),
    )

    with pytest.raises(FakeWindowsError):
        main.initialise_fresh_checkpoint(
            repository,
            "TEST-ENDPOINT",
            "Microsoft-Windows-Sysmon/Operational",
        )

    repository.save_checkpoint.assert_not_called()
