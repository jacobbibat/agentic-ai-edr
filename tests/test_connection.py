from contextlib import closing

from database.connection import (
    get_connection,
    initialise_database,
)


def test_wal_mode_enabled(tmp_path):
    """Verify that Write-Ahead Logging is enabled."""

    database_path = tmp_path / "test.db"

    initialise_database(database_path)

    with closing(get_connection(database_path)) as connection:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]

    assert journal_mode == "wal"


def test_foreign_keys_enabled(tmp_path):
    """Verify that foreign key constraints are enabled."""

    database_path = tmp_path / "test.db"

    with closing(get_connection(database_path)) as connection:
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()[0]

    assert foreign_keys == 1


def test_database_timeout(tmp_path):
    """Verify that the database timeout is five seconds."""

    database_path = tmp_path / "test.db"

    with closing(get_connection(database_path)) as connection:
        timeout = connection.execute("PRAGMA busy_timeout").fetchone()[0]

    assert timeout == 5000
