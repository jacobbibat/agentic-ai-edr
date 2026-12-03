import sqlite3
from pathlib import Path

# Find database folder
DATABASE_DIR = Path(__file__).resolve().parent

# Database file will be created inside database
DATABASE_PATH = DATABASE_DIR / "edr.db"

# SQL file containing our CREATE TABLE statements
SCHEMA_PATH = DATABASE_DIR / "schema.sql"


def get_connection(
    database_path: str | Path = DATABASE_PATH,
) -> sqlite3.Connection:
    """Create and configure database connection."""

    # Connect to the database file
    connection = sqlite3.connect(database_path, timeout=5.0)

    # We can access individual row by name, like row["endpoint"] -> FOR repository.py
    connection.row_factory = sqlite3.Row

    # Enforce relationships between tables, basically SQLite rejects inserting in SQL, makes sure both keys reference each other
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialise_database(
    database_path: str | Path = DATABASE_PATH,
) -> None:
    """Create the database tables uising schema.sql"""

    # Read the SQL schema from our file
    schema = SCHEMA_PATH.read_text(encoding="utf-8")

    # Open a database connection
    connection = get_connection(database_path)

    try:
        # Enable Write-Ahead Logging
        connection.execute("PRAGMA journal_mode = WAL")

        # Create the database tables and indexes.
        connection.executescript(schema)

        # Save changes
        connection.commit()

    except Exception:
        # Undo pending changes if possible
        connection.rollback()
        raise

    finally:
        # Close connection
        connection.close()
