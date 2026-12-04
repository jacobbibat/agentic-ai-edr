import json
from contextlib import closing
from pathlib import Path

from database.connection import DATABASE_PATH, get_connection
from database.pagination import Paginator


class SecurityRepository:
    """Store and retrieve security events and alerts."""

    def __init__(self, database_path: str | Path = DATABASE_PATH):
        self.database_path = database_path

    def save_event_with_alerts(
        self,
        event: dict,
        alerts: list[dict],
    ) -> int:
        """Save one event and all its alerts atomically"""

        # Opening the db connection, closing() ensures connection is closed when we're finished, even if we have an error
        with closing(get_connection(self.database_path)) as connection:
            # Start a transaction explicitly
            connection.execute("BEGIN")

            try:
                # Store the original Sysmon event.
                cursor = connection.execute(
                    """
                    INSERT INTO security_events (
                        sysmon_event_id,
                        timestamp,
                        endpoint,
                        event_data
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        event["EventID"],
                        event["UtcTime"],
                        event["Computer"],
                        json.dumps(
                            event
                        ),  # event_data stores text, convert dictionary into JSON so SQLite can store
                    ),
                )

                # Retrieve the new event's database ID.
                event_id = cursor.lastrowid  # Gives a private key generated for that inserted row, i.e SQLite id = 7, we use event_id = 7 when inserting its alerts

                # Ensure SQLite returned a valid event ID
                if event_id is None:
                    raise RuntimeError("Failed to retrieve the inserted event ID.")

                # Save every generated alert
                for alert in alerts:
                    connection.execute(
                        """
                        INSERT INTO security_alerts (
                            event_id,
                            rule_id,
                            rule_name,
                            severity,
                            status,
                            evidence
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event_id,
                            alert["rule_id"],
                            alert["rule_name"],
                            alert["severity"],
                            alert["status"],
                            json.dumps(alert["evidence"]),
                        ),
                    )

                    # Make all changes permanent
                connection.commit()

            except Exception:
                # Undo pending changes if anything fails
                connection.rollback()
                raise

        return event_id

    def get_all_alerts(self) -> list[dict]:
        """Retrieve all alerts with their endpoint information."""

        with closing(get_connection(self.database_path)) as connection:
            rows = connection.execute(
                """
                SELECT
                    a.id,
                    a.event_id,
                    a.rule_id,
                    a.rule_name,
                    a.severity,
                    a.status,
                    a.classification,
                    a.analyst_notes,
                    a.created_at,
                    a.updated_at,
                    a.evidence,
                    e.endpoint,
                    e.timestamp
                FROM security_alerts AS a
                JOIN security_events AS e
                    ON a.event_id = e.id
                ORDER BY a.id DESC
                """
            ).fetchall()  # Retrieves all rows from returned query

            alerts = []

            for row in rows:
                alert = dict(row)

                # Convert the evidence JSON string into a dictionary.
                alert["evidence"] = json.loads(alert["evidence"])

                alerts.append(alert)

            return alerts

    def get_event_by_id(self, event_id: int) -> dict | None:
        """Retrieve a single event using its database ID."""

        with closing(get_connection(self.database_path)) as connection:
            row = connection.execute(
                """
                SELECT *
                FROM security_events
                WHERE id = ?
                """,
                (event_id,),
            ).fetchone()  # Retrieves one row or None if no row exists

            if row is None:
                return None

            event = dict(row)  # converts SQLite row into Python dictionary
            event["event_data"] = json.loads(event["event_data"])

            return event

    def get_all_events(self, limit: int | None = None) -> list[dict]:
        """Retrieve stored endpoint events with an optional limit."""

        query = """
            SELECT
                id,
                sysmon_event_id,
                timestamp,
                endpoint,
                event_data
            FROM security_events
            ORDER BY id DESC
        """

        parameters = ()

        # Apply a retrieval limit if provided.
        if limit is not None:
            query += " LIMIT ?"
            parameters = (limit,)

        with closing(get_connection(self.database_path)) as connection:
            rows = connection.execute(
                query,
                parameters,
            ).fetchall()

        events = []

        for row in rows:
            event = dict(row)

            # Convert stored JSON text back into a Python dictionary.
            event["event_data"] = json.loads(event["event_data"])

            events.append(event)

        return events

    def _paginate(
        self,
        paginator: Paginator,
        snapshot_query: str,
        count_query: str,
        data_query: str,
        snapshot_id: int | None = None,
    ) -> dict:
        """Execute paginated database queries"""

        with closing(get_connection(self.database_path)) as connection:
            # Ensure all queries use consistant database views
            connection.execute("BEGIN")

            # Create snapshot if none provided
            if snapshot_id is None:
                snapshot_id = connection.execute(snapshot_query).fetchone()[0]

            # Count records within snapshot
            total_items = connection.execute(
                count_query,
                (snapshot_id,),
            ).fetchone()[0]

            # Retrieve the requested page
            rows = connection.execute(
                data_query,
                (
                    snapshot_id,
                    paginator.limit,
                    paginator.offset,
                ),
            ).fetchall()

            return {
                "items": [dict(row) for row in rows],
                "pagination": paginator.get_metadata(
                    total_items,
                    snapshot_id,
                ),
            }

    def get_paginated_events(
        self,
        page: int = 1,
        limit: int = 10,
        snapshot_id: int | None = None,
    ) -> dict:
        """Retrieve a pagination collection of endpoint events"""

        paginator = Paginator(page, limit)

        snapshot_query = """
            SELECT COALESCE(MAX(id), 0)
            FROM security_events
        """

        count_query = """
            SELECT COUNT(*)
            FROM security_events
            WHERE id <= ?
        """

        data_query = """
            SELECT
                id,
                sysmon_event_id,
                timestamp,
                endpoint,
                event_data
            FROM security_events
                WHERE id <= ?
                ORDER BY id DESC
                LIMIT ? OFFSET ?
        """

        result = self._paginate(
            paginator,
            snapshot_query,
            count_query,
            data_query,
            snapshot_id,
        )

        # Convert stored JSON into Python dictionaries.
        for event in result["items"]:
            event["event_data"] = json.loads(event["event_data"])

        return result

    def get_paginated_alerts(
        self,
        page: int = 1,
        limit: int = 10,
        snapshot_id: int | None = None,
    ) -> dict:
        """Retrieve a paginated collection of security alerts."""

        paginator = Paginator(page, limit)

        snapshot_query = """
            SELECT COALESCE(MAX(id), 0)
            FROM security_alerts
        """

        count_query = """
            SELECT COUNT(*)
            FROM security_alerts
            WHERE id <= ?
        """

        data_query = """
            SELECT
                a.id,
                a.event_id,
                a.rule_id,
                a.rule_name,
                a.severity,
                a.status,
                a.evidence,
                a.classification,
                a.analyst_notes,
                a.created_at,
                a.updated_at,
                e.endpoint,
                e.timestamp
            FROM security_alerts AS a
            JOIN security_events AS e
                ON a.event_id = e.id
            WHERE a.id <= ?
            ORDER BY a.id DESC
            LIMIT ? OFFSET ?
        """

        result = self._paginate(
            paginator,
            snapshot_query,
            count_query,
            data_query,
            snapshot_id,
        )

        # Convert stored alert evidence into Python dictionaries.
        for alert in result["items"]:
            alert["evidence"] = json.loads(alert["evidence"])

        return result

    def update_alert(
        self,
        alert_id: int,
        status: str,
        classification: str,
        analyst_notes: str,
    ) -> bool:
        """Update an alert's investigation details."""

        with closing(get_connection(self.database_path)) as connection:
            cursor = connection.execute(
                """
                UPDATE security_alerts
                SET
                    status = ?,
                    classification = ?,
                    analyst_notes = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    status,
                    classification,
                    analyst_notes,
                    alert_id,
                ),
            )

            connection.commit()

            return cursor.rowcount > 0

    def get_dashboard_stats(self) -> dict:
        """Return statistics for security dashboard"""

        with closing(get_connection(self.database_path)) as connection:
            # Count all stored security events
            total_events = connection.execute(
                "SELECT COUNT(*) FROM security_events"
            ).fetchone()[0]

            # Count all generated alerts
            total_alerts = connection.execute(
                "SELECT COUNT(*) FROM security_alerts"
            ).fetchone()[0]

            # Count all alerts by severity
            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS total
                FROM security_alerts
                GROUP BY severity
                """
            ).fetchall()

        severity_counts = {
            "High": 0,
            "Medium": 0,
            "Low": 0,
        }
        for row in severity_rows:
            severity_counts[row["severity"]] = row["total"]

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "high_severity": severity_counts["High"],
            "medium_severity": severity_counts["Medium"],
            "low_severity": severity_counts["Low"],
        }

    def event_exists(self, event: dict) -> bool:
        """Checks whether a real Sysmon event is already stored"""

        record_id = event.get("EventRecordID")
        channel = event.get("System", {}).get("Channel")

        if record_id is None or channel is None:
            return False

        with closing(get_connection(self.database_path)) as connection:
            row = connection.execute(
                """
                SELECT 1
                FROM security_events
                WHERE endpoint = ?
                AND json_extract(event_data, '$.System.Channel') = ?
                AND json_extract(event_data, '$.EventRecordID') = ?
                AND timestamp = ?
                LIMIT 1
                """,
                (
                    event["Computer"],
                    channel,
                    record_id,
                    event["UtcTime"],
                ),
            ).fetchone()

        return row is not None

    # Checkpoint methods
    def get_checkpoint(self, endpoint: str, channel: str) -> int:
        """Retrieve the last processed event record ID."""

        with closing(get_connection(self.database_path)) as connection:
            row = connection.execute(
                """
                SELECT latest_record_id
                FROM collection_checkpoints
                WHERE endpoint = ?
                AND channel = ?
                """,
                (endpoint, channel),
            ).fetchone()

        # No checkpoint exists yet
        if row is None:
            return 0  # Endpoint starts retrieving from oldest available events

        return row["latest_record_id"]

    def save_checkpoint(
        self,
        endpoint: str,
        channel: str,
        latest_record_id: int,
    ) -> None:
        """Save the collection progress for an endpoint"""

        with closing(get_connection(self.database_path)) as connection:
            connection.execute(
                """
                INSERT INTO collection_checkpoints (
                    endpoint,
                    channel,
                    latest_record_id  
                )
                VALUES(?, ?, ?)

                ON CONFLICT(endpoint, channel)
                DO UPDATE SET
                    latest_record_id = excluded.latest_record_id,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (endpoint, channel, latest_record_id),
            )

            connection.commit()

    def delete_expired_events(self) -> int:
        """Delete events older than 24 hours without associated alerts."""

        with closing(get_connection(self.database_path)) as connection:
            cursor = connection.execute(
                """
                DELETE FROM security_events
                WHERE created_at < datetime('now', '-1 day')
                AND NOT EXISTS (
                    SELECT 1
                    FROM security_alerts
                    WHERE security_alerts.event_id = security_events.id
                )
                """
            )

            connection.commit()

            return cursor.rowcount
