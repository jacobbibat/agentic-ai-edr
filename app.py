from flask import Flask, jsonify, render_template, request

from api.pagination import get_pagination_parameters
from api.validation import validate_alert_update
from database.connection import (
    DATABASE_PATH,
    initialise_database,
)
from database.repository import SecurityRepository


def create_app(database_path=DATABASE_PATH):
    """Create and configure the Flask application."""

    app = Flask(__name__)

    # Initialise the specified database.
    initialise_database(database_path)

    # Create repository for this application.
    repository = SecurityRepository(database_path)

    @app.get("/api/alerts")
    def get_alerts():
        """Return all security alerts as JSON."""

        alerts = repository.get_all_alerts()

        return jsonify(alerts)

    # New dashboard route.
    @app.get("/")
    def dashboard():
        return render_template("dashboard.html")

    # Dashboard Stats API
    @app.get("/api/dashboard/stats")
    def dashboard_stats():
        """Return event and alert statistics."""

        stats = repository.get_dashboard_stats()

        return jsonify(stats)

    @app.get("/api/events")
    def get_events():
        """Return stored endpoint security events."""

        try:
            limit = int(request.args.get("limit", "100"))

        except ValueError:
            return jsonify({"error": "Limit must be an integer."}), 400

        # Validate the requested limit.
        if limit < 1 or limit > 500:
            return jsonify({"error": "Limit must be between 1 and 500."}), 400

        events = repository.get_all_events(limit=limit)

        return jsonify(events)

    @app.get("/events")
    def events_page():
        """Display endpoint events page"""
        return render_template("events.html")

    # Display security alerts page
    @app.get("/alerts")
    def alerts_page():
        return render_template("alerts.html")

    @app.get("/api/events/paginated")
    def get_paginated_events():
        """Return paginated endpoint security events."""

        try:
            parameters = get_pagination_parameters()

        except ValueError as error:
            return jsonify({"error": str(error)}), 400

        result = repository.get_paginated_events(**parameters)

        return jsonify(result)

    @app.get("/api/alerts/paginated")
    def get_paginated_alerts():
        """Return paginated security alerts."""

        try:
            parameters = get_pagination_parameters()

        except ValueError as error:
            return jsonify({"error": str(error)}), 400

        result = repository.get_paginated_alerts(**parameters)

        return jsonify(result)

    @app.patch("/api/alerts/<int:alert_id>")
    def update_alert(alert_id):

        data = request.get_json(silent=True)

        try:
            validated_data = validate_alert_update(data)

        except ValueError as error:
            return jsonify({"error": str(error)}), 400

        updated = repository.update_alert(
            alert_id,
            **validated_data,
        )

        if not updated:
            return jsonify({"error": "Alert not found."}), 404

        return jsonify({"message": "Alert updated successfully."}), 200

    @app.get("/api/events/<int:event_id>")
    def get_event(event_id):
        """Return a single endpoint security event."""

        event = repository.get_event_by_id(event_id)

        if event is None:
            return jsonify({"error": "Event not found"}), 404

        return jsonify(event)

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", debug=True)  # nosec B201
