from flask import Flask, jsonify, render_template, request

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
            return jsonify({
                "error": "Limit must be an integer."
            }), 400

        # Validate the requested limit.
        if limit < 1 or limit > 500:
            return jsonify({
                "error": "Limit must be between 1 and 500."
            }), 400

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

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", debug=True)
