const REFRESH_INTERVAL = 5000;

let isLoading = false;

async function loadDashboard() {

    // Prevent overlapping requests.
    if (isLoading) {
        return;
    }

    isLoading = true;

    const status = document.getElementById("dashboard-status");
    const lastUpdated = document.getElementById("last-updated");

    try {
        // Retrieve dashboard statistics.
        const statsResponse = await fetch("/api/dashboard/stats");

        if (!statsResponse.ok) {
            throw new Error("Failed to load dashboard statistics");
        }

        const stats = await statsResponse.json();

        // Retrieve security alerts.
        const alertsResponse = await fetch(
            "/api/alerts/paginated?page=1&limit=10"
        );

        if (!alertsResponse.ok) {
            throw new Error("Failed to load security alerts");
        }

        const alertsResult = await alertsResponse.json();
        const alerts = alertsResult.items;

        // Update the summary cards.
        document.getElementById("total-events").textContent =
            stats.total_events;

        document.getElementById("total-alerts").textContent =
            stats.total_alerts;

        document.getElementById("high-severity").textContent =
            stats.high_severity;

        // Update the alerts table.
        const tableBody = document.getElementById("alerts-table-body");

        tableBody.replaceChildren();

        // Handle an empty database.
        if (alerts.length === 0) {

            const row = tableBody.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 4;
            cell.textContent = "No security alerts found.";

        } else {

            // Display the 10 most recent alerts.
            alerts.slice(0, 10).forEach(alert => {

                const row = tableBody.insertRow();

                row.insertCell().textContent = alert.rule_id;
                row.insertCell().textContent = alert.rule_name;

                row.insertCell().appendChild(
                    createSeverityTag(alert.severity)
                );

                row.insertCell().textContent = alert.status;
            });
        }

        // Update the connection status.
        status.textContent = "Connected";
        status.className = "tag is-success is-light";

        // Display the last successful refresh time.
        lastUpdated.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        console.error("Dashboard loading failed:", error);

        status.textContent = "Connection error";
        status.className = "tag is-danger is-light";

    } finally {

        // Allow the next polling request.
        isLoading = false;
    }
}


// Start automatic dashboard refresh.
document.addEventListener("DOMContentLoaded", () => {

    // Load immediately.
    loadDashboard();

    // Refresh every five seconds.
    setInterval(loadDashboard, REFRESH_INTERVAL);

});