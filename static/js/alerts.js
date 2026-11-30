const REFRESH_INTERVAL = 5000;

let storedAlerts = [];
let isLoading = false;
let hasLoaded = false;


// Retrieve alerts from Flask
async function loadAlerts() {

    // Prevent overlapping requests
    if (isLoading) {
        return;
    }

    isLoading = true;

    const status = document.getElementById("alerts-status");

    const lastUpdated = document.getElementById(
        "alerts-last-updated"
    );

    try {
        const response = await fetch("/api/alerts");

        if (!response.ok) {
            throw new Error("Failed to retrieve alerts");
        }

        // Convert JSON response into JS array
        const newAlerts = await response.json();

        // Check whether the alerts have changed
        if (
            !hasLoaded ||
            JSON.stringify(newAlerts) !== JSON.stringify(storedAlerts)
        ) {
            displayAlerts(newAlerts);

            storedAlerts = newAlerts;
            hasLoaded = true;
        }

        // Update connection status
        status.textContent = "Connected";
        status.className = "tag is-success is-light";

        // Update the last successful refresh time
        lastUpdated.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        console.error("Error loading alerts:", error);

        status.textContent = "Connection error";
        status.className = "tag is-danger is-light";

        // Only display an error in the table if
        // no previous data has been successfully loaded
        if (!hasLoaded) {

            const tableBody = document.getElementById(
                "alerts-table-body"
            );

            tableBody.replaceChildren();

            const row = tableBody.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 6;
            cell.textContent = "Unable to load security alerts";
        }

    } finally {

        // Allow the next polling request
        isLoading = false;
    }
}


// Display the retrieved alerts in the table
function displayAlerts(alerts) {

    const tableBody = document.getElementById(
        "alerts-table-body"
    );

    // Remove existing table rows
    tableBody.replaceChildren();

    // Check whether alerts exist
    if (alerts.length === 0) {

        const row = tableBody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 6;
        cell.textContent = "No security alerts found";

        return;
    }

    // Create a table row for every alert
    alerts.forEach(alert => {

        const row = tableBody.insertRow();

        const alertID = `ALT-${String(alert.id).padStart(3, "0")}`;

        // Populate table cells
        row.insertCell().textContent = alertID;

        row.insertCell().textContent = alert.rule_name;

        row.insertCell().appendChild(
            createSeverityTag(alert.severity)
        );

        row.insertCell().textContent = alert.status;

        row.insertCell().textContent =
            alert.classification ?? "-";

        row.insertCell().textContent = alert.timestamp;

        // Make the row clickable
        row.classList.add("alert-row");
        row.tabIndex = 0;
        row.setAttribute("role", "button");

        row.addEventListener("click", () => {
            showAlertDetails(alert);
        });

        // Allow keyboard navigation
        row.addEventListener("keydown", (event) => {

            if (event.key === "Enter" || event.key === " ") {

                event.preventDefault();

                showAlertDetails(alert);
            }
        });
    });
}


// Modal for showing alert details
function showAlertDetails(alert) {

    const modal = document.getElementById(
        "alert-detail-modal"
    );

    // Display alert ID in the modal header
    const alertID = `ALT-${String(alert.id).padStart(3, "0")}`;

    document.getElementById("detail-alert-id").textContent =
        alertID;

    // Display severity
    const severityDisplay = document.getElementById(
        "detail-severity"
    );

    severityDisplay.replaceChildren();

    severityDisplay.appendChild(
        createSeverityTag(alert.severity)
    );

    // Display the overview tab
    switchTab("overview");

    // Open the modal
    modal.classList.add("is-active");
}


// Close the alert details modal
function closeAlertDetails() {

    document.getElementById(
        "alert-detail-modal"
    ).classList.remove("is-active");
}


// Switch between alert detail tabs
function switchTab(tabName) {

    // Remove highlight from existing tabs
    document.querySelectorAll("#alert-detail-modal [data-tab]")
        .forEach(tab => {
            tab.classList.remove("is-active");
        });

    // Hide all tab content
    document.querySelectorAll("#alert-detail-modal [id^='tab-']")
        .forEach(content => {
            content.classList.add("is-hidden");
        });

    // Highlight the selected tab
    document.querySelector(
        `#alert-detail-modal [data-tab="${tabName}"]`
    ).classList.add("is-active");

    // Display selected tab content
    document.getElementById(`tab-${tabName}`)
        .classList.remove("is-hidden");
}


// Initialisation of the page when HTML is loaded
document.addEventListener("DOMContentLoaded", () => {

    // Retrieve and display alerts immediately
    loadAlerts();

    // Automatically refresh alerts every five seconds
    setInterval(loadAlerts, REFRESH_INTERVAL);

    // Close modal using header button
    document.getElementById("close-modal")
        .addEventListener("click", closeAlertDetails);

    // Close modal when clicking outside
    document.addEventListener("click", (event) => {

        const modal = document.getElementById(
            "alert-detail-modal"
        );

        if (
            modal.classList.contains("is-active") &&
            !modal.contains(event.target) &&
            !event.target.closest(".alert-row")
        ) {
            closeAlertDetails();
        }
    });

    // Modal tab navigation
    document.querySelectorAll("#alert-detail-modal [data-tab]")
        .forEach(tab => {

            tab.querySelector("a")
                .addEventListener("click", (event) => {

                    event.preventDefault();

                    switchTab(tab.dataset.tab);
                });
        });

    // Close modal using footer button
    document.getElementById("close-modal-footer")
        .addEventListener("click", closeAlertDetails);

    // Close modal by pressing Escape
    document.addEventListener("keydown", (event) => {

        if (event.key === "Escape") {
            closeAlertDetails();
        }
    });
});