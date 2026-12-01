
/**
 * Extract the process name from a Windows file path.
 */
function processName(path) {

    if (!path) {
        return "Unknown";
    }

    return path.split("\\").pop();
}


/**
 * Display endpoint security events.
 */
function displayEvents(events) {

    const tableBody = document.getElementById(
        "events-table-body"
    );

    tableBody.replaceChildren();

    // Handle an empty collection.
    if (events.length === 0) {

        const row = tableBody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 5;
        cell.textContent = "No events found";

        return;
    }

    // Create a table row for each event.
    events.forEach(event => {

        const row = tableBody.insertRow();
        const data = event.event_data;

        // Timestamp.
        row.insertCell().textContent =
            event.timestamp;

        // Sysmon Event ID.
        row.insertCell().textContent =
            event.sysmon_event_id;

        // Process name.
        row.insertCell().textContent =
            processName(data.Image);

        // Parent process name.
        row.insertCell().textContent =
            processName(data.ParentImage);

        // Event details button.
        const actionCell = row.insertCell();

        const button = document.createElement("button");

        button.className = "button is-small is-info";
        button.textContent = "View Details";

        button.addEventListener("click", () => {
            showEventDetails(event);
        });

        actionCell.appendChild(button);
    });
}


/**
 * Display the full event data in a modal.
 */
function showEventDetails(event) {

    const modal = document.getElementById(
        "event-detail-modal"
    );

    const jsonDisplay = document.getElementById(
        "event-json"
    );

    jsonDisplay.textContent = JSON.stringify(
        event.event_data,
        null,
        4
    );

    modal.classList.add("is-active");
}


/**
 * Close the event details modal.
 */
function closeEventDetails() {

    const modal = document.getElementById(
        "event-detail-modal"
    );

    modal.classList.remove("is-active");
}


/**
 * Initialise the Events page.
 */
document.addEventListener("DOMContentLoaded", () => {

    // Initialise reusable pagination.
    const pagination = new PaginationController({
        endpoint: "/api/events/paginated",
        renderItems: displayEvents,
        statusId: "events-status",
        lastUpdatedId: "events-last-updated",
        pageSize: 10,
        refreshInterval: 5000
    });

    pagination.initialise();

    // Close modal using the close button.
    document.getElementById("close-modal")
        .addEventListener("click", closeEventDetails);

    // Close modal by clicking the background.
    document.querySelector(
        "#event-detail-modal .modal-background"
    ).addEventListener("click", closeEventDetails);

    // Close modal using the Escape key.
    document.addEventListener("keydown", event => {

        if (event.key === "Escape") {
            closeEventDetails();
        }
    });
});
