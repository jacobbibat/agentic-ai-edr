const REFRESH_INTERVAL = 5000;
const EVENT_LIMIT = 100;

let storedEvents = [];
let isLoading = false;
let hasLoaded = false;


// Retrieve events from Flask
async function loadEvents() {

    // Prevent overlapping requests
    if (isLoading) {
        return;
    }

    isLoading = true;

    const status = document.getElementById("events-status");

    const lastUpdated = document.getElementById(
        "events-last-updated"
    );

    try {

        const response = await fetch(
            `/api/events?limit=${EVENT_LIMIT}`
        );

        if (!response.ok) {
            throw new Error("Failed to retrieve events");
        }

        const newEvents = await response.json();

        // Check whether the retrieved events have changed
        if (
            !hasLoaded ||
            JSON.stringify(newEvents) !== JSON.stringify(storedEvents)
        ) {
            displayEvents(newEvents);

            storedEvents = newEvents;
            hasLoaded = true;
        }

        // Update connection status
        status.textContent = "Connected";
        status.className = "tag is-success is-light";

        // Update last successful refresh time
        lastUpdated.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        console.error("Error loading events:", error);

        status.textContent = "Connection error";
        status.className = "tag is-danger is-light";

        // Preserve previously loaded events
        if (!hasLoaded) {

            const tableBody = document.getElementById(
                "events-table-body"
            );

            tableBody.replaceChildren();

            const row = tableBody.insertRow();
            const cell = row.insertCell();

            cell.colSpan = 5;
            cell.textContent = "Unable to load endpoint activities";
        }

    } finally {

        // Allow the next polling request
        isLoading = false;
    }
}


// Extract file names from Windows paths
function processName(path) {

    if (!path) {
        return "Unknown";
    }

    return path.split("\\").pop();
}


// Display the retrieved events in the table
function displayEvents(events) {

    const tableBody = document.getElementById(
        "events-table-body"
    );

    tableBody.replaceChildren();

    // Handle an empty database
    if (events.length === 0) {

        const row = tableBody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 5;
        cell.textContent = "No events found";

        return;
    }

    // Create a row for each event
    events.forEach(event => {

        const row = tableBody.insertRow();

        const data = event.event_data;

        row.insertCell().textContent = event.timestamp;

        row.insertCell().textContent = event.sysmon_event_id;

        row.insertCell().textContent = processName(data.Image);

        row.insertCell().textContent = processName(data.ParentImage);

        // Create the View Details button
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


// Open the modal showing the original event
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


// Close the event details modal
function closeEventDetails() {

    document.getElementById(
        "event-detail-modal"
    ).classList.remove("is-active");
}


// Initialise the page
document.addEventListener("DOMContentLoaded", () => {

    // Load events immediately
    loadEvents();

    // Automatically refresh every five seconds
    setInterval(loadEvents, REFRESH_INTERVAL);

    // Close modal using header button
    document.getElementById("close-modal")
        .addEventListener("click", closeEventDetails);

    // Close modal when clicking the background
    document.querySelector(
        "#event-detail-modal .modal-background"
    ).addEventListener("click", closeEventDetails);

    // Close modal by pressing Escape
    document.addEventListener("keydown", (event) => {

        if (event.key === "Escape") {
            closeEventDetails();
        }
    });
});