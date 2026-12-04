let selectedAlertId = null;
let selectedEvent = null;
let selectedAlert = null;
let pagination = null;

const RULE_DESCRIPTIONS = {
    "EDR-001": "Microsoft Word spawned a PowerShell process. This behaviour may indicate suspicious script execution originating from an Office document.",

    "EDR-002": "PowerShell was executed with an encoded command argument. This behaviour may indicate an attempt to conceal command-line activity."
};

// Display security alerts in the table.
function displayAlerts(alerts) {

    const tableBody = document.getElementById(
        "alerts-table-body"
    );

    tableBody.replaceChildren();

    // Handle an empty collection.
    if (alerts.length === 0) {

        const row = tableBody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 7;
        cell.textContent = "No alerts found";

        return;
    }

    alerts.forEach(alert => {

        const row = tableBody.insertRow();

        row.style.cursor = "pointer";
        row.tabIndex = 0;

        // Alert ID.
        const alertID = `ALT-${String(alert.id).padStart(3, "0")}`;

        row.insertCell().textContent = alertID;

        // Detection rule.
        row.insertCell().textContent = alert.rule_name;

        // Severity.
        const severityCell = row.insertCell();

        severityCell.appendChild(
            createSeverityTag(alert.severity)
        );

        // Alert status.
        row.insertCell().textContent = alert.status;

        // Classification.
        row.insertCell().textContent =
            alert.classification ?? "-";

        // Timestamp.
        row.insertCell().textContent = alert.timestamp;

        // Analyst notes.
        const notesCell = row.insertCell();

        if (alert.analyst_notes?.trim()) {

            const notesButton = document.createElement("button");

            notesButton.type = "button";
            notesButton.className = "button is-small is-light";
            notesButton.textContent = "View Notes";

            notesButton.addEventListener("click", event => {

                event.stopPropagation();

                showAlertNotes(alert);
            });

            notesButton.addEventListener("keydown", event => {

                event.stopPropagation();
            });

            notesCell.appendChild(notesButton);

        } else {

            notesCell.textContent = "—";
        }

        // Open alert details.
        row.addEventListener("click", () => {
            showAlertDetails(alert);
        });

        // Keyboard accessibility.
        row.addEventListener("keydown", event => {

            if (event.key === "Enter" || event.key === " ") {

                event.preventDefault();

                showAlertDetails(alert);
            }
        });
    });
}


// Display the selected alert in the details panel.
function showAlertDetails(alert) {

    const modal = document.getElementById(
        "alert-detail-modal"
    );

    // Format the alert ID.
    const alertID = `ALT-${String(alert.id).padStart(3, "0")}`;

    document.getElementById(
        "detail-alert-id"
    ).textContent = alertID;

    // Display the detection rule.
    document.getElementById(
        "detail-description"
    ).textContent = alert.rule_name;

    // Display severity.
    const severityDisplay = document.getElementById(
        "detail-severity"
    );

    severityDisplay.replaceChildren();

    severityDisplay.appendChild(
        createSeverityTag(alert.severity)
    );

    selectedAlert = alert;
    selectedEvent = null;

    document.getElementById("proof-original-event")
    .classList.add("is-hidden");

    selectedAlertId = alert.id;

    populateAlertOverview(alert);

    populateAlertManagement(alert);

    // Open the Overview tab by default.
    switchTab("overview");

    // Open the alert details panel.
    modal.classList.add("is-active");
}


// Close the alert details panel.
function closeAlertDetails() {

    const modal = document.getElementById(
        "alert-detail-modal"
    );

    modal.classList.remove("is-active");

    selectedAlertId = null;
    selectedAlert = null;
    selectedEvent = null;
}


// Switch between alert detail tabs.
function switchTab(tabName) {

    // Remove the active state from all tabs.
    document.querySelectorAll(
        "#alert-detail-modal [data-tab]"
    ).forEach(tab => {

        tab.classList.remove("is-active");
    });

    // Hide all tab content.
    document.querySelectorAll(
        "#alert-detail-modal [id^='tab-']"
    ).forEach(content => {

        content.classList.add("is-hidden");
    });

    // Highlight the selected tab.
    const selectedTab = document.querySelector(
        `#alert-detail-modal [data-tab="${tabName}"]`
    );

    if (selectedTab) {

        selectedTab.classList.add("is-active");
    }

    // Display the selected tab content.
    const selectedContent = document.getElementById(
        `tab-${tabName}`
    );

    if (selectedContent) {

        selectedContent.classList.remove("is-hidden");
    }
    // Retrieve evidence when the Proof tab is selected.
    if (tabName === "proof") {
        populateAlertProof();
    }
}

// Display the original event in JSON or XML format.
function showOriginalEvent(format) {

    const display = document.getElementById(
        "proof-original-event"
    );

    if (!selectedEvent) {
        display.textContent = "Original event unavailable.";
    } else if (format === "json") {
        display.textContent = JSON.stringify(
            selectedEvent,
            null,
            4
        );
    } else if (format === "xml") {
        display.textContent =
            selectedEvent.RawXML ?? "Original XML unavailable.";
    }

    display.classList.remove("is-hidden");
}

function populateAlertManagement(alert) {
    document.getElementById("alert-status").value = alert.status;
    document.getElementById("alert-classification").value = alert.classification;
    document.getElementById("alert-analyst-notes").value = alert.analyst_notes ?? "";
    document.getElementById("alert-update-message").textContent = "";

    const notesContainer = document.getElementById("analyst-notes-container");
    const notesButton = document.getElementById("toggle-analyst-notes");

    notesContainer.classList.add("is-hidden");

    notesButton.textContent = alert.analyst_notes?.trim() ? "Edit Notes" : "Add Notes";

    notesButton.setAttribute("aria-expanded", false);
}

// Show or hide the analyst notes field.
function toggleAnalystNotes() {

    const container = document.getElementById(
        "analyst-notes-container"
    );

    const button = document.getElementById(
        "toggle-analyst-notes"
    );

    const notes = document.getElementById(
        "alert-analyst-notes"
    );

    const isHidden = container.classList.toggle("is-hidden");

    if (isHidden) {

        button.textContent =
            notes.value.trim() ? "Edit Notes" : "Add Notes";

    } else {

        button.textContent = "Hide Notes";

        notes.focus();
    }

    button.setAttribute("aria-expanded", String(!isHidden));
}

// Display the detection summary.
function populateAlertOverview(alert) {

    const evidence = alert.evidence ?? {};

    document.getElementById("overview-description").textContent =
        RULE_DESCRIPTIONS[alert.rule_id] ?? alert.rule_name;

    document.getElementById("overview-rule-id").textContent =
        alert.rule_id;

    document.getElementById("overview-endpoint").textContent =
        alert.endpoint;

    document.getElementById("overview-timestamp").textContent =
        alert.timestamp;

    document.getElementById("overview-process").textContent =
        evidence.child_process ?? "Unavailable";

    document.getElementById("overview-parent-process").textContent =
        evidence.parent_process ?? "Unavailable";
}


// Display the selected alert's analyst notes.
function showAlertNotes(alert) {

    const alertID = `ALT-${String(alert.id).padStart(3, "0")}`;

    document.getElementById("notes-modal-title").textContent =
        `Analyst Notes — ${alertID}`;

    document.getElementById("notes-modal-content").textContent =
        alert.analyst_notes;

    document.getElementById("alert-notes-modal")
        .classList.add("is-active");
}

// Retrieve and display evidence for selected alert
async function populateAlertProof() {
    if(!selectedAlert) {
        return;
    }

    const alert = selectedAlert;
    const evidence = alert.evidence ?? {};

    const message = document.getElementById("proof-message")

    //Display detection evidence
    document.getElementById("proof-rule-id").textContent = alert.rule_id;
    document.getElementById("proof-child-process").textContent = evidence.child_process ?? "Unavailable";
    document.getElementById("proof-parent-process").textContent = evidence.parent_process ?? "Unavailable";
    document.getElementById("proof-command-line").textContent = evidence.command_line ?? "Unavailable";

    // Reset previously dispalyed process info
    const fields =[
        "proof-process-id",
        "proof-parent-process-id",
        "proof-user",
        "proof-record-id",
        "proof-timestamp"
    ];

    fields.forEach(id => {
        document.getElementById(id).textContent = "Loading ...";
    });

    document.getElementById("proof-original-event").classList.add("is-hidden");

    message.textContent = "Retrieving original event ...";

    try {
        // Retrieve original event 
        const response = await fetch(`/api/events/${alert.event_id}`);

        if(!response.ok) {
            throw new Error("Unable to retrieve event");
        }
        const event = await response.json();

        //Ensure analyst didn't select another alert
        if(selectedAlert !== alert) {
            return;
        }

        selectedEvent = event.event_data;

        //display process information
        document.getElementById("proof-process-id").textContent = selectedEvent.ProcessId ?? "Unavailable";
        document.getElementById("proof-parent-process-id").textContent = selectedEvent.ParentProcessId ?? "Unavailable";
        document.getElementById("proof-user").textContent = selectedEvent.User ?? "Unavailable";
        document.getElementById("proof-record-id").textContent = selectedEvent.EventRecordID ?? "Unavailable";
        document.getElementById("proof-timestamp").textContent = selectedEvent.UtcTime ?? "Unavailable";

        message.textContent = "";

    } catch(error) {
        if(selectedAlert !== alert) {
            return;
        }

        selectedEvent = null;

        fields.forEach(id => {
            document.getElementById(id).textContent = "Unavailable";
        });

        console.error(error);

        message.textContent = "Unable to retrieve original event";
    }
}


// Close the analyst notes popup.
function closeAlertNotes() {

    document.getElementById("alert-notes-modal")
        .classList.remove("is-active");
}


// Save the analyst's investigation details.
async function saveAlertChanges() {

    if (selectedAlertId === null) {
        return;
    }

    const alertId = selectedAlertId;

    const button = document.getElementById("save-alert-changes");
    const message = document.getElementById("alert-update-message");

    const data = {
        status: document.getElementById("alert-status").value,
        classification: document.getElementById("alert-classification").value,
        analyst_notes: document.getElementById("alert-analyst-notes").value
    };

    button.disabled = true;
    button.classList.add("is-loading");

    message.textContent = "";
    message.className = "help";

    try {

        const response = await fetch(`/api/alerts/${alertId}`, {
            method: "PATCH",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(data)
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error ?? "Unable to update alert.");
        }

        if (selectedAlertId === alertId) {
            message.textContent = result.message;
            message.className = "help is-success";
        }

        // Refresh current alerts page
        await pagination.loadPage();

    } catch (error) {

        if (selectedAlertId === alertId) {
            message.textContent = error.message;
            message.className = "help is-danger";
        }

    } finally {

        button.disabled = false;
        button.classList.remove("is-loading");
    }
}


// Initialise the Alerts page.
document.addEventListener("DOMContentLoaded", () => {

    // Initialise reusable pagination.
    pagination = new PaginationController({
        endpoint: "/api/alerts/paginated",
        renderItems: displayAlerts,
        statusId: "alerts-status",
        lastUpdatedId: "alerts-last-updated",
        pageSize: 10,
        refreshInterval: 5000
    });

    pagination.initialise();

    // Original event display buttons.
    document.getElementById("view-event-json")
    .addEventListener("click", () => {
        showOriginalEvent("json");
    });

    document.getElementById("view-event-xml")
    .addEventListener("click", () => {
        showOriginalEvent("xml");
    });

    // Save alert management changes
    document.getElementById(
        "save-alert-changes"
    ).addEventListener("click", saveAlertChanges);

    document.getElementById("toggle-analyst-notes").addEventListener("click", toggleAnalystNotes);

    // Close the panel using the header close button.
    const headerClose = document.querySelector(
        "#alert-detail-modal .delete"
    );

    if (headerClose) {

        headerClose.addEventListener(
            "click",
            closeAlertDetails
        );
    }

    // Close the panel using the footer button.
    document.getElementById(
        "close-modal-footer"
    ).addEventListener("click", closeAlertDetails);

    // Close the panel by clicking its background,
    // if the existing panel has one.
    const background = document.querySelector(
        "#alert-detail-modal .modal-background"
    );

    if (background) {

        background.addEventListener(
            "click",
            closeAlertDetails
        );
    }

    // Initialise analyst notes modal controls.
    document.getElementById(
        "close-notes-modal"
    ).addEventListener("click", closeAlertNotes);

    document.querySelector(
        "#alert-notes-modal .delete"
    ).addEventListener("click", closeAlertNotes);

    document.querySelector(
        "#alert-notes-modal .modal-background"
    ).addEventListener("click", closeAlertNotes);

    // Close the panel using the Escape key.
    document.addEventListener("keydown", event => {

        if (event.key === "Escape") {

            const notesModal = document.getElementById(
                "alert-notes-modal"
            );

            if (notesModal.classList.contains("is-active")) {

                closeAlertNotes();

            } else {

                closeAlertDetails();
            }
        }
    });

    // Initialise tab navigation.
    document.querySelectorAll(
        "#alert-detail-modal [data-tab]"
    ).forEach(tab => {

        tab.addEventListener("click", event => {

            event.preventDefault();

            switchTab(tab.dataset.tab);
        });
    });
});