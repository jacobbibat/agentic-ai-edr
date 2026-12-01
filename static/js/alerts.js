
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

        cell.colSpan = 6;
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
}


// Initialise the Alerts page.
document.addEventListener("DOMContentLoaded", () => {

    // Initialise reusable pagination.
    const pagination = new PaginationController({
        endpoint: "/api/alerts/paginated",
        renderItems: displayAlerts,
        statusId: "alerts-status",
        lastUpdatedId: "alerts-last-updated",
        pageSize: 10,
        refreshInterval: 5000
    });

    pagination.initialise();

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

    // Close the panel using the Escape key.
    document.addEventListener("keydown", event => {

        if (event.key === "Escape") {

            closeAlertDetails();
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
