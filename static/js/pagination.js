class PaginationController {

    constructor({
        endpoint,
        renderItems,
        statusId,
        lastUpdatedId,
        pageSize = 10,
        refreshInterval = 5000
    }) {
        this.endpoint = endpoint;
        this.renderItems = renderItems;

        this.page = 1;
        this.limit = pageSize;
        this.snapshotId = null;
        this.totalPages = 0;

        this.refreshInterval = refreshInterval;
        this.isLoading = false;
        this.hasLoaded = false;
        this.storedItems = [];
        this.timer = null;

        this.refreshPending = false;

        // Connection status elements.
        this.status = document.getElementById(statusId);
        this.lastUpdated = document.getElementById(lastUpdatedId);

        // Shared pagination elements.
        this.summary = document.getElementById("pagination-summary");
        this.limitSelect = document.getElementById("pagination-limit");
        this.previousButton = document.getElementById("pagination-previous");
        this.nextButton = document.getElementById("pagination-next");
        this.pagesContainer = document.getElementById("pagination-pages");
        this.pageInfo = document.getElementById("pagination-page-info");
        this.liveButton = document.getElementById("pagination-live");
    }

    // Initialise pagination and automatic polling.
    initialise() {

        this.limitSelect.value = String(this.limit);

        this.previousButton.addEventListener("click", () => {
            this.goToPage(this.page - 1);
        });

        this.nextButton.addEventListener("click", () => {
            this.goToPage(this.page + 1);
        });

        this.limitSelect.addEventListener("change", () => {
            this.changePageSize();
        });

        this.liveButton.addEventListener("click", () => {
            this.returnToLive();
        });

        this.loadPage();

        this.timer = setInterval(() => {

            // Only refresh automatically on the live page.
            if (this.page === 1) {
                this.loadPage();
            }

        }, this.refreshInterval);
    }

    // Build the API request URL.
    buildUrl(page, limit, snapshotId) {

        const parameters = new URLSearchParams({
            page: page,
            limit: limit
        });

        if (snapshotId !== null) {
            parameters.set("snapshot_id", snapshotId);
        }

        return `${this.endpoint}?${parameters.toString()}`;
    }

    // Retrieve a page from the API.
    async loadPage(
        page = this.page,
        limit = this.limit,
        snapshotId = page === 1 ? null : this.snapshotId
    ) {

        // Prevent overlapping requests.
        if (this.isLoading) {
            this.refreshPending = true;
            return;
        }

        this.isLoading = true;
        this.updateControls();

        try {

            const response = await fetch(
                this.buildUrl(page, limit, snapshotId)
            );

            if (!response.ok) {
                throw new Error("Failed to retrieve records");
            }

            const result = await response.json();

            const items = result.items;
            const metadata = result.pagination;

            // Only rebuild the table when its contents change.
            if (
                !this.hasLoaded ||
                JSON.stringify(items) !==
                JSON.stringify(this.storedItems)
            ) {
                this.renderItems(items);
                this.storedItems = items;
                this.hasLoaded = true;
            }

            // Update state only after a successful request.
            this.page = metadata.page;
            this.limit = metadata.limit;
            this.snapshotId = metadata.snapshot_id;
            this.totalPages = metadata.total_pages;

            this.updatePagination(metadata);

            this.status.textContent = "Connected";
            this.status.className = "tag is-success is-light";

            this.lastUpdated.textContent =
                "Last updated: " +
                new Date().toLocaleTimeString();

        } catch (error) {

            console.error("Pagination error:", error);

            this.status.textContent = "Connection error";
            this.status.className = "tag is-danger is-light";

            // Preserve previously loaded records.
            if (!this.hasLoaded) {
                this.summary.textContent =
                    "Unable to load records.";
            }

        } finally {

            this.isLoading = false;
            this.updateControls();

            if(this.refreshPending) {
                this.refreshPending = false;
                this.loadPage();
            }
        }
    }

    // Navigate to a specific page.
    goToPage(page) {

        if (
            this.isLoading ||
            page < 1 ||
            page > this.totalPages ||
            page === this.page
        ) {
            return;
        }

        const snapshotId =
            page === 1 ? null : this.snapshotId;

        this.loadPage(page, this.limit, snapshotId);
    }

    // Change the number of records displayed.
    changePageSize() {

        if (this.isLoading) {
            return;
        }

        const limit = Number(this.limitSelect.value);

        this.loadPage(1, limit, null);
    }

    // Return to the latest available records.
    returnToLive() {

        if (this.isLoading) {
            return;
        }

        this.loadPage(1, this.limit, null);
    }

    // Update the pagination interface.
    updatePagination(metadata) {

        const total = metadata.total_items;

        const start = this.storedItems.length === 0
            ? 0
            : (metadata.page - 1) * metadata.limit + 1;

        const end = this.storedItems.length === 0
            ? 0
            : start + this.storedItems.length - 1;

        this.summary.textContent =
            `Showing ${start}–${end} of ${total} records`;

        this.pageInfo.textContent =
            `Page ${metadata.total_pages === 0 ? 0 : metadata.page}` +
            ` of ${metadata.total_pages}`;

        this.liveButton.classList.toggle(
            "is-hidden",
            metadata.page === 1
        );

        this.renderPageNumbers();
    }

    // Enable or disable navigation controls.
    updateControls() {

        this.previousButton.disabled =
            this.isLoading || this.page <= 1;

        this.nextButton.disabled =
            this.isLoading || this.page >= this.totalPages;

        this.limitSelect.disabled = this.isLoading;
        this.limitSelect.value = String(this.limit);

        this.liveButton.disabled = this.isLoading;

        this.pagesContainer
            .querySelectorAll("button")
            .forEach(button => {

                button.disabled =
                    this.isLoading ||
                    Number(button.dataset.page) === this.page;
            });
    }

    // Generate a manageable selection of page numbers.
    renderPageNumbers() {

        this.pagesContainer.replaceChildren();

        if (this.totalPages === 0) {
            return;
        }

        const pages = new Set([
            1,
            this.page - 1,
            this.page,
            this.page + 1,
            this.totalPages
        ]);

        const validPages = [...pages]
            .filter(page =>
                page >= 1 && page <= this.totalPages
            )
            .sort((a, b) => a - b);

        let previousPage = 0;

        validPages.forEach(page => {

            // Insert an ellipsis when page numbers are skipped.
            if (previousPage !== 0 && page - previousPage > 1) {

                const ellipsisItem = document.createElement("li");
                const ellipsis = document.createElement("span");

                ellipsis.className = "pagination-ellipsis";
                ellipsis.textContent = "…";

                ellipsisItem.appendChild(ellipsis);
                this.pagesContainer.appendChild(ellipsisItem);
            }

            const listItem = document.createElement("li");
            const button = document.createElement("button");

            button.type = "button";
            button.className = "pagination-link";
            button.textContent = page;
            button.dataset.page = page;

            button.setAttribute(
                "aria-label",
                `Go to page ${page}`
            );

            if (page === this.page) {

                button.classList.add("is-current");
                button.setAttribute("aria-current", "page");
            }

            button.addEventListener("click", () => {
                this.goToPage(page);
            });

            listItem.appendChild(button);
            this.pagesContainer.appendChild(listItem);

            previousPage = page;
        });
    }

    // Stop automatic polling when no longer required.
    stop() {

        if (this.timer !== null) {
            clearInterval(this.timer);
            this.timer = null;
        }
    }
}
