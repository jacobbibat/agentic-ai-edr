from flask import request

from database.pagination import Paginator


def get_pagination_parameters() -> dict:
    """Extract and validate pagination request parameters."""

    try:
        page = int(request.args.get("page", "1"))
        limit = int(request.args.get("limit", "25"))

        snapshot_value = request.args.get("snapshot_id")

        snapshot_id = (
            int(snapshot_value)
            if snapshot_value is not None
            else None
        )

    except ValueError:
        raise ValueError(
            "Pagination parameters must be integers."
        ) from None

    # Reuse existing pagination validation.
    paginator = Paginator(page, limit)

    # Validate the optional snapshot ID.
    if snapshot_id is not None and snapshot_id < 0:
        raise ValueError(
            "Snapshot ID cannot be negative."
        )

    # Prevent values exceeding SQLite's integer range.
    max_integer = 2**63 - 1

    if paginator.offset > max_integer:
        raise ValueError("Page number is too large.")

    if snapshot_id is not None and snapshot_id > max_integer:
        raise ValueError("Snapshot ID is too large.")

    return {
        "page": paginator.page,
        "limit": paginator.limit,
        "snapshot_id": snapshot_id,
    }