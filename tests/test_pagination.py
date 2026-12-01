import pytest

from database.pagination import Paginator


def test_default_pagination():
    """Verify the default pagination settings."""

    paginator = Paginator()

    assert paginator.page == 1
    assert paginator.limit == 10


def test_first_page_offset():
    """The first page should not skip any records."""

    paginator = Paginator(page=1, limit=10)

    assert paginator.offset == 0


def test_second_page_offset():
    """The second page should skip ten records."""

    paginator = Paginator(page=2, limit=10)

    assert paginator.offset == 10


def test_third_page_offset():
    """The third page should skip twenty records."""

    paginator = Paginator(page=3, limit=10)

    assert paginator.offset == 20


def test_custom_page_size():
    """Verify offset calculation with a custom limit."""

    paginator = Paginator(page=3, limit=25)

    assert paginator.offset == 50


@pytest.mark.parametrize("page", [0, -1])
def test_invalid_page(page):
    """Reject invalid page numbers."""

    with pytest.raises(ValueError):
        Paginator(page=page)


@pytest.mark.parametrize("limit", [0, -1, 501])
def test_invalid_limit(limit):
    """Reject limits outside the permitted range."""

    with pytest.raises(ValueError):
        Paginator(limit=limit)


def test_maximum_limit():
    """Accept the maximum permitted page size."""

    paginator = Paginator(limit=500)

    assert paginator.limit == 500


def test_total_pages_exact():
    """Calculate pages when records divide evenly."""

    paginator = Paginator(page=1, limit=10)

    metadata = paginator.get_metadata(
        total_items=100,
        snapshot_id=100,
    )

    assert metadata["total_pages"] == 10


def test_total_pages_rounding():
    """Include a final partially filled page."""

    paginator = Paginator(page=1, limit=10)

    metadata = paginator.get_metadata(
        total_items=101,
        snapshot_id=101,
    )

    assert metadata["total_pages"] == 11


def test_empty_collection():
    """Handle a collection containing no records."""

    paginator = Paginator()

    metadata = paginator.get_metadata(
        total_items=0,
        snapshot_id=0,
    )

    assert metadata["total_items"] == 0
    assert metadata["total_pages"] == 0
    assert metadata["has_next"] is False
    assert metadata["has_previous"] is False


def test_first_page_navigation():
    """The first page should only allow forward navigation."""

    paginator = Paginator(page=1, limit=10)

    metadata = paginator.get_metadata(
        total_items=50,
        snapshot_id=50,
    )

    assert metadata["has_previous"] is False
    assert metadata["has_next"] is True


def test_middle_page_navigation():
    """A middle page should allow both directions."""

    paginator = Paginator(page=3, limit=10)

    metadata = paginator.get_metadata(
        total_items=50,
        snapshot_id=50,
    )

    assert metadata["has_previous"] is True
    assert metadata["has_next"] is True


def test_last_page_navigation():
    """The last page should only allow backward navigation."""

    paginator = Paginator(page=5, limit=10)

    metadata = paginator.get_metadata(
        total_items=50,
        snapshot_id=50,
    )

    assert metadata["has_previous"] is True
    assert metadata["has_next"] is False


def test_single_page_navigation():
    """A single page should not allow navigation."""

    paginator = Paginator(page=1, limit=10)

    metadata = paginator.get_metadata(
        total_items=5,
        snapshot_id=5,
    )

    assert metadata["total_pages"] == 1
    assert metadata["has_previous"] is False
    assert metadata["has_next"] is False


def test_snapshot_id_preserved():
    """Preserve the supplied snapshot identifier."""

    paginator = Paginator(page=2, limit=10)

    metadata = paginator.get_metadata(
        total_items=100,
        snapshot_id=150,
    )

    assert metadata["snapshot_id"] == 150


def test_complete_metadata():
    """Verify the complete pagination response structure."""

    paginator = Paginator(page=2, limit=10)

    metadata = paginator.get_metadata(
        total_items=35,
        snapshot_id=50,
    )

    assert metadata == {
        "page": 2,
        "limit": 10,
        "total_items": 35,
        "total_pages": 4,
        "snapshot_id": 50,
        "has_next": True,
        "has_previous": True,
    }
