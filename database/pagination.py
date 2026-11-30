class Paginator:
    """Provide reusable pagination functionality"""

    def __init__(
            self,
            page: int = 1,
            limit: int = 25,
    ):

        """Initialise and validation pagination settings"""

        if page < 1:
            raise ValueError("Page must be at least 1")

        if limit < 1 or limit > 500:
            raise ValueError("Limit must be between 1 and 500")

        self.page = page
        self.limit = limit

    @property
    def offset(self) -> int:
        """Calculate the number of recoreds to skip"""

        return (self.page - 1) * self.limit

    def get_metadata(
            self,
            total_items: int,
            snapshot_id: int,
    ) -> dict:
        """Generate pagination metadata"""

        total_pages =(
            total_items + self.limit - 1
        ) // self.limit

        return {
            "page": self.page,
            "limit": self.limit,
            "total_items": total_items,
            "total_pages": total_pages,
            "snapshot_id": snapshot_id,
            "has_next": self.page < total_pages,
            "has_previous": self.page > 1,
        }