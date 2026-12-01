class AppException(Exception):
    """
    Base class for all application exceptions.
    """

    status_code = 500
    detail = "An unexpected error occurred."
    headers: dict[str, str] | None = None

    def __init(self, detail: str | None = None):
        self.detail = detail or self.detail
        super().__init__(self.detail)