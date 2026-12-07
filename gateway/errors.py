"""Refusals the gateway reports to a browser or an API client as `{error, message, …}`."""
from __future__ import annotations


class ApiError(Exception):
    """A request the gateway refuses on purpose: `code` is stable, `message` is for a person,
    `status` the HTTP status, `extra` any fields that help the caller repair it."""

    def __init__(self, code: str, message: str, *, status: int, **extra):
        super().__init__(message)
        self.code, self.message, self.status, self.extra = code, message, status, extra

    def payload(self) -> dict:
        return {"error": self.code, "message": self.message, **self.extra}
