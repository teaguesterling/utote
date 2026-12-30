"""A refusal: the reason and the thing to change (HANDOFF principle 4)."""


class ApiError(Exception):
    def __init__(self, status, code, message, hint="", headers=None, **extra):
        self.status, self.code, self.message, self.hint, self.extra = status, code, message, hint, extra
        self.headers = headers or {}
