"""Allowlist of Google accounts that may use this server (Webility).

Every MCP request must come from a signed-in Google account whose verified
email address is listed in GOOGLE_ADS_MCP_ALLOWED_USERS (comma-separated).
If OAuth is enabled and the list is empty or missing, every request is
refused (fail closed).
"""

import logging
import os

from fastmcp.exceptions import AuthorizationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware

logger = logging.getLogger(__name__)

ALLOWED_USERS_ENV_VAR = "GOOGLE_ADS_MCP_ALLOWED_USERS"


def load_allowed_users() -> set[str]:
    raw = os.environ.get(ALLOWED_USERS_ENV_VAR, "")
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


class AllowedUsersMiddleware(Middleware):
    """Refuses every request from an account that is not on the allowlist."""

    def __init__(self) -> None:
        self.allowed = load_allowed_users()
        if not self.allowed:
            logger.error(
                "%s is empty: all requests will be refused.",
                ALLOWED_USERS_ENV_VAR,
            )
        else:
            logger.info(
                "Access limited to %d allowed account(s).", len(self.allowed)
            )

    async def on_request(self, context, call_next):
        token = get_access_token()
        claims = (token.claims or {}) if token is not None else {}
        email = str(claims.get("email") or "").strip().lower()
        verified = claims.get("email_verified")
        if (
            token is None
            or not email
            or verified is False
            or email not in self.allowed
        ):
            logger.warning("Refused a request from an account not on the allowlist.")
            raise AuthorizationError(
                "This account is not allowed to use this server."
            )
        return await call_next(context)
