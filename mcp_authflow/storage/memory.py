"""In-memory token storage implementation for testing."""

import logging
import time
from typing import Any

from mcp_authflow.storage.base import TokenStorage, UserId, hash_token, token_fingerprint
from mcp_authflow.storage.exceptions import StorageNotInitializedError

logger = logging.getLogger(__name__)


class MemoryTokenStorage(TokenStorage):
    """In-memory token storage for testing and development.

    This implementation stores tokens in memory and does not persist them
    across restarts. Suitable for testing and development only.
    Each access or refresh token load returns a fresh record and scope list.
    """

    def __init__(self) -> None:
        """Initialize in-memory token storage."""
        self._access_tokens: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        self._initialized = False

    async def initialize(self) -> None:
        """Initialize the storage (no-op for memory storage)."""
        logger.info("Initializing in-memory token storage")
        self._initialized = True

    async def close(self) -> None:
        """Close the storage and clear all tokens."""
        logger.info("Closing in-memory token storage")
        self._access_tokens.clear()
        self._refresh_tokens.clear()
        self._initialized = False

    def _require_initialized(self) -> None:
        """Raise if the storage has not been initialized yet."""
        if not self._initialized:
            raise StorageNotInitializedError(
                "Token storage not initialized. Call initialize() first."
            )

    def _store_to(
        self,
        store: dict[str, dict[str, Any]],
        token: str,
        client_id: str,
        scopes: list[str],
        expires_at: int,
        resource: str | None,
        user_id: UserId | None,
        label: str,
    ) -> None:
        """Store a token record into the given dict.

        Records are keyed by the token's non-reversible digest, mirroring the
        PostgreSQL backend so the raw secret is never used as a lookup key.
        """
        self._require_initialized()
        store[hash_token(token)] = {
            "token": token,
            "client_id": client_id,
            "scopes": scopes.copy(),
            "resource": resource,
            "expires_at": expires_at,
            "created_at": int(time.time()),
            "user_id": user_id,
        }
        logger.debug("Stored %s %s for client %s", label, token_fingerprint(token), client_id)

    async def _load_from(
        self,
        store: dict[str, dict[str, Any]],
        token: str,
        label: str,
    ) -> dict[str, Any] | None:
        """Load a token record from the given dict, dropping it if expired."""
        self._require_initialized()

        token_data = store.get(hash_token(token))
        if not token_data:
            logger.debug("%s %s not found in memory", label.capitalize(), token_fingerprint(token))
            return None

        now = int(time.time())
        if token_data["expires_at"] < now:
            logger.debug("%s %s has expired", label.capitalize(), token_fingerprint(token))
            self._delete_from(store, token, label)
            return None

        return {**token_data, "scopes": token_data["scopes"].copy()}

    def _delete_from(self, store: dict[str, dict[str, Any]], token: str, label: str) -> None:
        """Delete a token record from the given dict."""
        self._require_initialized()

        digest = hash_token(token)
        if digest in store:
            del store[digest]
            logger.debug("Deleted %s %s", label, token_fingerprint(token))

    def _cleanup_from(self, store: dict[str, dict[str, Any]], label: str) -> int:
        """Remove all expired token records from the given dict."""
        self._require_initialized()

        now = int(time.time())
        expired_keys = [key for key, data in store.items() if data["expires_at"] < now]

        for key in expired_keys:
            del store[key]

        count = len(expired_keys)
        if count > 0:
            logger.info("Cleaned up %s expired %ss", count, label)
        return count

    async def store_token(
        self,
        token: str,
        client_id: str,
        scopes: list[str],
        expires_at: int,
        resource: str | None = None,
        user_id: UserId | None = None,
    ) -> None:
        """Store an access token in memory.

        Args:
            token: The access token string
            client_id: OAuth client ID
            scopes: List of granted scopes
            expires_at: Unix timestamp when token expires
            resource: Optional RFC 8707 resource binding
            user_id: Optional ID of the user who authorized the token. May be an
                int or a str so it can match the consumer's user primary key
                (see :data:`~mcp_authflow.storage.base.UserId`)
        """
        self._store_to(
            self._access_tokens, token, client_id, scopes, expires_at, resource, user_id, "token"
        )

    async def load_token(self, token: str) -> dict[str, Any] | None:
        """Load an access token from memory.

        Args:
            token: The access token string to look up

        Returns:
            Token data dict if found and not expired, None otherwise
        """
        return await self._load_from(self._access_tokens, token, "token")

    async def delete_token(self, token: str) -> None:
        """Delete a token from memory.

        Args:
            token: The access token string to delete
        """
        self._delete_from(self._access_tokens, token, "token")

    async def cleanup_expired_tokens(self) -> int:
        """Remove all expired access tokens from memory.

        Returns:
            Number of tokens removed
        """
        return self._cleanup_from(self._access_tokens, "token")

    async def get_token_count(self) -> int:
        """Get the total number of access tokens in storage.

        Returns:
            Number of tokens stored
        """
        self._require_initialized()
        return len(self._access_tokens)

    async def store_refresh_token(
        self,
        refresh_token: str,
        client_id: str,
        scopes: list[str],
        expires_at: int,
        resource: str | None = None,
        user_id: UserId | None = None,
    ) -> None:
        """Store a refresh token in memory.

        Args:
            refresh_token: The refresh token string
            client_id: OAuth client ID
            scopes: List of granted scopes
            expires_at: Unix timestamp when token expires
            resource: Optional RFC 8707 resource binding
            user_id: Optional ID of the user who authorized the token. May be an
                int or a str so it can match the consumer's user primary key
                (see :data:`~mcp_authflow.storage.base.UserId`)
        """
        self._store_to(
            self._refresh_tokens,
            refresh_token,
            client_id,
            scopes,
            expires_at,
            resource,
            user_id,
            "refresh token",
        )

    async def load_refresh_token(self, refresh_token: str) -> dict[str, Any] | None:
        """Load a refresh token from memory.

        Args:
            refresh_token: The refresh token string to look up

        Returns:
            Token data dict if found and not expired, None otherwise
        """
        return await self._load_from(self._refresh_tokens, refresh_token, "refresh token")

    async def delete_refresh_token(self, refresh_token: str) -> None:
        """Delete a refresh token from memory.

        Args:
            refresh_token: The refresh token string to delete
        """
        self._delete_from(self._refresh_tokens, refresh_token, "refresh token")

    async def revoke_client_tokens(self, client_id: str) -> int:
        """Revoke every access and refresh token issued to a client."""
        self._require_initialized()
        access_keys = [
            key
            for key, token_data in self._access_tokens.items()
            if token_data["client_id"] == client_id
        ]
        refresh_keys = [
            key
            for key, token_data in self._refresh_tokens.items()
            if token_data["client_id"] == client_id
        ]

        for key in access_keys:
            del self._access_tokens[key]
        for key in refresh_keys:
            del self._refresh_tokens[key]

        count = len(access_keys) + len(refresh_keys)
        if count > 0:
            logger.info("Revoked %s token(s) for client %s", count, client_id)
        return count

    async def cleanup_expired_refresh_tokens(self) -> int:
        """Remove all expired refresh tokens from memory.

        Returns:
            Number of tokens removed
        """
        return self._cleanup_from(self._refresh_tokens, "refresh token")

    async def get_refresh_token_count(self) -> int:
        """Get the total number of refresh tokens in storage.

        Returns:
            Number of refresh tokens stored
        """
        self._require_initialized()
        return len(self._refresh_tokens)
