import hashlib
from datetime import timedelta

from . import settings


def token_hash(token):
    """Stable SHA-256 hex digest of a token (accepts bytes or str)."""
    if isinstance(token, str):
        token = token.encode("utf-8")
    return hashlib.sha256(token).hexdigest()


def _as_timedelta(ttl):
    if isinstance(ttl, timedelta):
        return ttl
    return timedelta(seconds=int(ttl))


class BaseBlacklistBackend(object):
    """Interface implemented by token blacklist backends."""

    def blacklist(self, token, ttl):
        raise NotImplementedError

    def is_blacklisted(self, token):
        raise NotImplementedError

    def purge_expired(self):
        """Remove expired entries. No-op for self-expiring backends."""
        return 0


class RedisBlacklistBackend(BaseBlacklistBackend):
    """Blacklist backed by Redis, relying on Redis key TTLs to expire."""

    def __init__(self):
        import redis  # raises ImportError if redis is not installed
        self._redis = redis
        self._client = None

    @property
    def client(self):
        if self._client is None:
            self._client = self._redis.Redis(
                host=settings.JWT_REDIS_HOST,
                port=settings.JWT_REDIS_PORT,
                db=settings.JWT_REDIS_DB,
            )
        return self._client

    def blacklist(self, token, ttl):
        self.client.setex(
            token_hash(token),
            int(_as_timedelta(ttl).total_seconds()),
            "EXPIRED",
        )

    def is_blacklisted(self, token):
        return self.client.get(token_hash(token)) is not None


class DatabaseBlacklistBackend(BaseBlacklistBackend):
    """
    Blacklist backed by a database table. Always available wherever Django is,
    so revocation can't silently no-op when an external cache is unreachable.

    Only the SHA-256 hash of the token is stored, never the raw token.
    """

    def blacklist(self, token, ttl):
        from django.utils import timezone
        from .models import BlacklistedToken

        BlacklistedToken.objects.update_or_create(
            token_hash=token_hash(token),
            defaults={'expires_at': timezone.now() + _as_timedelta(ttl)},
        )

    def is_blacklisted(self, token):
        from django.utils import timezone
        from .models import BlacklistedToken

        return BlacklistedToken.objects.filter(
            token_hash=token_hash(token),
            expires_at__gt=timezone.now(),
        ).exists()

    def purge_expired(self):
        from django.utils import timezone
        from .models import BlacklistedToken

        deleted, _ = BlacklistedToken.objects.filter(
            expires_at__lte=timezone.now()
        ).delete()
        return deleted
