"""
Optional Celery integration for purging expired blacklisted tokens.

Celery is *not* a dependency of this package. If it is installed, a
``jwt_auth.purge_expired_blacklisted_tokens`` task is registered that you can
schedule (e.g. daily via Celery beat). Otherwise, use the
``clearexpiredtokens`` management command from cron.
"""

try:
    from celery import shared_task
except ImportError:  # celery is an optional dependency
    shared_task = None


def purge_expired_blacklisted_tokens():
    """Delete expired blacklist entries. Safe to call from anywhere."""
    from jwt_auth.utils import get_blacklist_backend
    return get_blacklist_backend().purge_expired()


if shared_task is not None:
    @shared_task(name="jwt_auth.purge_expired_blacklisted_tokens")
    def purge_expired_blacklisted_tokens_task():
        return purge_expired_blacklisted_tokens()
