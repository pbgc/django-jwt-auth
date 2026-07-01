from django.db import models


class BlacklistedToken(models.Model):
    """A revoked token, identified by the SHA-256 hash of its value."""

    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    blacklisted_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        app_label = 'jwt_auth'
        verbose_name = 'blacklisted token'
        verbose_name_plural = 'blacklisted tokens'

    def __str__(self):
        return self.token_hash
