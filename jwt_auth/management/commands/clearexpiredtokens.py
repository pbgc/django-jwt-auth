from django.core.management.base import BaseCommand

from jwt_auth.utils import get_blacklist_backend


class Command(BaseCommand):
    help = "Delete expired blacklisted tokens (database backend)."

    def handle(self, *args, **options):
        deleted = get_blacklist_backend().purge_expired()
        self.stdout.write(
            self.style.SUCCESS(
                "Deleted %d expired blacklisted token(s)." % deleted
            )
        )
