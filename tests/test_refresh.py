import json
from datetime import timedelta
from unittest import mock

import pytest
from django.test import TestCase
from django.test.client import Client
from django.core.management import call_command
from django.contrib.auth import get_user_model
from django.utils import timezone

from jwt_auth import settings, utils
from jwt_auth.models import BlacklistedToken

User = get_user_model()


@pytest.mark.django_db
class RefreshJSONWebTokenTestCase(TestCase):
    def setUp(self):
        self.username = 'jpueblo'
        self.email = 'jpueblo@example.com'
        self.password = 'password'
        self.user = User.objects.create_user(
            self.username, self.email, self.password)
        self.data = {'username': self.username, 'password': self.password}
        self.client = Client()

    def _login(self):
        response = self.client.post(
            '/auth-token/',
            json.dumps(self.data),
            content_type='application/json',
        )
        return json.loads(response.content.decode("utf-8"))

    def _bearer(self, token):
        return 'Bearer {0}'.format(token)

    def test_login_returns_access_and_refresh_tokens(self):
        """Login issues two distinct tokens, tagged by token_type."""
        body = self._login()

        self.assertIn('token', body)
        self.assertIn('refreshToken', body)
        self.assertIn('refreshExpiresIn', body)

        access = utils.jwt_decode_handler(body['token'])
        refresh = utils.jwt_decode_handler(body['refreshToken'])

        self.assertEqual(access['token_type'], 'access')
        self.assertEqual(refresh['token_type'], 'refresh')

    def test_refresh_returns_new_access_token_without_access_token(self):
        """
        The core fix: refreshing requires only the refresh token. No valid
        access token is sent here, yet a new access token is issued.
        """
        refresh_token = self._login()['refreshToken']

        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(refresh_token),
        )

        self.assertEqual(response.status_code, 200)
        body = json.loads(response.content.decode("utf-8"))
        decoded = utils.jwt_decode_handler(body['token'])
        self.assertEqual(decoded['token_type'], 'access')
        self.assertEqual(decoded['user_id'], self.user.pk)

    def test_refresh_rotates_the_refresh_token(self):
        """With rotation on, a brand new refresh token is handed back."""
        old_refresh = self._login()['refreshToken']

        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(old_refresh),
        )

        body = json.loads(response.content.decode("utf-8"))
        self.assertIn('refreshToken', body)
        self.assertNotEqual(body['refreshToken'], old_refresh)

    def test_refresh_via_cookie(self):
        """The refresh token can also travel in the refresh cookie."""
        self._login()  # client stores the refresh cookie

        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        body = json.loads(response.content.decode("utf-8"))
        self.assertIn('token', body)

    def test_access_token_cannot_be_used_to_refresh(self):
        access_token = self._login()['token']

        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(access_token),
        )

        self.assertEqual(response.status_code, 401)

    def test_refresh_token_cannot_be_used_as_access_token(self):
        refresh_token = self._login()['refreshToken']

        response = self.client.post(
            '/jwt/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(refresh_token),
        )

        self.assertEqual(response.status_code, 401)

    def test_expired_refresh_token_is_rejected(self):
        payload = utils.jwt_refresh_payload_handler(self.user)
        payload['exp'] = 1  # 1970, long expired
        token = utils.jwt_encode_handler(payload)

        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(token),
        )

        self.assertEqual(response.status_code, 401)

    def test_refresh_without_any_token_is_rejected(self):
        response = self.client.post(
            '/refresh-token/',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 401)

    def test_invalidate_deletes_refresh_cookie(self):
        self._login()

        response = self.client.post(
            '/invalidate-token/',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.cookies['refresh_token']['max-age'], 0)

    def test_invalidate_blacklists_refresh_token_from_header(self):
        """Logout revokes a refresh token sent in the Authorization header,
        with the refresh TTL — so a path-scoped cookie isn't required."""
        refresh_token = self._login()['refreshToken']

        with mock.patch('jwt_auth.views.blacklist_token') as blacklist:
            response = self.client.post(
                '/invalidate-token/',
                content_type='application/json',
                HTTP_AUTHORIZATION=self._bearer(refresh_token),
            )

        self.assertEqual(response.status_code, 200)

        calls = {
            (c.args[0].decode("utf-8") if isinstance(c.args[0], bytes) else c.args[0]):
                c.kwargs.get('ttl')
            for c in blacklist.call_args_list
        }
        self.assertIn(refresh_token, calls)
        self.assertEqual(calls[refresh_token], settings.JWT_REFRESH_EXPIRATION_DELTA)

    def test_old_refresh_token_rejected_after_rotation(self):
        """The rotated-away refresh token is actually blacklisted (DB backend)."""
        old_refresh = self._login()['refreshToken']

        first = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(old_refresh),
        )
        self.assertEqual(first.status_code, 200)

        reuse = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(old_refresh),
        )
        self.assertEqual(reuse.status_code, 401)

    def test_refresh_token_rejected_after_logout(self):
        refresh_token = self._login()['refreshToken']

        logout = self.client.post(
            '/invalidate-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(refresh_token),
        )
        self.assertEqual(logout.status_code, 200)

        reuse = self.client.post(
            '/refresh-token/',
            content_type='application/json',
            HTTP_AUTHORIZATION=self._bearer(refresh_token),
        )
        self.assertEqual(reuse.status_code, 401)


@pytest.mark.django_db
class ClearExpiredTokensTestCase(TestCase):
    def test_command_purges_only_expired_tokens(self):
        BlacklistedToken.objects.create(
            token_hash='a' * 64, expires_at=timezone.now() - timedelta(days=1)
        )
        BlacklistedToken.objects.create(
            token_hash='b' * 64, expires_at=timezone.now() + timedelta(days=1)
        )

        call_command('clearexpiredtokens')

        remaining = set(
            BlacklistedToken.objects.values_list('token_hash', flat=True)
        )
        self.assertEqual(remaining, {'b' * 64})
