import json
from datetime import datetime, timezone

from django.utils.translation import gettext as _
from django.http import JsonResponse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.views.generic import View
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in

import jwt

from . import settings
from . import exceptions
from .forms import JSONWebTokenForm
from .mixins import JSONWebTokenAuthMixin
from .utils import blacklist_token, is_token_blacklisted, get_authorization_header


jwt_decode_handler = settings.JWT_DECODE_HANDLER
jwt_get_user_id_from_payload = settings.JWT_PAYLOAD_GET_USER_ID_HANDLER
jwt_payload_handler = settings.JWT_PAYLOAD_HANDLER
jwt_refresh_payload_handler = settings.JWT_REFRESH_PAYLOAD_HANDLER
jwt_encode_handler = settings.JWT_ENCODE_HANDLER

USER_MODEL = get_user_model()


def _set_token_cookie(response, cookie_name, token, expiration_delta, path='/'):
    """Set an HttpOnly cookie for a token, expiring with the token."""
    if cookie_name is not None:
        response.set_cookie(
            cookie_name,
            token,
            max_age=None,
            expires=datetime.now(timezone.utc) + expiration_delta,
            httponly=True,
            path=path,
            # samesite="Strict"
        )


def _blacklist_token_by_type(token):
    """Blacklist a token, choosing the TTL from its token_type claim."""
    if token is None:
        return
    ttl = settings.JWT_EXPIRATION_DELTA
    try:
        payload = jwt_decode_handler(token)
        if payload.get('token_type') == 'refresh':
            ttl = settings.JWT_REFRESH_EXPIRATION_DELTA
    except Exception:
        # Can't decode (e.g. expired/invalid) — a short TTL is fine.
        pass
    blacklist_token(token, ttl=ttl)


@method_decorator(csrf_exempt, name='dispatch')
class ObtainJSONWebToken(View):
    http_method_names = ['post']
    error_response_dict = {'errors': [_('Improperly formatted request')]}

    def post(self, request, *args, **kwargs):
        try:
            request_json = json.loads(request.body.decode("utf-8"))
        except ValueError:
            return JsonResponse({'errors': [_('Improperly formatted request')]}, status=400)

        form = JSONWebTokenForm(request_json)

        if not form.is_valid():
            return JsonResponse({'errors': form.errors}, status=400)

        user = form.cleaned_data["user"]
        token = jwt_encode_handler(jwt_payload_handler(user))

        # put the user in the request
        # this is to enable login loging for example
        # wrapping this view with another by doing
        # response = obtain_jwt_token(request)
        # ..... log using request.user
        # return response
        request.user = user
        # Update last_login on sucessful authentication
        user_logged_in.send(sender=user.__class__, request=None, user=user)

        response_data = {
            'token': token,
            'expiresIn': settings.JWT_EXPIRATION_DELTA.total_seconds()
        }

        # Issue a separate, longer lived refresh token. It can be used to mint
        # new access tokens even after the access token itself has expired.
        refresh_token = None
        if settings.JWT_ALLOW_REFRESH:
            refresh_token = jwt_encode_handler(jwt_refresh_payload_handler(user))
            response_data['refreshToken'] = refresh_token
            response_data['refreshExpiresIn'] = \
                settings.JWT_REFRESH_EXPIRATION_DELTA.total_seconds()

        response = JsonResponse(response_data)

        _set_token_cookie(
            response, settings.JWT_AUTH_COOKIE, token, settings.JWT_EXPIRATION_DELTA
        )
        if refresh_token is not None:
            _set_token_cookie(
                response,
                settings.JWT_REFRESH_AUTH_COOKIE,
                refresh_token,
                settings.JWT_REFRESH_EXPIRATION_DELTA,
                path=settings.JWT_REFRESH_AUTH_COOKIE_PATH,
            )

        return response


obtain_jwt_token = ObtainJSONWebToken.as_view()


@method_decorator(csrf_exempt, name='dispatch')
class RefreshJSONWebToken(View):
    """
    Exchange a valid refresh token for a new access token.

    The refresh token is transported exactly like the access token: either in
    the ``Authorization: Bearer <token>`` header or in the refresh cookie
    (``JWT_REFRESH_AUTH_COOKIE``). Crucially, this endpoint no longer requires
    a still-valid *access* token, so the refresh window is the refresh token's
    own lifetime (``JWT_REFRESH_EXPIRATION_DELTA``).
    """
    http_method_names = ['post']

    def post(self, request, *args, **kwargs):
        try:
            refresh_token = JSONWebTokenAuthMixin.get_jwt_value(
                request, settings.JWT_REFRESH_AUTH_COOKIE
            )
        except exceptions.AuthenticationFailed as e:
            return JsonResponse({'errors': [str(e)]}, status=401)

        if refresh_token is not None and is_token_blacklisted(refresh_token):
            return JsonResponse({'errors': [_('Invalid Token!')]}, status=401)

        try:
            payload = jwt_decode_handler(refresh_token)
        except jwt.ExpiredSignatureError:
            return JsonResponse({'errors': [_('Refresh token has expired.')]}, status=401)
        except jwt.InvalidTokenError:
            return JsonResponse({'errors': [_('Error decoding refresh token.')]}, status=401)

        if payload.get('token_type') != 'refresh':
            return JsonResponse({'errors': [_('Not a refresh token.')]}, status=401)

        try:
            user_id = jwt_get_user_id_from_payload(payload)
            if not user_id:
                raise USER_MODEL.DoesNotExist
            user = USER_MODEL.objects.get(pk=user_id, is_active=True)
        except USER_MODEL.DoesNotExist:
            return JsonResponse({'errors': [_('Invalid refresh token.')]}, status=401)

        token = jwt_encode_handler(jwt_payload_handler(user))
        response_data = {
            'token': token,
            'expiresIn': settings.JWT_EXPIRATION_DELTA.total_seconds()
        }

        # Rotation: hand out a brand new refresh token and invalidate the one
        # just used, so a leaked/replayed refresh token can be detected.
        new_refresh_token = None
        if settings.JWT_REFRESH_TOKEN_ROTATION:
            new_refresh_token = jwt_encode_handler(jwt_refresh_payload_handler(user))
            blacklist_token(refresh_token, ttl=settings.JWT_REFRESH_EXPIRATION_DELTA)
            response_data['refreshToken'] = new_refresh_token
            response_data['refreshExpiresIn'] = \
                settings.JWT_REFRESH_EXPIRATION_DELTA.total_seconds()

        response = JsonResponse(response_data)

        _set_token_cookie(
            response, settings.JWT_AUTH_COOKIE, token, settings.JWT_EXPIRATION_DELTA
        )
        if new_refresh_token is not None:
            _set_token_cookie(
                response,
                settings.JWT_REFRESH_AUTH_COOKIE,
                new_refresh_token,
                settings.JWT_REFRESH_EXPIRATION_DELTA,
                path=settings.JWT_REFRESH_AUTH_COOKIE_PATH,
            )

        return response


refresh_jwt_token = RefreshJSONWebToken.as_view()


@method_decorator(csrf_exempt, name='dispatch')
class InvalidateJSONWebToken(View):
    http_method_names = ['post']

    def post(self, request, *args, **kwargs):
        # Blacklist every token the client presents, in any supported channel:
        # the Authorization header (access *or* refresh token) and the
        # access/refresh cookies. This lets a client revoke its refresh token
        # explicitly even when the refresh cookie is path-scoped and therefore
        # not sent to this endpoint.
        seen = set()
        for token in self._collect_tokens(request):
            key = token.decode("utf-8") if isinstance(token, bytes) else token
            if key in seen:
                continue
            seen.add(key)
            try:
                _blacklist_token_by_type(token)
            except Exception as e:
                print(e)

        response = JsonResponse({})
        if settings.JWT_AUTH_COOKIE is not None:
            response.delete_cookie(settings.JWT_AUTH_COOKIE)
        if settings.JWT_REFRESH_AUTH_COOKIE is not None:
            response.delete_cookie(
                settings.JWT_REFRESH_AUTH_COOKIE,
                path=settings.JWT_REFRESH_AUTH_COOKIE_PATH,
            )
        return response

    @staticmethod
    def _collect_tokens(request):
        tokens = []

        # Authorization: <prefix> <token>
        auth = get_authorization_header(request).split()
        prefix = settings.JWT_AUTH_HEADER_PREFIX.lower().encode("utf-8")
        if len(auth) == 2 and auth[0].lower() == prefix:
            tokens.append(auth[1])

        # Access and refresh cookies
        for cookie_name in (settings.JWT_AUTH_COOKIE, settings.JWT_REFRESH_AUTH_COOKIE):
            if cookie_name is not None:
                cookie = request.COOKIES.get(cookie_name)
                if cookie:
                    tokens.append(cookie)

        return tokens


invalidate_jwt_token = InvalidateJSONWebToken.as_view()
