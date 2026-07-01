from django.http import JsonResponse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.utils.translation import gettext as _
from django.contrib.auth import get_user_model

import jwt
from jwt_auth import settings
from jwt_auth import exceptions
from jwt_auth.utils import get_authorization_header
from jwt_auth.utils import is_token_blacklisted


jwt_decode_handler = settings.JWT_DECODE_HANDLER
jwt_get_user_id_from_payload = settings.JWT_PAYLOAD_GET_USER_ID_HANDLER

USER_MODEL = get_user_model()


class JSONWebTokenAuthMixin(object):
    """
    Token based authentication using the JSON Web Token standard.

    Clients should authenticate by passing the token key in the "Authorization"
    HTTP header, prepended with the string specified in the setting
    `JWT_AUTH_HEADER_PREFIX`. For example:

        Authorization: Bearer eyJhbGciOiAiSFMyNTYiLCAidHlwIj
    """
    www_authenticate_realm = 'api'
    payload = None

    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        try:
            request.user, request.token = self.authenticate(request)
        except exceptions.AuthenticationFailed as e:
            response = JsonResponse({'errors': [str(e)]}, status=401)
            response['WWW-Authenticate'] = self.authenticate_header(request)
            return response
        return super().dispatch(request, *args, **kwargs)

    @staticmethod
    def get_jwt_value(request, cookie_name=None):
        # ``cookie_name`` lets callers reuse this header-or-cookie lookup for a
        # different token (e.g. the refresh token cookie). Defaults to the
        # access token cookie to preserve the original behaviour.
        if cookie_name is None:
            cookie_name = settings.JWT_AUTH_COOKIE

        auth = get_authorization_header(request).split()
        auth_header_prefix = settings.JWT_AUTH_HEADER_PREFIX.lower()

        if not auth:
            if cookie_name:
                auth = request.COOKIES.get(cookie_name, None)
                if auth is not None:
                    return auth
            raise exceptions.AuthenticationFailed(_("Invalid authorization data."))

        if auth[0].lower().decode("utf-8") != auth_header_prefix:
            raise exceptions.AuthenticationFailed()

        if len(auth) == 1:
            raise exceptions.AuthenticationFailed(
                _('Invalid Authorization header. No credentials provided.')
            )
        elif len(auth) > 2:
            raise exceptions.AuthenticationFailed(
                _('Invalid Authorization header. Credentials string should not contain spaces.')
            )

        return auth[1]

    def authenticate(self, request):
        jwt_value = JSONWebTokenAuthMixin.get_jwt_value(request)
        if jwt_value is not None and is_token_blacklisted(jwt_value):
            raise exceptions.AuthenticationFailed(_('Invalid Token!'))
        try:
            self.payload = jwt_decode_handler(jwt_value)
        except jwt.ExpiredSignatureError:
            raise exceptions.AuthenticationFailed(_('Signature has expired.'))
        except jwt.DecodeError:
            raise exceptions.AuthenticationFailed(_('Error decoding signature.'))

        # A refresh token must never authenticate an API request. Legacy
        # tokens (no token_type) are still accepted for backwards compat.
        if self.payload.get('token_type') == 'refresh':
            raise exceptions.AuthenticationFailed(_('Invalid token type.'))

        user = self.authenticate_credentials(self.payload)

        return (user, jwt_value)

    def authenticate_credentials(self, payload):
        """
        Returns an active user that matches the payload's user id and email.
        """
        try:
            user_id = jwt_get_user_id_from_payload(payload)
            if user_id:
                user = USER_MODEL.objects.get(pk=user_id, is_active=True)
            else:
                raise exceptions.AuthenticationFailed(_('Invalid payload'))
        except USER_MODEL.DoesNotExist:
            raise exceptions.AuthenticationFailed(_('Invalid signature'))

        return user

    def authenticate_header(self, request):
        """
        Return a string to be used as the value of the `WWW-Authenticate`
        header in a `401 Unauthenticated` response, or `None` if the
        authentication scheme should return `403 Permission Denied` responses.
        """
        return 'JWT realm="{0}"'.format(self.www_authenticate_realm)
