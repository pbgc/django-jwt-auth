from datetime import datetime, timezone
import importlib
import uuid

from django.http import JsonResponse
from django.contrib.auth import get_user_model

import jwt


def get_impersonated_response(request, user_id):

    jwt_payload_handler = settings.JWT_PAYLOAD_HANDLER
    jwt_encode_handler = settings.JWT_ENCODE_HANDLER

    user = get_user_model().objects.get(pk=user_id)
    payload = jwt_payload_handler(user)
    # Include original issued at time for a brand new token,
    # to allow token refresh
    if settings.JWT_ALLOW_REFRESH:
        payload['iat'] = datetime.now(timezone.utc).timestamp()

    request.user = user

    token = jwt_encode_handler(payload)

    response = JsonResponse({
        'token': token,
        'expiresIn': settings.JWT_EXPIRATION_DELTA.total_seconds()
    })

    if settings.JWT_AUTH_COOKIE is not None:
        expiration = datetime.now(timezone.utc) + settings.JWT_EXPIRATION_DELTA
        response.set_cookie(
            settings.JWT_AUTH_COOKIE,
            token,
            max_age=None,
            expires=expiration,
            httponly=True,
            # samesite="Strict"
        )

    return response


def add_jwt_cookie(response, user):

    jwt_payload_handler = settings.JWT_PAYLOAD_HANDLER
    jwt_encode_handler = settings.JWT_ENCODE_HANDLER

    payload = jwt_payload_handler(user)
    if settings.JWT_ALLOW_REFRESH:
        payload['iat'] = datetime.now(timezone.utc).timestamp()
    token = jwt_encode_handler(payload)
    expiration = datetime.now(timezone.utc) + settings.JWT_EXPIRATION_DELTA
    response.set_cookie(
        settings.JWT_AUTH_COOKIE,
        token,
        max_age=None,
        expires=expiration,
        httponly=True,
        # samesite="Strict"
    )


_blacklist_backend = None


def get_blacklist_backend():
    """Return the (cached) configured blacklist backend instance."""
    global _blacklist_backend
    if _blacklist_backend is None:
        _blacklist_backend = settings.JWT_BLACKLIST_BACKEND()
    return _blacklist_backend


def blacklist_token(token, ttl=None):
    # ttl controls how long the blacklist entry lives. Defaults to the access
    # token lifetime; pass JWT_REFRESH_EXPIRATION_DELTA when blacklisting a
    # (longer lived) refresh token so the entry outlives the token itself.
    if ttl is None:
        ttl = settings.JWT_EXPIRATION_DELTA
    try:
        get_blacklist_backend().blacklist(token, ttl)
    except Exception as e:
        print(e)


def is_token_blacklisted(token):
    try:
        return get_blacklist_backend().is_blacklisted(token)
    except Exception as e:
        print(e)
        # Fail closed by default: if the backend can't be reached we treat the
        # token as blacklisted, so an outage can't silently re-validate revoked
        # tokens. Set JWT_BLACKLIST_FAIL_OPEN = True to keep accepting them.
        return not settings.JWT_BLACKLIST_FAIL_OPEN


def jwt_payload_handler(user):

    try:
        username = user.get_username()
    except AttributeError:
        username = user.username

    try:
        username_field = get_user_model().USERNAME_FIELD
    except AttributeError:
        username_field = 'username'

    payload = {
        "user_id": user.pk,
        username_field: username,
        "token_type": "access",
        "exp": datetime.now(timezone.utc) + settings.JWT_EXPIRATION_DELTA
    }

    if hasattr(user, 'email'):
        payload['email'] = user.email

    if settings.JWT_AUDIENCE is not None:
        payload['aud'] = settings.JWT_AUDIENCE

    if settings.JWT_ISSUER is not None:
        payload['iss'] = settings.JWT_ISSUER

    return payload


def jwt_refresh_payload_handler(user):
    """
    Build the payload for a (long lived) refresh token.

    Kept deliberately minimal: it only needs to identify the user and carry
    its own expiry. The ``jti`` makes every refresh token unique so rotation
    can blacklist a specific one even when two are issued within the same
    second.
    """
    payload = {
        "user_id": user.pk,
        "token_type": "refresh",
        "jti": uuid.uuid4().hex,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + settings.JWT_REFRESH_EXPIRATION_DELTA,
    }

    if settings.JWT_AUDIENCE is not None:
        payload['aud'] = settings.JWT_AUDIENCE

    if settings.JWT_ISSUER is not None:
        payload['iss'] = settings.JWT_ISSUER

    return payload


def jwt_get_user_id_from_payload_handler(payload):
    """
    Override this function if user_id is formatted differently in payload
    """
    user_id = payload.get('user_id')
    return user_id


def jwt_encode_handler(payload):
    key = settings.JWT_PRIVATE_KEY or settings.JWT_SECRET_KEY
    return jwt.encode(payload, key, settings.JWT_ALGORITHM)


def jwt_decode_handler(token):

    options = {
        'verify_exp': settings.JWT_VERIFY_EXPIRATION,
        "verify": settings.JWT_VERIFY,
    }
    key = settings.JWT_PUBLIC_KEY or settings.JWT_SECRET_KEY
    return jwt.decode(
        jwt=token,
        key=key,
        algorithms=[settings.JWT_ALGORITHM],
        options=options,
        leeway=settings.JWT_LEEWAY,
        audience=settings.JWT_AUDIENCE,
        issuer=settings.JWT_ISSUER,
    )


def import_from_string(val):
    """
    Attempt to import a class from a string representation.

    From: https://github.com/tomchristie/django-rest-framework/blob/master/rest_framework/settings.py
    """
    try:
        # Nod to tastypie's use of importlib.
        parts = val.split('.')
        module_path, class_name = '.'.join(parts[:-1]), parts[-1]
        module = importlib.import_module(module_path)
        return getattr(module, class_name)
    except ImportError as e:
        msg = "Could not import '%s' for setting. %s: %s." % (val, e.__class__.__name__, e)
        raise ImportError(msg)


def get_authorization_header(request):
    """
    Return request's 'Authorization:' header, as a bytestring.
    From: https://github.com/tomchristie/django-rest-framework/blob/master/rest_framework/authentication.py
    """
    auth = request.META.get('HTTP_AUTHORIZATION', b'')

    if isinstance(auth, type('')):
        # Work around django test client oddness
        auth = auth.encode('iso-8859-1')

    return auth


# It's here because there is a circular import with settings.py and tests cannot run
from . import settings
