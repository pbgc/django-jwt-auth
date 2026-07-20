# Django JWT Auth

[![build-status-image]][travis]
[![pypi-version]][pypi]

## Overview
This package provides [JSON Web Token Authentication](http://tools.ietf.org/html/draft-ietf-oauth-json-web-token) support for Django.

Based on the [Django REST Framework JWT Auth](https://github.com/GetBlimp/django-rest-framework-jwt) package.

## Installation

Install using `pip`...

```
$ pip install django-jwt-auth
```

## Usage

In your `urls.py` add the following URL route to enable obtaining a token via a POST included the user's username and password.

```python
urlpatterns = patterns(
    '',
    # ...

    url(r'^api-token-auth/', 'jwt_auth.views.obtain_jwt_token'),
)
```

You can easily test if the endpoint is working by doing the following in your terminal, if you had a user created with the username **admin** and password **abc123**.

```bash
$ curl -X POST -H "Content-Type: application/json" -d '{"username":"admin","password":"abc123"}' http://localhost:8000/api-token-auth/
```

Now in order to access protected api urls you must include the `Authorization: Bearer <your_token>` header.

```bash
$ curl -H "Authorization: Bearer <your_token>" http://localhost:8000/protected-url/
```

## Refresh tokens

When `JWT_ALLOW_REFRESH` is enabled, the login endpoint issues **two** tokens:
a short-lived **access token** (used to authenticate API requests) and a
longer-lived **refresh token** (used only to obtain new access tokens).

```json
{
    "token": "<access_token>",
    "expiresIn": 300,
    "refreshToken": "<refresh_token>",
    "refreshExpiresIn": 604800
}
```

Add the refresh and (optionally) invalidate routes to your `urls.py`:

```python
from jwt_auth.views import refresh_jwt_token, invalidate_jwt_token

urlpatterns += [
    path('api-token-refresh/', refresh_jwt_token),
    path('api-token-invalidate/', invalidate_jwt_token),
]
```

To get a new access token, POST the **refresh token** to the refresh endpoint.
It is transported exactly like the access token — either in the
`Authorization: Bearer <refresh_token>` header or in the refresh cookie
(`JWT_REFRESH_AUTH_COOKIE`):

```bash
$ curl -X POST -H "Authorization: Bearer <refresh_token>" http://localhost:8000/api-token-refresh/
```

Because this endpoint validates the **refresh token** (and no longer requires a
still-valid access token), the refresh window is the refresh token's own
lifetime (`JWT_REFRESH_EXPIRATION_DELTA`) — not the access token's. The two
token kinds are tagged with a `token_type` claim (`"access"` / `"refresh"`), so
a refresh token cannot be used to authenticate API requests and an access token
cannot be used to refresh.

With `JWT_REFRESH_TOKEN_ROTATION` enabled (the default), each refresh returns a
brand new refresh token and blacklists the one just used, so a leaked or
replayed refresh token can be detected and rejected.

### Logout

`invalidate_jwt_token` blacklists every token the client presents, in any
supported channel — the `Authorization: Bearer <token>` header (access *or*
refresh token, detected via `token_type`) and the access/refresh cookies — and
clears both cookies. Sending the refresh token in the header lets a client
revoke it explicitly even when `JWT_REFRESH_AUTH_COOKIE_PATH` is scoped to the
refresh endpoint (so the cookie isn't sent to the logout URL).

## Token blacklist / revocation

Token invalidation and refresh-token rotation rely on a blacklist backend,
selectable with `JWT_BLACKLIST_BACKEND`:

- **Database (default)** — `jwt_auth.backends.DatabaseBlacklistBackend`. Works
  wherever Django runs, so revocation never silently no-ops. Requires adding
  `jwt_auth` to `INSTALLED_APPS` and running `migrate`. Only the SHA-256 hash
  of each token is stored, never the raw token.
- **Redis** — `jwt_auth.backends.RedisBlacklistBackend`. Faster (no DB hit on
  the auth path) and self-expiring, but revocation is lost if Redis is down.
  Configure with `JWT_REDIS_HOST` / `JWT_REDIS_PORT` / `JWT_REDIS_DB`.

If the backend can't be reached, the token is rejected (fail closed); set
`JWT_BLACKLIST_FAIL_OPEN = True` to keep accepting tokens instead.

### Purging expired entries (database backend)

Blacklist rows are only kept until the token would have expired anyway, so the
table needs occasional cleanup. Run the management command from cron:

```bash
$ python manage.py clearexpiredtokens
```

Or, if you use Celery, schedule the bundled task (Celery is optional and not a
dependency) daily via Celery beat:

```python
# jwt_auth.tasks.purge_expired_blacklisted_tokens_task
'purge-jwt-blacklist': {
    'task': 'jwt_auth.purge_expired_blacklisted_tokens',
    'schedule': crontab(hour=3, minute=0),
}
```

## Additional Settings
There are some additional settings that you can override similar to how you'd do it with Django REST framework itself. Here are all the available defaults.

```python
JWT_ENCODE_HANDLER = 'jwt_auth.utils.jwt_encode_handler'
JWT_DECODE_HANDLER = 'jwt_auth.utils.jwt_decode_handler',
JWT_PAYLOAD_HANDLER = 'jwt_auth.utils.jwt_payload_handler'
JWT_PAYLOAD_GET_USER_ID_HANDLER = 'jwt_auth.utils.jwt_get_user_id_from_payload_handler'
JWT_SECRET_KEY: SECRET_KEY
JWT_ALGORITHM = 'HS256'
JWT_VERIFY = True
JWT_VERIFY_EXPIRATION = True
JWT_LEEWAY = 0
JWT_EXPIRATION_DELTA = datetime.timedelta(seconds=300)
JWT_ALLOW_REFRESH = False
JWT_REFRESH_EXPIRATION_DELTA = datetime.timedelta(days=7)
JWT_REFRESH_PAYLOAD_HANDLER = 'jwt_auth.utils.jwt_refresh_payload_handler'
JWT_REFRESH_TOKEN_ROTATION = True
JWT_AUTH_HEADER_PREFIX = 'Bearer'
JWT_AUTH_COOKIE = None
JWT_REFRESH_AUTH_COOKIE = None
JWT_REFRESH_AUTH_COOKIE_PATH = '/'
JWT_BLACKLIST_BACKEND = 'jwt_auth.backends.DatabaseBlacklistBackend'
JWT_BLACKLIST_FAIL_OPEN = False
```
This packages uses the JSON Web Token Python implementation, [PyJWT](https://github.com/progrium/pyjwt) and allows to modify some of it's available options.

### JWT_SECRET_KEY
This is the secret key used to encrypt the JWT. Make sure this is safe and not shared or public.

Default is your project's `settings.SECRET_KEY`.

### JWT_ALGORITHM

Possible values:

> * HS256 - HMAC using SHA-256 hash algorithm (default)
> * HS384 - HMAC using SHA-384 hash algorithm
> * HS512 - HMAC using SHA-512 hash algorithm
> * RS256 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-256 hash algorithm
> * RS384 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-384 hash algorithm
> * RS512 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-512 hash algorithm

Note:
> For the RSASSA-PKCS1-v1_5 algorithms, the "secret" argument in jwt.encode is supposed to be a private RSA key as
> imported with Crypto.PublicKey.RSA.importKey. Likewise, the "secret" argument in jwt.decode is supposed to be the
> public RSA key imported with the same method.

Default is `"HS256"`.

### JWT_VERIFY

If the secret is wrong, it will raise a jwt.DecodeError telling you as such. You can still get at the payload by setting the `JWT_VERIFY` to `False`.

Default is `True`.

### JWT_VERIFY_EXPIRATION

You can turn off expiration time verification with by setting `JWT_VERIFY_EXPIRATION` to `False`.

Default is `True`.

### JWT_LEEWAY

> This allows you to validate an expiration time which is in the past but no very far. For example, if you have a JWT payload with an expiration time set to 30 seconds after creation but you know that sometimes you will process it after 30 seconds, you can set a leeway of 10 seconds in order to have some margin.

Default is `0` seconds.

### JWT_EXPIRATION_DELTA
This is an instance of Python's `datetime.timedelta`. This will be added to `datetime.utcnow()` to set the expiration time.

Default is `datetime.timedelta(seconds=300)`(5 minutes).

### JWT_ALLOW_REFRESH
Enable token refresh functionality. When `True`, `obtain_jwt_token` issues a
separate refresh token alongside the access token. Default is `False`.

### JWT_REFRESH_EXPIRATION_DELTA
The lifetime of the refresh token, as a `datetime.timedelta` instance. This is
how long a refresh token remains valid to mint new access tokens.

Default is `datetime.timedelta(days=7)` (7 days).

### JWT_REFRESH_PAYLOAD_HANDLER
Specify a custom function to generate the refresh token payload. Must include a
`token_type` of `"refresh"`.

### JWT_REFRESH_TOKEN_ROTATION
When `True`, every refresh returns a new refresh token and blacklists the one
just used (reuse detection), using the configured `JWT_BLACKLIST_BACKEND`
(database by default). Set to `False` to keep using the same refresh token
until it expires.

Default is `True`.

### JWT_AUTH_COOKIE
Name of the HttpOnly cookie used to carry the access token. When set, the token
is also accepted from this cookie (in addition to the `Authorization` header).

Default is `None` (cookie disabled).

### JWT_REFRESH_AUTH_COOKIE
Name of the HttpOnly cookie used to carry the refresh token. When set, the
refresh endpoint also accepts the refresh token from this cookie.

Default is `None` (cookie disabled).

### JWT_REFRESH_AUTH_COOKIE_PATH
Path scope for the refresh cookie. Set it to your refresh endpoint (e.g.
`'/api-token-refresh/'`) so the refresh token is not sent on every request.

Default is `'/'`.

### JWT_BLACKLIST_BACKEND
Dotted path to the blacklist backend used for token invalidation and refresh
rotation. Ships with `jwt_auth.backends.DatabaseBlacklistBackend` (default) and
`jwt_auth.backends.RedisBlacklistBackend`. See *Token blacklist / revocation*.

Default is `'jwt_auth.backends.DatabaseBlacklistBackend'`.

### JWT_BLACKLIST_FAIL_OPEN
When the blacklist backend can't be reached, whether to accept the token (`True`,
fail open) or reject it (`False`, fail closed).

Default is `False`.

### JWT_PAYLOAD_HANDLER
Specify a custom function to generate the token payload

### JWT_PAYLOAD_GET_USER_ID_HANDLER
If you store `user_id` differently than the default payload handler does, implement this function to fetch `user_id` from the payload.

### JWT_AUTH_HEADER_PREFIX
You can modify the Authorization header value prefix that is required to be sent together with the token.

Default is `Bearer`.


[build-status-image]: https://secure.travis-ci.org/jpadilla/django-jwt-auth.svg?branch=master
[travis]: http://travis-ci.org/jpadilla/django-jwt-auth?branch=master
[pypi-version]: https://img.shields.io/pypi/v/django-jwt-auth.svg
[pypi]: https://pypi.python.org/pypi/django-jwt-auth
