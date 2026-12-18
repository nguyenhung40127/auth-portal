# An Tâm account portal

A standalone Vietnamese-language account portal with user registration and sign-in, a separate administrator sign-in, and an admin user-management page. It uses Python's standard library and SQLite; no third-party packages are required.

## Tests

```sh
python3 -m unittest discover -s tests
```

## Run locally

```sh
python3 app.py
```

Open `http://127.0.0.1:8000`. Users can register at `/register`. Create the first admin in a separate terminal:

```sh
python3 app.py --create-admin
```

Then sign in at `/admin/login`. Admin accounts are created only through this command; public registration always creates a regular user.

Registration validates email syntax (including internationalized domains) but does not verify mailbox ownership. Passwords must be 10–128 characters for users and 12–128 for admins. Login permits five attempts per source-IP and normalized-email pair in a 15-minute window; a successful login clears that pair's counter.

## Configuration

- `HOST` and `PORT` select the bind address and port (defaults: `127.0.0.1` and `8000`).
- `AUTH_DB` selects the SQLite database path (default: `auth.sqlite3` next to `app.py`).
- Session cookies automatically use the `Secure` attribute when bound to a non-loopback host. Set `COOKIE_SECURE=1` when using an HTTPS reverse proxy that connects to the app through a loopback address.

Passwords are stored as salted PBKDF2-HMAC-SHA256 digests. Session tokens are random, stored server-side as hashes, and sent in HttpOnly, SameSite=Lax cookies. Logout and admin user-management actions require a CSRF token. Use a production-grade HTTPS reverse proxy and operational controls before exposing this small standard-library server to the public internet.

The login limiter uses the peer address seen by the app and intentionally ignores `X-Forwarded-For`; behind a reverse proxy, configure rate limiting at the trusted proxy as well.
