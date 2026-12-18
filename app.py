#!/usr/bin/env python3
import argparse
from email.headerregistry import Address
from email.errors import HeaderParseError
import hashlib
import html
import ipaddress
import os
import re
import secrets
import sqlite3
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from getpass import getpass


ROOT = Path(__file__).parent
DB_PATH = Path(os.environ.get("AUTH_DB", ROOT / "auth.sqlite3"))
SESSION_SECONDS = 60 * 60 * 24 * 7
PBKDF2_ROUNDS = 310_000
LOGIN_ATTEMPT_LIMIT = 5
LOGIN_WINDOW_SECONDS = 15 * 60
MAX_PASSWORD_LENGTH = 128
DOMAIN_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def initialize():
    with connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
                active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS login_attempts (
                bucket_key TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL,
                window_started_at INTEGER NOT NULL
            );
            """
        )


def password_digest(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"{salt.hex()}:{digest.hex()}"


def password_matches(password, saved):
    try:
        salt_hex, digest_hex = saved.split(":", 1)
        candidate = password_digest(password, bytes.fromhex(salt_hex)).split(":", 1)[1]
        return secrets.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError):
        return False


DUMMY_PASSWORD_HASH = password_digest(secrets.token_urlsafe(24))


def normalize_email(value):
    value = value.strip()
    if not value or len(value) > 254 or any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in value):
        return None
    try:
        address = Address(addr_spec=value)
        local = address.username
        domain = address.domain.encode("idna").decode("ascii").lower()
    except (HeaderParseError, UnicodeError, ValueError):
        return None
    labels = domain.split(".")
    if (
        not local
        or len(local.encode("utf-8")) > 64
        or len(domain) > 253
        or len(local.encode("utf-8")) + len(domain) + 1 > 254
        or any(not DOMAIN_LABEL.fullmatch(label) for label in labels)
    ):
        return None
    return f"{local}@{domain}".lower()


def login_bucket_key(client_ip, email):
    return hashlib.sha256(f"{client_ip}\0{email}".encode("utf-8")).hexdigest()


def reserve_login_attempt(bucket_key, now=None):
    now = int(time.time()) if now is None else now
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "DELETE FROM login_attempts WHERE window_started_at<=?",
            (now - LOGIN_WINDOW_SECONDS,),
        )
        row = db.execute(
            "SELECT attempts, window_started_at FROM login_attempts WHERE bucket_key=?",
            (bucket_key,),
        ).fetchone()
        if row and row["attempts"] >= LOGIN_ATTEMPT_LIMIT:
            return max(1, row["window_started_at"] + LOGIN_WINDOW_SECONDS - now)
        if row:
            db.execute(
                "UPDATE login_attempts SET attempts=attempts+1 WHERE bucket_key=?",
                (bucket_key,),
            )
        else:
            db.execute(
                "INSERT INTO login_attempts(bucket_key,attempts,window_started_at) VALUES(?,1,?)",
                (bucket_key, now),
            )
    return 0


def clear_login_attempts(bucket_key):
    with connect() as db:
        db.execute("DELETE FROM login_attempts WHERE bucket_key=?", (bucket_key,))


def secure_cookie_for_host(host):
    if os.environ.get("COOKIE_SECURE") == "1":
        return True
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() != "localhost"


def create_admin():
    name = input("Admin name: ").strip()
    email = normalize_email(input("Admin email: "))
    password = getpass("Admin password (at least 12 characters): ")
    if not name or not email or not 12 <= len(password) <= MAX_PASSWORD_LENGTH:
        raise SystemExit("Name, valid email, and a password of 12 to 128 characters are required.")
    initialize()
    try:
        with connect() as db:
            db.execute(
                "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,'admin',?)",
                (name, email, password_digest(password), int(time.time())),
            )
    except sqlite3.IntegrityError:
        raise SystemExit("That email address is already registered.")
    print(f"Admin account created for {email}.")


def esc(value):
    return html.escape(str(value), quote=True)


def page(title, content):
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Cổng tài khoản an toàn"><title>{esc(title)} · An Tâm</title>
<link rel="stylesheet" href="/style.css"></head><body>
<header class="topbar"><a class="brand" href="/">an<span>tâm</span></a><nav>
<a href="/login">Đăng nhập</a><a href="/register">Tạo tài khoản</a><a href="/admin/login">Quản trị</a>
</nav></header><main>{content}</main><footer>© 2026 An Tâm · Bảo vệ tài khoản của bạn</footer></body></html>"""


def auth_card(title, subtitle, form, note=""):
    return page(title, f"""<section class="auth-wrap"><div class="auth-card">
<div class="eyebrow">CỔNG TÀI KHOẢN</div><h1>{title}</h1><p class="muted">{subtitle}</p>
{form}{note}</div><div class="side-note"><div class="orb">✦</div><h2>Một nơi an tâm<br>để bắt đầu.</h2><p>Đăng nhập bảo mật, trải nghiệm đơn giản — dành riêng cho bạn.</p></div></section>""")


class Handler(BaseHTTPRequestHandler):
    server_version = "AnTam/1.0"

    def log_message(self, format, *args):
        print("%s - %s" % (self.address_string(), format % args))

    def send(self, body, status=200, content_type="text/html; charset=utf-8", extra_headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, cookie_header=None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookie_header:
            self.send_header(*cookie_header)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def form_data(self):
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 16_384)
            raw = self.rfile.read(length).decode("utf-8")
            return {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}
        except (ValueError, UnicodeDecodeError):
            return {}

    def current_session(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get("session")
        if not morsel:
            return None
        token = morsel.value
        with connect() as db:
            row = db.execute(
                """SELECT s.csrf_token, u.id, u.name, u.email, u.role, u.active
                   FROM sessions s JOIN users u ON u.id=s.user_id
                   WHERE s.token_hash=? AND s.expires_at>?""",
                (hashlib.sha256(token.encode()).hexdigest(), int(time.time())),
            ).fetchone()
        return row if row and row["active"] else None

    def make_session(self, user_id):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (int(time.time()),))
            db.execute(
                "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,?)",
                (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf, int(time.time()) + SESSION_SECONDS),
            )
        secure = "; Secure" if self.server.secure_cookie else ""
        cookie = f"session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_SECONDS}{secure}"
        return csrf, ("Set-Cookie", cookie)

    def csrf_field(self, session):
        return f'<input type="hidden" name="csrf" value="{esc(session["csrf_token"])}">'

    def require_csrf(self, data, session):
        return session is not None and secrets.compare_digest(data.get("csrf", ""), session["csrf_token"])

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/style.css":
            try:
                self.send((ROOT / "style.css").read_bytes(), content_type="text/css; charset=utf-8")
            except OSError:
                self.send("Not found", 404, "text/plain; charset=utf-8")
            return
        session = self.current_session()
        if path == "/":
            self.redirect("/dashboard" if session else "/login")
        elif path == "/register":
            self.send(auth_card("Tạo tài khoản", "Bắt đầu với tài khoản cá nhân của bạn.",
                '<form method="post" action="/register"><label>Họ và tên<input name="name" autocomplete="name" required maxlength="80"></label>'
                '<label>Email<input name="email" type="email" autocomplete="email" required maxlength="254"></label>'
                '<label>Mật khẩu<input name="password" type="password" autocomplete="new-password" minlength="10" maxlength="128" required></label>'
                '<button class="primary">Tạo tài khoản <span>→</span></button></form>',
                '<p class="switch">Đã có tài khoản? <a href="/login">Đăng nhập</a></p>'))
        elif path in ("/login", "/admin/login"):
            admin = path.startswith("/admin")
            label = "Quản trị viên" if admin else "Chào mừng trở lại"
            action = "/admin/login" if admin else "/login"
            self.send(auth_card(label, "Đăng nhập để tiếp tục an toàn.",
                f'<form method="post" action="{action}"><label>Email<input name="email" type="email" autocomplete="username" required maxlength="254"></label>'
                '<label>Mật khẩu<input name="password" type="password" autocomplete="current-password" maxlength="128" required></label>'
                f'<button class="primary">Đăng nhập <span>→</span></button></form>',
                ('<p class="switch">Chưa có tài khoản? <a href="/register">Đăng ký</a></p>' if not admin else '<p class="switch">Khu vực dành riêng cho quản trị viên.</p>')))
        elif path == "/dashboard":
            if not session:
                self.redirect("/login")
            else:
                self.send(page("Tài khoản", f'<section class="panel"><div class="eyebrow">KHU VỰC CỦA BẠN</div><h1>Xin chào, {esc(session["name"])}.</h1><p class="muted">Bạn đã đăng nhập bằng <strong>{esc(session["email"])}</strong>.</p><div class="badge">Tài khoản {esc(session["role"])}</div><form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(session["csrf_token"])}"><button class="secondary">Đăng xuất</button></form></section>'))
        elif path == "/admin":
            if not session or session["role"] != "admin":
                self.redirect("/admin/login")
            else:
                with connect() as db:
                    users = db.execute("SELECT id,name,email,role,active,created_at FROM users ORDER BY created_at DESC").fetchall()
                rows = "".join(
                    f'<tr><td>{esc(user["name"])}</td><td>{esc(user["email"])}</td><td>{esc(user["role"])}</td><td>{"Hoạt động" if user["active"] else "Đã khóa"}</td><td>'
                    + (f'<form class="inline" method="post" action="/admin/toggle"><input type="hidden" name="csrf" value="{esc(session["csrf_token"])}"><input type="hidden" name="user_id" value="{user["id"]}"><button class="small">{ "Mở khóa" if not user["active"] else "Khóa" }</button></form>' if user["role"] != "admin" else "—")
                    + '</td></tr>' for user in users)
                self.send(page("Quản trị", f'<section class="panel wide"><div class="eyebrow">BẢNG ĐIỀU KHIỂN</div><h1>Quản lý người dùng</h1><p class="muted">Xin chào, {esc(session["name"])}. Có {len(users)} tài khoản.</p><div class="table-wrap"><table><thead><tr><th>Tên</th><th>Email</th><th>Vai trò</th><th>Trạng thái</th><th>Thao tác</th></tr></thead><tbody>{rows}</tbody></table></div><form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(session["csrf_token"])}"><button class="secondary">Đăng xuất</button></form></section>'))
        else:
            self.send(page("Không tìm thấy", '<section class="panel"><h1>Không tìm thấy trang</h1><a href="/">Về trang chủ</a></section>'), 404)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.form_data()
        session = self.current_session()
        if path == "/logout":
            if not self.require_csrf(data, session):
                self.send("Yêu cầu không hợp lệ.", 403, "text/plain; charset=utf-8")
                return
            with connect() as db:
                jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
                morsel = jar.get("session")
                if morsel:
                    db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(morsel.value.encode()).hexdigest(),))
            self.redirect("/login")
        elif path in ("/login", "/admin/login"):
            email = normalize_email(data.get("email", ""))
            password = data.get("password", "")
            admin_login = path.startswith("/admin")
            if not email:
                if len(password) <= MAX_PASSWORD_LENGTH:
                    password_matches(password, DUMMY_PASSWORD_HASH)
                self.send(auth_card("Không thể đăng nhập", "Email hoặc mật khẩu không chính xác.",
                    f'<form method="post" action="{path}"><label>Email<input name="email" type="email" required maxlength="254"></label><label>Mật khẩu<input name="password" type="password" maxlength="128" required></label><button class="primary">Thử lại <span>→</span></button></form>'))
                return
            bucket_key = login_bucket_key(self.client_address[0], email)
            retry_after = reserve_login_attempt(bucket_key)
            if retry_after:
                self.send(auth_card("Tạm thời bị giới hạn", "Bạn đã thử đăng nhập quá nhiều lần. Vui lòng chờ rồi thử lại.",
                    f'<form method="post" action="{path}"><label>Email<input name="email" type="email" required maxlength="254" value="{esc(email)}"></label><label>Mật khẩu<input name="password" type="password" maxlength="128" required></label><button class="primary">Thử lại <span>→</span></button></form>'),
                    429, extra_headers=(("Retry-After", str(retry_after)),))
                return
            with connect() as db:
                user = db.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
            saved_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
            password_valid = len(password) <= MAX_PASSWORD_LENGTH and password_matches(password, saved_hash)
            valid = bool(user and user["active"] and password_valid)
            valid = valid and (user["role"] == "admin" if admin_login else user["role"] == "user")
            if not valid:
                self.send(auth_card("Không thể đăng nhập", "Email hoặc mật khẩu không chính xác.",
                    f'<form method="post" action="{path}"><label>Email<input name="email" type="email" required maxlength="254" value="{esc(email)}"></label><label>Mật khẩu<input name="password" type="password" maxlength="128" required></label><button class="primary">Thử lại <span>→</span></button></form>'))
                return
            clear_login_attempts(bucket_key)
            _, header = self.make_session(user["id"])
            self.redirect("/admin" if admin_login else "/dashboard", header)
            return
        elif path == "/register":
            name, email, password = data.get("name", "").strip(), normalize_email(data.get("email", "")), data.get("password", "")
            if not name or len(name) > 80 or not email or not 10 <= len(password) <= MAX_PASSWORD_LENGTH:
                self.send(auth_card("Kiểm tra lại thông tin", "Vui lòng nhập tên, email hợp lệ và mật khẩu từ 10 đến 128 ký tự.",
                    '<form method="post" action="/register"><label>Họ và tên<input name="name" required maxlength="80"></label><label>Email<input name="email" type="email" required maxlength="254"></label><label>Mật khẩu<input name="password" type="password" minlength="10" maxlength="128" required></label><button class="primary">Tạo tài khoản</button></form>'), 400)
                return
            try:
                with connect() as db:
                    cursor = db.execute("INSERT INTO users(name,email,password_hash,created_at) VALUES(?,?,?,?)",
                                        (name, email, password_digest(password), int(time.time())))
                    user_id = cursor.lastrowid
            except sqlite3.IntegrityError:
                self.send(auth_card("Email đã được sử dụng", "Hãy đăng nhập hoặc dùng một địa chỉ email khác.",
                    '<form method="post" action="/register"><label>Họ và tên<input name="name" required maxlength="80"></label><label>Email<input name="email" type="email" required maxlength="254"></label><label>Mật khẩu<input name="password" type="password" minlength="10" maxlength="128" required></label><button class="primary">Thử lại</button></form>'), 409)
                return
            _, header = self.make_session(user_id)
            self.redirect("/dashboard", header)
        elif path == "/admin/toggle":
            if not self.require_csrf(data, session) or session["role"] != "admin":
                self.send("Không được phép.", 403, "text/plain; charset=utf-8")
                return
            try:
                target_id = int(data.get("user_id", ""))
            except ValueError:
                self.send("Yêu cầu không hợp lệ.", 400, "text/plain; charset=utf-8")
                return
            with connect() as db:
                db.execute("UPDATE users SET active=1-active WHERE id=? AND role='user'", (target_id,))
                db.execute("DELETE FROM sessions WHERE user_id=? AND user_id IN (SELECT id FROM users WHERE active=0)", (target_id,))
            self.redirect("/admin")
        else:
            self.send("Not found", 404, "text/plain; charset=utf-8")
            return


def main():
    parser = argparse.ArgumentParser(description="An Tâm account portal")
    parser.add_argument("--create-admin", action="store_true", help="Create an admin account interactively")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    args = parser.parse_args()
    initialize()
    if args.create_admin:
        create_admin()
        return
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.secure_cookie = secure_cookie_for_host(args.host)
    print(f"An Tâm is available at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
