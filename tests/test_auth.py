import tempfile
import unittest
from pathlib import Path

import app


class AuthSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = app.DB_PATH
        app.DB_PATH = Path(self.temp_dir.name) / "test.sqlite3"
        app.initialize()

    def tearDown(self):
        app.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def test_normalize_email_rejects_malformed_addresses(self):
        self.assertEqual(app.normalize_email("  Alice@Example.COM  "), "alice@example.com")
        self.assertEqual(app.normalize_email("alice@bücher.de"), "alice@xn--bcher-kva.de")
        for value in ("alice", "a..b@example.com", "alice@-example.com", "alice@bad_domain.test", "a b@example.com"):
            with self.subTest(value=value):
                self.assertIsNone(app.normalize_email(value))

    def test_login_attempts_are_limited_per_ip_and_email_window(self):
        key = app.login_bucket_key("192.0.2.10", "alice@example.com")
        for _ in range(app.LOGIN_ATTEMPT_LIMIT):
            self.assertEqual(app.reserve_login_attempt(key, now=1_000), 0)

        self.assertEqual(app.reserve_login_attempt(key, now=1_100), 800)
        self.assertEqual(
            app.reserve_login_attempt(app.login_bucket_key("192.0.2.11", "alice@example.com"), now=1_100),
            0,
        )
        self.assertEqual(app.reserve_login_attempt(key, now=1_000 + app.LOGIN_WINDOW_SECONDS), 0)

    def test_successful_login_clears_the_bucket(self):
        key = app.login_bucket_key("192.0.2.10", "alice@example.com")
        app.reserve_login_attempt(key, now=1_000)
        app.clear_login_attempts(key)
        self.assertEqual(app.reserve_login_attempt(key, now=1_001), 0)


if __name__ == "__main__":
    unittest.main()
