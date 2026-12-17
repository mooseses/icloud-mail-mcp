"""Offline tests for the pause after refused logins: IMAP and SMTP refusals
of the app-specific password, the pause, the attempt after the pause, and
the report in account_status. No network and no account.

Run from the repository root:  python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import imaplib
import json
import os
import smtplib
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
_DATA = tempfile.mkdtemp(prefix="login-pause-test-")
for key, value in {
    "ICLOUD_ADDRESS": "owner@example.com",
    "ICLOUD_APP_PASSWORD": "not-a-real-password",
    # The same switches as the other test files, whichever file imports the
    # server first (the registered tools and scopes are fixed at import).
    "SEND_ENABLED": "true",
    "MODIFY_ENABLED": "true",
    "DATA_DIR": _DATA,
    "OUTBOX_DIR": os.path.join(_DATA, "outbox"),
}.items():
    os.environ.setdefault(key, value)
os.environ.pop("OAUTH_ISSUER_URL", None)
os.environ.pop("PUBLIC_HOSTS", None)

import server  # noqa: E402

PASSWORD = server.ICLOUD_APP_PASSWORD
REFUSED = b"[AUTHENTICATIONFAILED] Authentication failed."


class FakeLoginIMAP:
    """Stands in for GuardedIMAP: no network, a login outcome per test."""

    outcome = "ok"  # "ok", "refuse", "busy", "bad" or "drop"
    created = 0
    delay = 0.0  # seconds a login takes, for the tests with parallel calls

    def __init__(self, *a, **k):
        FakeLoginIMAP.created += 1
        self.state = "NONAUTH"

    def login(self, user, password):
        time.sleep(FakeLoginIMAP.delay)
        if FakeLoginIMAP.outcome == "refuse":
            raise imaplib.IMAP4.error(REFUSED)
        if FakeLoginIMAP.outcome == "busy":
            raise imaplib.IMAP4.error(b"[UNAVAILABLE] Service temporarily unavailable")
        if FakeLoginIMAP.outcome == "bad":
            raise imaplib.IMAP4.error("LOGIN command error: BAD [b'Invalid arguments']")
        if FakeLoginIMAP.outcome == "drop":
            raise imaplib.IMAP4.abort("socket error")
        self.state = "AUTH"
        return "OK", [b"LOGIN completed"]

    def logout(self):
        self.state = "LOGOUT"
        return "BYE", [b""]


class FakeSMTP:
    refuse = False
    refuse_code = 535
    connections = 0
    sent: list = []

    def __init__(self, *a, **k):
        FakeSMTP.connections += 1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self, *a):
        return 250, b"ok"

    def starttls(self, *a, **k):
        return 220, b"ok"

    def login(self, user, password):
        if FakeSMTP.refuse:
            raise smtplib.SMTPAuthenticationError(FakeSMTP.refuse_code,
                                                  b"5.7.8 Error: authentication failed")
        return 235, b"ok"

    def sendmail(self, from_addr, to_addrs, msg, *a, **k):
        FakeSMTP.sent.append(msg)
        return {}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        FakeLoginIMAP.outcome, FakeLoginIMAP.created, FakeLoginIMAP.delay = "ok", 0, 0.0
        FakeSMTP.refuse, FakeSMTP.refuse_code = False, 535
        FakeSMTP.connections, FakeSMTP.sent = 0, []
        for target, name, value in [
            (server, "GuardedIMAP", FakeLoginIMAP),
            (server.smtplib, "SMTP", FakeSMTP),
            (server, "AUTH_FAIL_THRESHOLD", 3),
            (server, "AUTH_COOLDOWN_SECONDS", 900),
            (server, "SEND_ENABLED", True),
            (server, "SAVE_TO_SENT", False),
            (server, "SEND_LOG", Path(self.tmp.name) / "send-log.jsonl"),
            (server, "DATA_DIR", Path(self.tmp.name)),
        ]:
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        for reset in (server._login_reset, server._pool_shutdown):
            reset()
            self.addCleanup(reset)

    def connect(self) -> str:
        """Open (and close) one IMAP connection; the error text, or "ok"."""
        try:
            server._imap_close(server._imap_connect())
            return "ok"
        except server.ToolError as exc:
            return str(exc)

    def send(self):
        return server._send_email_sync(["friend@example.org"], "Hi", "Hello", None, None)

    def later(self, seconds: float):
        now = server.time.monotonic() + seconds
        return mock.patch.object(server.time, "monotonic", return_value=now)

    def log(self) -> list[dict]:
        path = server.SEND_LOG
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


class ImapRefusalTests(Base):
    def test_third_refusal_pauses_and_nothing_reaches_apple_afterwards(self):
        FakeLoginIMAP.outcome = "refuse"
        first = self.connect()
        self.assertIn("IMAP login failed", first)
        self.assertIn("2 more refused login(s)", first)
        self.connect()
        third = self.connect()
        self.assertIn("logins are now paused", third)
        self.assertEqual(FakeLoginIMAP.created, 3)
        for _ in range(5):
            self.assertIn("paused until", self.connect())
        self.assertEqual(FakeLoginIMAP.created, 3)  # no further login attempt
        self.assertEqual(server._login_health()["state"], "paused")

    def test_dropped_connections_do_not_count(self):
        FakeLoginIMAP.outcome = "drop"
        for _ in range(5):
            self.assertIn("connection lost", self.connect())
        self.assertEqual(FakeLoginIMAP.created, 5)
        self.assertEqual(server._login_health()["state"], "ok")

    def test_temporary_server_conditions_do_not_count(self):
        for outcome in ("busy", "bad"):
            FakeLoginIMAP.outcome = outcome
            for _ in range(4):
                text = self.connect()
                self.assertIn("temporarily", text)
                self.assertIn("not counted", text)
        self.assertEqual(FakeLoginIMAP.created, 8)
        self.assertEqual(server._login_health()["state"], "ok")

    def test_successful_login_resets_the_count(self):
        FakeLoginIMAP.outcome = "refuse"
        self.connect()
        self.connect()
        FakeLoginIMAP.outcome = "ok"
        self.assertEqual(self.connect(), "ok")
        self.assertEqual(server._login_health()["refused_in_a_row"], 0)
        FakeLoginIMAP.outcome = "refuse"
        self.connect()
        self.connect()
        self.assertEqual(server._login_health()["state"], "failing")

    def test_one_attempt_after_the_pause_and_a_refusal_pauses_again(self):
        FakeLoginIMAP.outcome = "refuse"
        for _ in range(3):
            self.connect()
        with self.later(901):
            self.assertIn("logins are now paused", self.connect())
            self.assertEqual(FakeLoginIMAP.created, 4)
            self.assertIn("paused until", self.connect())
            self.assertEqual(FakeLoginIMAP.created, 4)

    def test_successful_login_after_the_pause_ends_it(self):
        FakeLoginIMAP.outcome = "refuse"
        for _ in range(3):
            self.connect()
        FakeLoginIMAP.outcome = "ok"
        with self.later(901):
            self.assertEqual(self.connect(), "ok")
            self.assertEqual(server._login_health()["state"], "ok")

    def test_refused_connection_is_logged_out(self):
        FakeLoginIMAP.outcome = "refuse"
        made = []
        with mock.patch.object(server, "GuardedIMAP",
                               side_effect=lambda *a, **k: made.append(FakeLoginIMAP()) or made[-1]):
            self.connect()
        self.assertEqual(made[0].state, "LOGOUT")


class ParallelTests(Base):
    def parallel(self, n: int) -> list[str]:
        results: list[str] = []
        threads = [threading.Thread(target=lambda: results.append(self.connect()))
                   for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        return results

    def test_parallel_calls_never_exceed_the_threshold(self):
        FakeLoginIMAP.outcome, FakeLoginIMAP.delay = "refuse", 0.05
        results = self.parallel(8)
        self.assertEqual(FakeLoginIMAP.created, 3)  # exactly AUTH_FAIL_THRESHOLD logins
        self.assertEqual(sum(r.startswith("Logins to iCloud are paused") for r in results), 5)
        self.assertEqual(sum("IMAP login failed" in r for r in results), 3)

    def test_after_a_pause_parallel_calls_try_exactly_one_login(self):
        FakeLoginIMAP.outcome = "refuse"
        for _ in range(3):
            self.connect()
        FakeLoginIMAP.delay = 0.05
        with self.later(901):
            self.parallel(5)
        self.assertEqual(FakeLoginIMAP.created, 4)

    def test_parallel_logins_with_a_good_password_all_succeed(self):
        FakeLoginIMAP.delay = 0.02
        self.assertEqual(self.parallel(5), ["ok"] * 5)


class SmtpRefusalTests(Base):
    def test_smtp_refusal_counts_and_nothing_is_sent_or_counted(self):
        FakeSMTP.refuse = True
        with self.assertRaisesRegex(server.ToolError, "SMTP login failed.*nothing was sent"):
            self.send()
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual(server._login_health()["refused_in_a_row"], 1)
        self.assertEqual(self.log()[-1]["status"], "login_refused")
        self.assertFalse(self.log()[-1]["counted"])
        self.assertEqual(server._today_send_count(), 0)

    def test_temporary_smtp_failure_does_not_count(self):
        FakeSMTP.refuse, FakeSMTP.refuse_code = True, 454
        for _ in range(4):
            with self.assertRaisesRegex(server.ToolError, "temporarily.*not counted"):
                self.send()
        self.assertEqual(server._login_health()["state"], "ok")
        self.assertEqual(self.log()[-1]["status"], "login_failed_temporarily")
        self.assertEqual(server._today_send_count(), 0)

    def test_imap_and_smtp_refusals_add_up(self):
        FakeLoginIMAP.outcome = "refuse"
        self.connect()
        self.connect()
        FakeSMTP.refuse = True
        with self.assertRaisesRegex(server.ToolError, "logins are now paused"):
            self.send()
        self.assertEqual(server._login_health()["state"], "paused")

    def test_send_during_a_pause_never_connects(self):
        FakeLoginIMAP.outcome = "refuse"
        for _ in range(3):
            self.connect()
        with self.assertRaisesRegex(server.ToolError, "paused until"):
            self.send()
        self.assertEqual(FakeSMTP.connections, 0)
        self.assertEqual(self.log()[-1]["status"], "rejected_login_paused")
        self.assertFalse(self.log()[-1]["counted"])

    def test_successful_smtp_login_resets_the_count(self):
        FakeLoginIMAP.outcome = "refuse"
        self.connect()
        self.connect()
        self.assertEqual(self.send()["status"], "sent")
        self.assertEqual(server._login_health()["refused_in_a_row"], 0)


class ReportTests(Base):
    def status(self) -> dict:
        return asyncio.run(server.account_status())

    def test_account_status_reports_the_pause_without_the_password(self):
        self.assertEqual(self.status()["login"]["state"], "ok")
        FakeLoginIMAP.outcome = "refuse"
        messages = [self.connect() for _ in range(4)]
        status = self.status()
        login = status["login"]
        self.assertEqual(login["state"], "paused")
        self.assertEqual(login["refused_in_a_row"], 3)
        self.assertTrue(login["paused_until"].endswith("Z"))
        self.assertIn("AUTHENTICATIONFAILED", login["last_refusal"])
        for text in messages + [json.dumps(status)]:
            self.assertNotIn(PASSWORD, text)

    def test_settings_are_validated(self):
        with mock.patch.object(server, "AUTH_FAIL_THRESHOLD", 0):
            self.assertTrue(any("AUTH_FAIL_THRESHOLD" in e for e in server._config_errors()))
        with mock.patch.object(server, "AUTH_COOLDOWN_SECONDS", -1):
            self.assertTrue(any("AUTH_COOLDOWN_SECONDS" in e for e in server._config_errors()))


if __name__ == "__main__":
    unittest.main()
