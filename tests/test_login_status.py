"""Offline tests for data/login-status and for the server's own test of the password. No network and no account.

Run from the repository root:  python -m unittest discover -s tests
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import test_login_pause as pause  # Sets the environment before the first import of the server.

import login_status
import server


class CheckTests(unittest.TestCase):
    def setUp(self):
        server._login_reset()
        self.addCleanup(server._login_reset)
        fake = pause.FakeLoginIMAP
        fake.created, fake.outcome, fake.delay = 0, "ok", 0.0
        self.fake = fake
        self.now = time.monotonic()
        for p in (mock.patch.object(server, "GuardedIMAP", fake),
                  mock.patch.object(server, "LOGIN_CHECK_HOURS", 12),
                  mock.patch.dict(server._check, {"not_before": self.now + server.LOGIN_CHECK_START}),
                  mock.patch.object(server.time, "monotonic", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)

    def later(self, seconds):
        self.now += seconds
        return server._login_state()

    def test_no_login_directly_after_the_start(self):
        self.assertEqual(self.later(0), "unknown")
        self.assertEqual(self.later(server.LOGIN_CHECK_START - 1), "unknown")
        self.assertEqual(self.fake.created, 0)

    def test_two_logins_a_day_at_most(self):
        for _ in range(24 * 60):  # one day, in steps of one minute
            state = self.later(60)
        self.assertEqual(state, "ok")
        self.assertEqual(self.fake.created, 2)

    def test_a_login_for_a_tool_call_replaces_the_test(self):
        for _ in range(48):  # two days with one tool call per hour
            server._imap_close(server._imap_connect())
            self.assertEqual(self.later(3600), "ok")
        self.assertEqual(self.fake.created, 48)

    def test_no_further_attempt_after_a_refusal(self):
        self.fake.outcome = "refuse"
        self.assertEqual(self.later(server.LOGIN_CHECK_START), "refused")
        for _ in range(24 * 7):
            self.assertEqual(self.later(3600), "refused")
        self.assertEqual(self.fake.created, 1)
        self.assertEqual(server._login_health()["refused_in_a_row"], 1)
        self.fake.outcome = "ok"  # the next tool call succeeds
        server._imap_close(server._imap_connect())
        self.assertEqual(self.later(0), "ok")

    def test_a_failure_of_the_network_is_not_a_refusal_and_is_repeated_hourly(self):
        for outcome in ("drop", "busy"):
            self.fake.outcome = outcome
            self.later(server.LOGIN_CHECK_START)
            before = self.fake.created
            for _ in range(180):
                self.assertEqual(self.later(60), "unknown")
            self.assertEqual(self.fake.created - before, 3)

    def test_zero_turns_the_check_off(self):
        with mock.patch.object(server, "LOGIN_CHECK_HOURS", 0):
            self.assertEqual(self.later(30 * 86400), "unknown")
        self.assertEqual(self.fake.created, 0)


class FileTests(unittest.TestCase):
    def test_the_file_contains_the_state_and_the_time_only(self):
        with tempfile.TemporaryDirectory() as folder:
            status = login_status.LoginStatus(Path(folder))
            now = time.monotonic()
            with mock.patch.object(login_status.time, "monotonic", lambda: now):
                status.report("ok")
                self.assertRegex(status.path.read_text(), r"\Aok \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n\Z")
                self.assertEqual(status.path.stat().st_mode & 0o777, 0o600)
                status.path.write_text("marker")
                status.report("ok")
                self.assertEqual(status.path.read_text(), "marker")  # unchanged state, recent report
                now += login_status.REPORT_SECONDS + 1
                status.report("ok")
                self.assertTrue(status.path.read_text().startswith("ok "))
                status.report("refused")
                self.assertTrue(status.path.read_text().startswith("refused "))
            self.assertEqual([p.name for p in Path(folder).iterdir()], ["login-status"])


if __name__ == "__main__":
    unittest.main()
