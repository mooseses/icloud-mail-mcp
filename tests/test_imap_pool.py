"""Offline tests for the reused IMAP connection for reading, against the
in-memory IMAP server. No network and no account.

Run from the repository root:  python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import imaplib
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
_DATA = tempfile.mkdtemp(prefix="imap-pool-test-")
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

import mail_modify  # noqa: E402
import server  # noqa: E402
from fake_imap import Store, make_conn  # noqa: E402

BOXES = {"INBOX": [], "Drafts": ["\\Drafts"], "Sent Messages": ["\\Sent"],
         "Deleted Messages": ["\\Trash"]}


def plain(subject: str, mid: str) -> bytes:
    return (f"From: friend@example.org\r\nTo: owner@example.com\r\nSubject: {subject}\r\n"
            f"Message-ID: {mid}\r\nDate: Wed, 16 Dec 2026 10:00:00 +0000\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n").encode()


class PoolBase(unittest.TestCase):
    def setUp(self):
        self.store = Store(BOXES)
        self.opened: list = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        def connect():
            conn = make_conn(server, self.store)
            self.opened.append(conn)
            return conn

        for name, value in {
            "_imap_connect": connect, "IMAP_POOL_MAX_AGE": 1200,
            "SEND_LOG": Path(self.tmp.name) / "send-log.jsonl", "DATA_DIR": Path(self.tmp.name),
            "MODIFY_ENABLED": True, "SEND_ENABLED": True, "TRASH_MAILBOX": "",
            "DRAFTS_MAILBOX": "",
        }.items():
            p = mock.patch.object(server, name, value)
            p.start()
            self.addCleanup(p.stop)
        for reset in (server._pool_shutdown, server._login_reset):
            reset()
            self.addCleanup(reset)
        self.uid = self.store.add("INBOX", plain("one", "<one@x>"))

    def search(self):
        return server._search_messages_sync("INBOX", None, None, None, None, None, None,
                                            False, 20)

    @staticmethod
    def logged_out(conn) -> bool:
        return conn.state == "LOGOUT"

    def kept(self):
        return server._pool["conn"]


class ReuseTests(PoolBase):
    def test_reads_share_one_connection(self):
        self.search()
        server._read_message_sync("INBOX", self.uid, 2000)
        server._fetch_full_message("INBOX", self.uid)
        asyncio.run(server.list_mailboxes())
        self.search()
        self.assertEqual(len(self.opened), 1)
        self.assertIs(self.kept(), self.opened[0])
        self.assertFalse(self.logged_out(self.opened[0]))

    def test_kept_connection_has_only_examined_mailboxes(self):
        self.search()
        conn = self.kept()
        self.assertEqual(conn.state, "SELECTED")
        self.assertTrue(conn.is_readonly)
        self.assertFalse([c for c in self.store.commands if c[0] == "SELECT"])

    def test_draft_check_and_draft_fetch_read_through_the_pool(self):
        d = self.store.add("Drafts", plain("draft", "<d@x>"))
        server._check_draft_for_send(d, None)
        server._fetch_draft(None, d)
        self.assertEqual(len(self.opened), 1)

    def test_unsolicited_responses_are_dropped_before_use(self):
        self.search()
        self.kept().untagged_responses["FETCH"] = [b"9 (FLAGS (\\Seen))"]
        with server._imap_read() as conn:
            self.assertEqual(conn.untagged_responses, {})


class WriteTests(PoolBase):
    def test_changes_use_a_connection_of_their_own(self):
        self.search()
        reader = self.kept()
        server._delete_messages_sync([self.uid], "INBOX", False)
        self.assertEqual(len(self.opened), 2)
        writer = self.opened[1]
        self.assertIsNot(writer, reader)
        self.assertTrue(self.logged_out(writer))
        self.assertIs(self.kept(), reader)
        self.assertIsNone(reader._modify_source)
        self.search()
        self.assertEqual(len(self.opened), 2)

    def test_draft_update_does_not_keep_its_connection(self):
        d = self.store.add("Drafts", plain("draft", "<d@x>"))
        server._update_draft_sync(d, None, "changed", None, None, None, None, None, True, None)
        for conn in self.opened:
            if conn is not self.kept():
                self.assertTrue(self.logged_out(conn))
        self.assertTrue(server._pool_clean(self.kept()))

    def test_connection_with_guard_state_is_not_kept(self):
        with server._imap_read() as conn:
            conn._append_target = '"Drafts"'
        self.assertTrue(self.logged_out(conn))
        self.assertIsNone(self.kept())
        with server._imap_read() as conn:
            mail_modify.prepare(conn, '"INBOX"', [self.uid])
            conn.select('"INBOX"')  # read-write
            mail_modify.release(conn)
        self.assertTrue(self.logged_out(conn))
        self.assertIsNone(self.kept())


class FailureTests(PoolBase):
    def test_error_drops_the_connection(self):
        self.search()
        first = self.kept()
        with mock.patch.object(first, "uid", side_effect=imaplib.IMAP4.abort("socket error")):
            with self.assertRaises(imaplib.IMAP4.abort):
                self.search()
        self.assertTrue(self.logged_out(first))
        self.assertIsNone(self.kept())
        self.search()
        self.assertEqual(len(self.opened), 2)

    def test_tool_error_also_drops_the_connection(self):
        self.search()
        first = self.kept()
        with self.assertRaises(server.ToolError):
            server._read_message_sync("INBOX", 999, 2000)
        self.assertTrue(self.logged_out(first))

    def test_login_failure_keeps_nothing_and_retries_only_on_demand(self):
        calls = []

        def refuse():
            calls.append(1)
            raise server.ToolError("IMAP login failed: [AUTHENTICATIONFAILED]")

        with mock.patch.object(server, "_imap_connect", refuse):
            for _ in range(2):
                with self.assertRaises(server.ToolError):
                    self.search()
        self.assertEqual(len(calls), 2)  # one attempt per call, nothing in the background
        self.assertIsNone(self.kept())
        self.assertFalse(server._pool_lock.locked())


class AgeAndPauseTests(PoolBase):
    def later(self, seconds: float):
        now = server.time.monotonic() + seconds
        return mock.patch.object(server.time, "monotonic", return_value=now)

    def noops(self) -> int:
        return sum(1 for c in self.store.commands if c[0] == "NOOP")

    def test_replaced_after_max_age(self):
        self.search()
        first = self.kept()
        with self.later(1201):
            self.search()
        self.assertTrue(self.logged_out(first))
        self.assertIsNot(self.kept(), first)
        self.assertEqual(len(self.opened), 2)

    def test_every_reuse_is_checked_with_noop(self):
        self.search()
        self.assertEqual(self.noops(), 0)  # a new connection needs no check
        first = self.kept()
        self.search()
        self.search()
        self.assertIs(self.kept(), first)
        self.assertEqual(self.noops(), 2)

    def test_dead_connection_is_replaced_before_use(self):
        # iCloud closed the session (for example with BYE) since the last call.
        # The dead connection is closed without a LOGOUT round trip.
        self.search()
        first = self.kept()
        with mock.patch.object(first, "noop", side_effect=imaplib.IMAP4.abort("BYE")), \
                mock.patch.object(first, "shutdown") as shutdown, \
                mock.patch.object(first, "logout") as logout:
            result = self.search()
        self.assertEqual(result["untrusted_email_data"]["matched"], 1)
        shutdown.assert_called_once()
        logout.assert_not_called()
        self.assertIsNot(self.kept(), first)
        self.assertEqual(len(self.opened), 2)

    def test_check_waits_briefly_and_restores_the_timeout(self):
        self.search()
        first = self.kept()
        first.sock = mock.Mock()
        first.sock.gettimeout.return_value = 30
        self.search()
        self.assertEqual([c.args[0] for c in first.sock.settimeout.call_args_list],
                         [server.IMAP_POOL_CHECK_TIMEOUT, 30])
        self.assertIs(self.kept(), first)

    def test_silent_connection_costs_only_the_short_check(self):
        self.search()
        first = self.kept()
        first.sock = mock.Mock()
        first.sock.gettimeout.return_value = 30
        with mock.patch.object(first, "noop", side_effect=TimeoutError("timed out")), \
                mock.patch.object(first, "logout") as logout:
            self.search()
        logout.assert_not_called()
        timeouts = [c.args[0] for c in first.sock.settimeout.call_args_list]
        self.assertTrue(timeouts)
        self.assertTrue(all(t == server.IMAP_POOL_CHECK_TIMEOUT for t in timeouts))

    def test_replaced_when_logins_are_paused(self):
        # SMTP refusals pause the logins: the kept IMAP connection is not
        # used again, and the next read meets the pause.
        self.search()
        first = self.kept()
        refusal = imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Authentication failed.")
        for _ in range(server.AUTH_FAIL_THRESHOLD):
            server._login_refused("SMTP", refusal)

        def paused():
            server._login_check()
            return make_conn(server, self.store)

        with mock.patch.object(server, "_imap_connect", paused):
            with self.assertRaisesRegex(server.ToolError, "paused"):
                self.search()
        self.assertTrue(self.logged_out(first))
        self.assertIsNone(self.kept())


class ConcurrencyAndSettingsTests(PoolBase):
    def test_busy_pool_gives_a_separate_connection_without_waiting(self):
        self.search()
        kept = self.kept()
        done = threading.Event()
        with server._pool_lock:  # another call is using the kept connection
            t = threading.Thread(target=lambda: (self.search(), done.set()))
            t.start()
            t.join(5)
            self.assertTrue(done.is_set(), "the second reader waited for the lock")
        self.assertEqual(len(self.opened), 2)
        self.assertTrue(self.logged_out(self.opened[1]))
        self.assertIs(self.kept(), kept)

    def test_reuse_can_be_turned_off(self):
        with mock.patch.object(server, "IMAP_POOL_MAX_AGE", 0):
            self.search()
            self.search()
        self.assertEqual(len(self.opened), 2)
        self.assertTrue(all(self.logged_out(c) for c in self.opened))
        self.assertIsNone(self.kept())

    def test_negative_setting_is_a_configuration_error(self):
        with mock.patch.object(server, "IMAP_POOL_MAX_AGE", -1):
            self.assertTrue(any("IMAP_POOL_MAX_AGE" in e for e in server._config_errors()))

    def test_shutdown_logs_out(self):
        self.search()
        first = self.kept()
        server._pool_shutdown()
        self.assertTrue(self.logged_out(first))
        self.assertIsNone(self.kept())


if __name__ == "__main__":
    unittest.main()
