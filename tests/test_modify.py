"""Editing drafts and deleting mail, against an in-memory IMAP server.

Run from the repository root:  python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import email
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

_DATA = tempfile.mkdtemp(prefix="mail-modify-test-")
os.environ.update({
    "ICLOUD_ADDRESS": "owner@example.com",
    "ICLOUD_APP_PASSWORD": "not-a-real-password",
    "SEND_ENABLED": "true",
    "MODIFY_ENABLED": "true",
    "DATA_DIR": _DATA,
    "OUTBOX_DIR": os.path.join(_DATA, "outbox"),
})
os.environ.pop("OAUTH_ISSUER_URL", None)
os.environ.pop("PUBLIC_HOSTS", None)

import server  # noqa: E402
import mail_modify  # noqa: E402
from mail_compose import build_message  # noqa: E402
from fake_imap import Store, make_conn  # noqa: E402

BOXES = {
    "INBOX": [],
    "Drafts": ["\\Drafts"],
    "Sent Messages": ["\\Sent"],
    "Deleted Messages": ["\\Trash"],
    "Archive": ["\\Archive"],
}


def plain(subject: str, mid: str, to: str = "friend@example.org", body: str = "Hello") -> bytes:
    return (f"From: owner@example.com\r\nTo: {to}\r\nSubject: {subject}\r\n"
            f"Message-ID: {mid}\r\nDate: Wed, 16 Dec 2026 10:00:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n").encode()


def rich_draft() -> bytes:
    from mail_compose import ResolvedAttachment
    att = ResolvedAttachment("notes.txt", "text", "plain", b"some notes", "outbox", None)
    logo = ResolvedAttachment("logo.png", "image", "png", b"\x89PNG fake", "outbox", "logo1")
    unused = ResolvedAttachment("old.png", "image", "png", b"\x89PNG old", "outbox", "gone1")
    msg = build_message(
        from_addr="owner@example.com", to=["prof@example.org"], cc=["ta@example.org"],
        subject="Re: Final grade", date="Wed, 16 Dec 2026 10:00:00 +0000",
        message_id="<draft-1@example.com>", in_reply_to="<orig@example.org>",
        references="<first@example.org> <orig@example.org>",
        text="Merci beaucoup", html='<div style="font-family: Helvetica">Merci beaucoup'
                                    '<img src="cid:logo1"></div>',
        attachments=[att, logo, unused])
    return msg.as_bytes()


class Base(unittest.TestCase):
    caps = "IMAP4rev1 UIDPLUS MOVE"

    def setUp(self):
        self.store = Store(BOXES, caps=self.caps)
        self.tmp = tempfile.TemporaryDirectory()
        log = Path(self.tmp.name) / "send-log.jsonl"
        for name, value in {
            "_imap_connect": lambda: make_conn(server, self.store),
            "SEND_LOG": log, "DATA_DIR": Path(self.tmp.name),
            "MODIFY_ENABLED": True, "SEND_ENABLED": True,
            "TRASH_MAILBOX": "", "DRAFTS_MAILBOX": "",
        }.items():
            p = mock.patch.object(server, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        # The kept reading connection belongs to another test's store, and
        # refused logins of another test must not pause this one.
        for reset in (server._pool_shutdown, server._login_reset):
            reset()
            self.addCleanup(reset)

    def log(self) -> list[dict]:
        if not server.SEND_LOG.exists():
            return []
        return [json.loads(l) for l in server.SEND_LOG.read_text().splitlines() if l.strip()]

    def cmds(self, name: str) -> list[tuple]:
        return [c for c in self.store.commands if c[0] == name or
                (c[0] == "UID" and c[1] and c[1][0].upper() == name)]


# --------------------------------------------------------------------------
# The protocol guard
# --------------------------------------------------------------------------


class GuardTests(Base):
    def setUp(self):
        super().setUp()
        self.uid = self.store.add("INBOX", plain("a", "<a@x>"))
        self.conn = make_conn(server, self.store)

    def test_blocked_without_prepare(self):
        for call in (lambda: self.conn.select('"INBOX"'),
                     lambda: self.conn.expunge()):
            with self.assertRaises(server.ToolError):
                call()
        self.conn.select('"INBOX"', readonly=True)
        for sub, args in (("STORE", (str(self.uid), "+FLAGS", "(\\Deleted)")),
                          ("MOVE", (str(self.uid), '"Deleted Messages"')),
                          ("COPY", (str(self.uid), '"Deleted Messages"')),
                          ("EXPUNGE", (str(self.uid),))):
            with self.assertRaises(server.ToolError, msg=sub):
                self.conn.uid(sub, *args)
        self.assertIn(self.uid, self.store.boxes["INBOX"]["msgs"])

    def test_prepared_change_is_narrow(self):
        mail_modify.prepare(self.conn, '"INBOX"', [self.uid], '"Deleted Messages"')
        with self.assertRaises(server.ToolError):
            self.conn.select('"Archive"')
        self.conn.select('"INBOX"')
        bad = [
            ("STORE", (str(self.uid), "-FLAGS", "(\\Deleted)")),
            ("STORE", (str(self.uid), "+FLAGS", "(\\Seen)")),
            ("STORE", ("1:*", "+FLAGS", "(\\Deleted)")),
            ("STORE", (str(self.uid + 1), "+FLAGS", "(\\Deleted)")),
            ("MOVE", (str(self.uid), '"Archive"')),
            ("COPY", (str(self.uid), '"Archive"')),
        ]
        for sub, args in bad:
            with self.assertRaises(server.ToolError, msg=(sub, args)):
                self.conn.uid(sub, *args)
        with self.assertRaises(server.ToolError):
            self.conn.expunge()  # plain EXPUNGE needs the fallback's safety check
        self.conn.uid("MOVE", str(self.uid), '"Deleted Messages"')
        self.assertEqual(self.store.uids("INBOX"), [])
        mail_modify.release(self.conn)
        with self.assertRaises(server.ToolError):
            self.conn.uid("STORE", str(self.uid), "+FLAGS", "(\\Deleted)")

    def test_other_commands_still_blocked(self):
        for cmd in ("DELETE", "RENAME", "CREATE", "STORE", "COPY"):
            with self.assertRaises(server.ToolError, msg=cmd):
                self.conn._command(cmd, '"INBOX"')

    def test_full_body_fetch_still_needs_peek(self):
        self.conn.select('"INBOX"', readonly=True)
        with self.assertRaises(server.ToolError):
            self.conn.uid("FETCH", str(self.uid), "(BODY[])")


# --------------------------------------------------------------------------
# delete_messages
# --------------------------------------------------------------------------


class DeleteTests(Base):
    def test_moves_to_trash_by_default(self):
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        b = self.store.add("INBOX", plain("two", "<two@x>"))
        keep = self.store.add("INBOX", plain("keep", "<keep@x>"))
        out = server._delete_messages_sync([a, b], "INBOX", False)
        self.assertEqual(out["status"], "moved_to_trash")
        self.assertEqual(out["trash"], "Deleted Messages")
        self.assertEqual(self.store.uids("INBOX"), [keep])
        self.assertEqual(len(self.store.uids("Deleted Messages")), 2)
        msgs = out["messages"]["untrusted_email_data"]
        self.assertEqual([m["subject"] for m in msgs], ["one", "two"])
        self.assertTrue(all("uid_in_trash" in m for m in msgs))
        self.assertTrue(self.cmds("MOVE"))
        self.assertEqual(self.log()[-1]["count"], 2)

    def test_fallback_without_move(self):
        self.store.caps = "IMAP4rev1 UIDPLUS"
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        keep = self.store.add("INBOX", plain("keep", "<keep@x>"))
        server._delete_messages_sync([a], "INBOX", False)
        self.assertEqual(self.store.uids("INBOX"), [keep])
        self.assertEqual(len(self.store.uids("Deleted Messages")), 1)
        self.assertTrue(self.cmds("COPY"))
        self.assertFalse(self.cmds("MOVE"))
        self.assertFalse([c for c in self.store.commands if c[0] == "EXPUNGE"])

    def test_fallback_without_uidplus_refuses_if_other_mail_marked_deleted(self):
        self.store.caps = "IMAP4rev1"
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        self.store.add("INBOX", plain("marked", "<m@x>"), flags={"\\Deleted"})
        with self.assertRaises(server.ToolError) as cm:
            server._delete_messages_sync([a], "INBOX", False)
        self.assertIn("nothing was changed", str(cm.exception))
        self.assertEqual(len(self.store.uids("INBOX")), 2)
        self.assertEqual(self.store.uids("Deleted Messages"), [])

    def test_fallback_without_uidplus_plain_expunge(self):
        self.store.caps = "IMAP4rev1"
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        keep = self.store.add("INBOX", plain("keep", "<keep@x>"))
        server._delete_messages_sync([a], "INBOX", False)
        self.assertEqual(self.store.uids("INBOX"), [keep])
        self.assertEqual(len(self.store.uids("Deleted Messages")), 1)

    def test_permanent_only_in_trash(self):
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        with self.assertRaises(server.ToolError):
            server._delete_messages_sync([a], "INBOX", True)
        self.assertEqual(self.store.uids("INBOX"), [a])
        t = self.store.add("Deleted Messages", plain("old", "<old@x>"))
        with self.assertRaises(server.ToolError) as cm:
            server._delete_messages_sync([t], "Deleted Messages", False)
        self.assertIn("permanent=true", str(cm.exception))
        out = server._delete_messages_sync([t], "Deleted Messages", True)
        self.assertEqual(out["status"], "deleted_permanently")
        self.assertEqual(self.store.uids("Deleted Messages"), [])

    def test_missing_uid_deletes_nothing(self):
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        with self.assertRaises(server.ToolError) as cm:
            server._delete_messages_sync([a, 999], "INBOX", False)
        self.assertIn("nothing was deleted", str(cm.exception))
        self.assertEqual(self.store.uids("INBOX"), [a])

    def test_bad_input(self):
        for uids in ([], [0], ["x"], list(range(1, 200))):
            with self.assertRaises(server.ToolError, msg=uids):
                server._delete_messages_sync(uids, "INBOX", False)
        with self.assertRaises(server.ToolError):
            server._delete_messages_sync([1], "Nope", False)

    def test_daily_limit(self):
        uids = [self.store.add("INBOX", plain(str(i), f"<{i}@x>")) for i in range(3)]
        with mock.patch.object(server, "MAX_DELETES_PER_DAY", 2):
            with self.assertRaises(server.ToolError):
                server._delete_messages_sync(uids, "INBOX", False)
            server._delete_messages_sync(uids[:2], "INBOX", False)
            with self.assertRaises(server.ToolError):
                server._delete_messages_sync(uids[2:], "INBOX", False)
        self.assertEqual(server._today_delete_count(), 2)

    def test_disabled(self):
        with mock.patch.object(server, "MODIFY_ENABLED", False):
            with self.assertRaises(server.ToolError):
                server._delete_messages_sync([1], "INBOX", False)

    def test_configured_trash(self):
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        with mock.patch.object(server, "TRASH_MAILBOX", "Archive"):
            out = server._delete_messages_sync([a], "INBOX", False)
        self.assertEqual(out["trash"], "Archive")
        self.assertEqual(len(self.store.uids("Archive")), 1)


# --------------------------------------------------------------------------
# update_draft
# --------------------------------------------------------------------------


class UpdateDraftTests(Base):
    def new_version(self) -> email.message.Message:
        uids = self.store.uids("Drafts")
        self.assertEqual(len(uids), 1, "exactly one version should be left in Drafts")
        return email.message_from_bytes(self.store.raw("Drafts", uids[0]))

    def test_change_subject_keeps_everything_else(self):
        old = self.store.add("Drafts", rich_draft(), flags={"\\Draft", "\\Seen"})
        out = server._update_draft_sync(old, None, "Re: Final grade (v2)", None, None, None,
                                        None, None, True, None)
        self.assertEqual(out["status"], "draft_updated")
        self.assertTrue(out["earlier_version_removed"])
        self.assertNotEqual(out["new_uid"], old)
        msg = self.new_version()
        self.assertEqual(msg["Subject"], "Re: Final grade (v2)")
        self.assertEqual(msg["To"], "prof@example.org")
        self.assertEqual(msg["Cc"], "ta@example.org")
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        self.assertEqual(msg["References"], "<first@example.org> <orig@example.org>")
        html = next(p for p in msg.walk() if p.get_content_type() == "text/html")
        self.assertIn("font-family: Helvetica", html.get_payload(decode=True).decode())
        names = sorted(p.get_filename() or "" for p in msg.walk() if p.get_filename())
        self.assertEqual(names, ["logo.png", "notes.txt"])  # the unused inline image is dropped
        logo = next(p for p in msg.walk() if p.get_filename() == "logo.png")
        self.assertEqual(logo["Content-ID"], "<logo1>")
        self.assertEqual(logo.get_content_disposition(), "inline")
        notes = next(p for p in msg.walk() if p.get_filename() == "notes.txt")
        self.assertEqual(notes.get_content_disposition(), "attachment")
        self.assertIn("\\Draft", self.store.boxes["Drafts"]["msgs"][out["new_uid"]]["flags"])
        self.assertEqual(self.log()[-1]["status"], "draft_updated")

    def test_new_body_and_recipients(self):
        old = self.store.add("Drafts", rich_draft())
        out = server._update_draft_sync(old, ["new@example.org"], None, None, [],
                                        "<div>Nouveau texte</div>", None, None, False, None)
        msg = self.new_version()
        self.assertEqual(msg["To"], "new@example.org")
        self.assertIsNone(msg["Cc"])
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        html = next(p for p in msg.walk() if p.get_content_type() == "text/html")
        self.assertIn("Nouveau texte", html.get_payload(decode=True).decode())
        self.assertNotIn("Merci", html.get_payload(decode=True).decode())
        self.assertFalse([p for p in msg.walk() if p.get_filename()])
        self.assertFalse(out["kept_from_earlier_version"]["body"])

    def test_plain_draft(self):
        old = self.store.add("Drafts", plain("Hi", "<p@x>", body="first"))
        server._update_draft_sync(old, None, None, "second", None, None, None, None, True, None)
        msg = self.new_version()
        part = next(p for p in msg.walk() if p.get_content_type() == "text/plain")
        self.assertIn("second", part.get_payload(decode=True).decode())

    def test_only_drafts_mailbox(self):
        uid = self.store.add("INBOX", plain("Hi", "<p@x>"))
        with self.assertRaises(server.ToolError):
            server._update_draft_sync(uid, None, "x", None, None, None, None, None, True, "INBOX")
        with self.assertRaises(server.ToolError):
            server._update_draft_sync(uid, None, "x", None, None, None, None, None, True, None)
        self.assertEqual(self.store.uids("Drafts"), [])

    def test_earlier_version_changed_meanwhile_is_kept(self):
        old = self.store.add("Drafts", plain("Hi", "<p@x>"))
        real = mail_modify.fetch_summaries

        def swapped(conn, uids):
            out = real(conn, uids)
            for v in out.values():
                v["message_id"] = "<someone-else@x>"
            return out

        with mock.patch.object(server, "fetch_summaries", swapped):
            out = server._update_draft_sync(old, None, "x", None, None, None, None, None, True, None)
        self.assertFalse(out["earlier_version_removed"])
        self.assertIn("warning", out)
        self.assertEqual(len(self.store.uids("Drafts")), 2)

    def test_without_uidplus_finds_new_uid_by_message_id(self):
        self.store.caps = "IMAP4rev1"
        old = self.store.add("Drafts", plain("Hi", "<p@x>"))
        out = server._update_draft_sync(old, None, "x", None, None, None, None, None, True, None)
        self.assertEqual(out["new_uid"], self.store.uids("Drafts")[0])
        self.assertTrue(out["earlier_version_removed"])

    def test_daily_draft_limit_and_disabled(self):
        old = self.store.add("Drafts", plain("Hi", "<p@x>"))
        with mock.patch.object(server, "MAX_DRAFTS_PER_DAY", 0):
            with self.assertRaises(server.ToolError):
                server._update_draft_sync(old, None, "x", None, None, None, None, None, True, None)
        with mock.patch.object(server, "MODIFY_ENABLED", False):
            with self.assertRaises(server.ToolError):
                server._update_draft_sync(old, None, "x", None, None, None, None, None, True, None)
        self.assertEqual(self.store.uids("Drafts"), [old])


# --------------------------------------------------------------------------
# Scopes, registration, status
# --------------------------------------------------------------------------


class ScopeTests(unittest.TestCase):
    def test_modify_scope_required_when_auth_on(self):
        tok = mock.Mock(scopes=["mail.read", "mail.send"])
        with mock.patch.object(server, "AUTH_ENABLED", True), \
                mock.patch.object(server, "get_access_token", return_value=tok):
            with self.assertRaises(server.ToolError):
                asyncio.run(server.delete_messages([1]))
            with self.assertRaises(server.ToolError):
                asyncio.run(server.update_draft(1, subject="x"))

    def test_granted_scopes(self):
        self.assertIn(server.SCOPE_MODIFY, server.GRANTED_SCOPES)


def _probe(env_extra: dict) -> dict:
    code = ("import json, asyncio, server\n"
            "tools = asyncio.run(server.mcp.list_tools())\n"
            "print(json.dumps({'tools': sorted(t.name for t in tools),"
            " 'instructions': server._instructions(), 'scopes': server.GRANTED_SCOPES}))\n")
    env = {k: v for k, v in os.environ.items()
           if k not in ("SEND_ENABLED", "MODIFY_ENABLED")}
    env.update(env_extra)
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise AssertionError(out.stderr)
    return json.loads(out.stdout.strip().splitlines()[-1])


class RegistrationTests(unittest.TestCase):
    def test_off_by_default(self):
        info = _probe({})
        self.assertNotIn("update_draft", info["tools"])
        self.assertNotIn("delete_messages", info["tools"])
        self.assertNotIn("mail.modify", info["scopes"])
        self.assertIn("cannot move or delete", info["instructions"])

    def test_on(self):
        info = _probe({"MODIFY_ENABLED": "true"})
        self.assertIn("update_draft", info["tools"])
        self.assertIn("delete_messages", info["tools"])
        self.assertNotIn("send_email", info["tools"])
        self.assertIn("mail.modify", info["scopes"])
        self.assertNotIn("cannot move or delete", info["instructions"])


class StatusTests(Base):
    def test_account_status_counts(self):
        a = self.store.add("INBOX", plain("one", "<one@x>"))
        server._delete_messages_sync([a], "INBOX", False)
        st = asyncio.run(server.account_status())
        self.assertTrue(st["modify_enabled"])
        self.assertEqual(st["today_utc"]["deleted"], 1)
        self.assertEqual(st["send_from"], "owner@example.com")
        self.assertNotIn("not-a-real-password", json.dumps(st))

    def test_send_from(self):
        self.assertEqual(server._send_from_errors(""), [])
        self.assertTrue(server._send_from_errors("Name <a@example.com>"))
        self.assertTrue(server._send_from_errors("not-an-address"))
        with mock.patch.object(server, "SEND_FROM", "alias@example.com"):
            self.assertEqual(server._send_from(), "alias@example.com")

    def test_healthz(self):
        resp = asyncio.run(server._healthz(None))
        self.assertEqual(resp.status_code, 200)


class ComposeTests(unittest.TestCase):
    def test_references_default_and_explicit(self):
        base = dict(from_addr="a@example.com", to=["b@example.org"], cc=[], subject="s",
                    date="Wed, 16 Dec 2026 10:00:00 +0000", message_id="<m@x>", text="t",
                    html=None, attachments=[])
        m = build_message(in_reply_to="<r@x>", **base)
        self.assertEqual(m["References"], "<r@x>")
        m = build_message(in_reply_to="<r@x>", references="<q@x> <r@x>", **base)
        self.assertEqual(m["References"], "<q@x> <r@x>")
        m = build_message(in_reply_to=None, **base)
        self.assertIsNone(m["In-Reply-To"])


class OAuthModifyTests(unittest.TestCase):
    """The owner grants mail.modify only by ticking its box on the sign-in page."""

    def setUp(self):
        import oauth
        import test_oauth_lockout as lk
        self.oauth, self.lk = oauth, lk
        self.dir = Path(tempfile.mkdtemp())

    def provider(self, scopes):
        return self.oauth.OwnerOAuthProvider(
            issuer_url="https://mail.example.com", resource_url="https://mail.example.com/mcp",
            password_hash=self.lk.HASH, state_path=self.dir / "oauth-state.json",
            audit_path=self.dir / "auth-log.jsonl", scopes=scopes,
            extra_redirect_uris=[], allow_loopback_redirects=False,
            access_ttl=3600, refresh_ttl=86400, trusted_proxies="")

    def granted(self, provider, form_extra: dict) -> list[str]:
        import anyio
        req = self.lk.LockoutTests._pending(mock.Mock(provider=provider), provider)
        resp = anyio.run(provider.login, self.lk._request(
            {"req": req, "action": "allow", "passphrase": self.lk.PASSPHRASE, **form_extra}))
        self.assertEqual(resp.status_code, 303)
        (code,) = provider._codes.values()
        return sorted(code.scopes)

    def test_box_shown_only_when_enabled(self):
        o = self.oauth
        for scopes, shown in (([o.SCOPE_READ, o.SCOPE_MODIFY], True), ([o.SCOPE_READ], False)):
            p = self.provider(scopes)
            req = self.lk.LockoutTests._pending(mock.Mock(provider=p), p)
            page = self.oauth._login_form(req, p._pending[req], p.send_available, "",
                                          modify_available=p.modify_available).body.decode()
            self.assertEqual("allow_modify" in page, shown)

    def test_grant_needs_tick(self):
        o = self.oauth
        all_scopes = [o.SCOPE_READ, o.SCOPE_SEND, o.SCOPE_MODIFY]
        self.assertEqual(self.granted(self.provider(all_scopes), {}), [o.SCOPE_READ])
        self.assertEqual(self.granted(self.provider(all_scopes), {"allow_modify": "1"}),
                         sorted([o.SCOPE_READ, o.SCOPE_MODIFY]))
        self.assertEqual(self.granted(self.provider([o.SCOPE_READ]), {"allow_modify": "1"}),
                         [o.SCOPE_READ])


if __name__ == "__main__":
    unittest.main()
