"""Replies with the quoted original (reply_to_uid) and sending from a draft
(draft_uid), against an in-memory IMAP server and a fake SMTP server.

Both quote styles of mail_compose are checked; the server uses "apple"
(Apple Mail's own layout and page wrapper, time in QUOTE_TIMEZONE).

Run from the repository root:  python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import email
import email.policy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
_DATA = tempfile.mkdtemp(prefix="reply-test-")
for key, value in {"DATA_DIR": _DATA, "OUTBOX_DIR": os.path.join(_DATA, "outbox"),
                   "ICLOUD_ADDRESS": "owner@example.com",
                   "ICLOUD_APP_PASSWORD": "not-a-real-password"}.items():
    os.environ.setdefault(key, value)
os.environ.pop("OAUTH_ISSUER_URL", None)
os.environ.pop("PUBLIC_HOSTS", None)

import server  # noqa: E402
from fake_imap import Store, make_conn  # noqa: E402
from mail_compose import add_quote, quote_original  # noqa: E402

DRAFTS, SENT, TRASH = "Drafts", "Sent Messages", "Deleted Messages"
BOXES = {"INBOX": [], DRAFTS: ["\\Drafts"], SENT: ["\\Sent"], TRASH: ["\\Trash"]}

ORIGINAL = (
    'From: "Ann Lee" <ann@example.org>\r\nTo: owner@example.com\r\n'
    "Cc: Bo <bo@example.org>\r\nSubject: Plans for Friday\r\n"
    "Date: Wed, 16 Dec 2026 15:00:00 +0000\r\nMessage-ID: <orig@example.org>\r\n"
    "References: <first@example.org>\r\nIn-Reply-To: <first@example.org>\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n\r\nShall we meet at noon?\r\n\r\nAnn\r\n"
).encode()

ORIGINAL_HTML_WITH_IMAGE = (
    'From: Ann Lee <ann@example.org>\r\nTo: owner@example.com\r\nSubject: Logo\r\n'
    "Date: Wed, 16 Dec 2026 15:00:00 +0000\r\nMessage-ID: <logo@example.org>\r\n"
    'MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary="R"\r\n\r\n'
    "--R\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
    '<html><head><style>p{color:red}</style></head><body><p>See the logo</p>'
    '<img src="cid:logo1" alt="logo"><script>alert(1)</script></body></html>\r\n'
    "--R\r\nContent-Type: image/png\r\nContent-ID: <logo1>\r\n"
    "Content-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n"
    "--R--\r\n"
).encode()


def draft_bytes(mid: str = "<draft-9@example.com>") -> bytes:
    return (f"From: owner@example.com\r\nTo: friend@example.org\r\nSubject: Draft\r\n"
            f"Message-ID: {mid}\r\nDate: Wed, 16 Dec 2026 10:00:00 +0000\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\nDraft text\r\n").encode()


class FakeSMTP:
    fail = False
    sent: list[bytes] = []

    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self, *a):
        return (250, b"ok")

    def starttls(self, *a, **k):
        return (220, b"ok")

    def login(self, *a):
        return (235, b"ok")

    def sendmail(self, from_addr, to_addrs, msg, *a, **k):
        if FakeSMTP.fail:
            raise OSError("connection reset by fake server")
        FakeSMTP.sent.append(msg)
        return {}

    def quit(self):
        return (221, b"bye")

    def close(self):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.store = Store(BOXES)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patches = {
            "_imap_connect": lambda: make_conn(server, self.store),
            "SEND_LOG": Path(self.tmp.name) / "send-log.jsonl",
            "DATA_DIR": Path(self.tmp.name),
            "MODIFY_ENABLED": True, "SEND_ENABLED": True, "SAVE_TO_SENT": False,
            "TRASH_MAILBOX": "", "DRAFTS_MAILBOX": "", "SEND_FROM": "",
            "AUTH_ENABLED": False,
        }
        for name, value in patches.items():
            p = mock.patch.object(server, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(server.smtplib, "SMTP", FakeSMTP)
        p.start()
        self.addCleanup(p.stop)
        FakeSMTP.fail = False
        FakeSMTP.sent = []

    def parsed(self, raw: bytes) -> email.message.EmailMessage:
        return email.message_from_bytes(raw, policy=email.policy.default)

    def parts(self, raw: bytes) -> tuple[str, str]:
        msg = self.parsed(raw)
        return (msg.get_body(("plain",)).get_content(), msg.get_body(("html",)).get_content())


# --------------------------------------------------------------------------
# Quote format (shared mail_compose.quote_original), both styles
# --------------------------------------------------------------------------


class QuoteFormatTests(unittest.TestCase):
    def test_apple_style(self):
        q = quote_original(ORIGINAL, "apple")
        # As Apple Mail: "> " before every line, the attribution included.
        self.assertEqual(q.text, "> On Dec 16, 2026, at 3:00 PM, Ann Lee <ann@example.org> wrote:\n"
                                 "> \n> Shall we meet at noon?\n> \n> Ann")
        # The attribution sits in its own cite blockquote, the original in a second one.
        self.assertTrue(q.html.startswith(
            '<div><div dir="ltr"><br><blockquote type="cite">On Dec 16, 2026, at 3:00 PM, '
            "Ann Lee &lt;ann@example.org&gt; wrote:<br><br></blockquote></div>"
            '<blockquote type="cite"><div dir="ltr">'))
        self.assertTrue(q.html.endswith("</div></blockquote></div>"))

    def test_apple_time_is_local_and_rounded_to_the_minute(self):
        raw = ORIGINAL.replace(b"15:00:00 +0000", b"20:50:54 +0000")
        q = quote_original(raw, "apple", ZoneInfo("America/New_York"))
        self.assertTrue(q.text.startswith("> On Dec 16, 2026, at 3:51 PM,"))
        q = quote_original(raw, "apple", ZoneInfo("UTC"))
        self.assertTrue(q.text.startswith("> On Dec 16, 2026, at 8:51 PM,"))

    def test_apple_text_from_html_original(self):
        raw = ORIGINAL_HTML_WITH_IMAGE.replace(
            b"<p>See the logo</p>",
            b"<div>Line one</div>\n<div>Line two</div>\n<div><br></div>\n<div>After a gap</div>"
            b"<table>\n<tr><td>Date</td>\n<td>Time</td></tr><tr><td>Fri</td><td>Noon</td></tr>"
            b"</table><p>End&nbsp;here<br>next</p>")
        q = quote_original(raw, "apple")
        self.assertIn("> Line one\n> Line two\n> \n> After a gap\n> Date\tTime\n"
                      "> Fri\tNoon\n> End here\n> next", q.text)
        self.assertNotIn("\n>\n", q.text)

    def test_apple_wrapper_without_font_or_doctype(self):
        q = quote_original(ORIGINAL, "apple")
        _, html = add_quote("Noon works.\n\nSam", None, q)
        self.assertTrue(html.startswith(
            '<html class="apple-mail-supports-explicit-dark-mode"><head><meta '
            'http-equiv="content-type" content="text/html; charset=utf-8"></head>'
            '<body dir="auto">'))
        self.assertTrue(html.endswith("</body></html>"))
        for absent in ("DOCTYPE", "viewport", "font-family", "font-size", "<style"):
            self.assertNotIn(absent, html)

    def test_apple_wrapper_keeps_given_html_and_styles(self):
        q = quote_original(ORIGINAL, "apple")
        given = ('<!DOCTYPE html>\n<html><head><meta name="viewport" content="x">'
                 "<style>p{margin:0}</style></head><body><p>Noon <b>works</b>.</p></body></html>")
        _, html = add_quote("Noon works.", given, q)
        self.assertNotIn("DOCTYPE", html)
        self.assertNotIn("viewport", html)
        self.assertIn("<style>p{margin:0}</style></head>", html)
        self.assertLess(html.index("<b>works</b>"), html.index("wrote:"))

    def test_outlook_style_is_unchanged_by_the_apple_wrapper(self):
        q = quote_original(ORIGINAL, "outlook")
        _, html = add_quote("Noon works.", None, q)
        self.assertNotIn("apple-mail", html)
        self.assertTrue(q.text.startswith("________________________________"))

    def test_outlook_style(self):
        q = quote_original(ORIGINAL, "outlook", ZoneInfo("America/New_York"))
        self.assertEqual(q.text.split("\n")[:6], [
            "________________________________",
            "From: Ann Lee <ann@example.org>",
            "Sent: Wednesday, December 16, 2026 10:00 AM",
            "To: owner@example.com",
            "Cc: Bo <bo@example.org>",
            "Subject: Plans for Friday"])
        self.assertTrue(q.text.endswith("Shall we meet at noon?\n\nAnn"))
        self.assertTrue(q.html.startswith("<hr"))
        for label in ("From", "Sent", "To", "Cc", "Subject"):
            self.assertIn(f"<b>{label}:</b>", q.html)
        self.assertLess(q.html.index("<b>Subject:</b>"), q.html.index("Shall we meet"))

    def test_outlook_leaves_out_empty_cc(self):
        raw = ORIGINAL.replace(b"Cc: Bo <bo@example.org>\r\n", b"")
        q = quote_original(raw, "outlook")
        self.assertNotIn("Cc:", q.text)
        self.assertNotIn("<b>Cc:</b>", q.html)

    def test_threading_ids(self):
        q = quote_original(ORIGINAL, "apple")
        self.assertEqual(q.message_id, "<orig@example.org>")
        self.assertEqual(q.references, "<first@example.org> <orig@example.org>")

    def test_html_original_is_cleaned_and_inline_images_counted(self):
        q = quote_original(ORIGINAL_HTML_WITH_IMAGE, "apple")
        self.assertEqual(q.inline_images_omitted, 1)
        self.assertNotIn("cid:", q.html)
        self.assertNotIn("<script", q.html)
        self.assertNotIn("<style", q.html)   # the original's head is not carried over
        self.assertIn("<p>See the logo</p>", q.html)

    def test_long_original_is_shortened(self):
        raw = ORIGINAL.replace(b"Shall we meet at noon?", b"x" * 5000)
        q = quote_original(raw, "apple", max_chars=1000)
        self.assertTrue(q.truncated)
        self.assertIn("[...]", q.text)

    def test_add_quote_puts_quote_below_body(self):
        q = quote_original(ORIGINAL, "apple")
        text, html = add_quote("Noon works.", None, q)
        self.assertTrue(text.startswith("Noon works.\n\n> On Dec 16"))
        self.assertLess(html.index("Noon works."), html.index("wrote:"))
        self.assertLess(html.index("</blockquote>"), html.index("</body>"))

    def test_unknown_style(self):
        with self.assertRaises(Exception):
            quote_original(ORIGINAL, "gmail")


# --------------------------------------------------------------------------
# reply_to_uid through the server
# --------------------------------------------------------------------------


class ReplyTests(Base):
    def setUp(self):
        super().setUp()
        self.orig = self.store.add("INBOX", ORIGINAL)

    def test_save_draft_reply_sets_headers_and_quote(self):
        out = server._save_draft_sync(["ann@example.org"], "Re: Plans for Friday", "Noon works.",
                                      None, None, None, None, None, reply_to_uid=self.orig)
        self.assertEqual(out["quoted_original"]["uid"], self.orig)
        self.assertEqual(out["quoted_original"]["mailbox"], "INBOX")
        self.assertEqual(out["quoted_original"]["inline_images_omitted"], 0)
        self.assertNotIn("quote_note", out)
        raw = self.store.raw(DRAFTS, self.store.uids(DRAFTS)[0])
        msg = self.parsed(raw)
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        self.assertEqual(msg["References"], "<first@example.org> <orig@example.org>")
        text, html = self.parts(raw)
        self.assertTrue(text.startswith("Noon works."))
        self.assertIn("Shall we meet at noon?", text)
        self.assertLess(html.index("Noon works."), html.index("Shall we meet at noon?"))
        self.assertEqual(server.QUOTE_STYLE, "apple")
        self.assertIn("> On Dec 16, 2026, at 3:00 PM, Ann Lee <ann@example.org> wrote:", text)
        self.assertIn("> Shall we meet at noon?", text)
        self.assertIn('<blockquote type="cite">', html)

    def test_quote_timezone_setting(self):
        self.assertEqual(server.QUOTE_TIMEZONE, "UTC")   # the default
        with mock.patch.object(server, "QUOTE_TIMEZONE", "America/New_York"):
            server._save_draft_sync(["ann@example.org"], "Re", "Noon works.", None, None,
                                          None, None, None, reply_to_uid=self.orig)
            text, _ = self.parts(self.store.raw(DRAFTS, self.store.uids(DRAFTS)[-1]))
            self.assertIn("> On Dec 16, 2026, at 10:00 AM, Ann Lee", text)
            self.assertEqual(server._config_errors(), [])
        with mock.patch.object(server, "QUOTE_TIMEZONE", "Mars/Olympus"):
            self.assertTrue(any("QUOTE_TIMEZONE" in e for e in server._config_errors()))

    def test_reply_with_html_body(self):
        server._save_draft_sync(["ann@example.org"], "Re", "", None, None,
                                "<p>Noon <b>works</b>.</p>", "p{margin:0}", None,
                                reply_to_uid=self.orig)
        text, html = self.parts(self.store.raw(DRAFTS, self.store.uids(DRAFTS)[0]))
        self.assertIn("<style>", html)
        self.assertLess(html.index("<b>works</b>"), html.index("Shall we meet"))
        self.assertTrue(text.startswith("Noon works."))

    def test_in_reply_to_alone_still_threads_without_quote(self):
        out = server._save_draft_sync(["ann@example.org"], "Re", "Noon works.", None,
                                      "<orig@example.org>", None, None, None)
        self.assertNotIn("quoted_original", out)
        msg = self.parsed(self.store.raw(DRAFTS, self.store.uids(DRAFTS)[0]))
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        self.assertEqual(msg["References"], "<orig@example.org>")
        self.assertNotIn("Shall we meet", msg.get_body(("plain",)).get_content())

    def test_matching_in_reply_to_is_accepted_and_different_one_refused(self):
        server._save_draft_sync(["ann@example.org"], "Re", "ok", None, "<orig@example.org>",
                                None, None, None, reply_to_uid=self.orig)
        with self.assertRaises(server.ToolError):
            server._save_draft_sync(["ann@example.org"], "Re", "ok", None, "<other@example.org>",
                                    None, None, None, reply_to_uid=self.orig)

    def test_inline_images_left_out_are_reported(self):
        uid = self.store.add("INBOX", ORIGINAL_HTML_WITH_IMAGE)
        out = server._save_draft_sync(["ann@example.org"], "Re: Logo", "Nice.", None, None,
                                      None, None, None, reply_to_uid=uid)
        self.assertEqual(out["quoted_original"]["inline_images_omitted"], 1)
        self.assertIn("1 inline image", out["quote_note"])
        _text, html = self.parts(self.store.raw(DRAFTS, self.store.uids(DRAFTS)[0]))
        self.assertNotIn("cid:", html)
        self.assertIn("See the logo", html)

    def test_send_email_reply(self):
        out = server._send_email_sync(["ann@example.org"], "Re", "Noon works.", None, None,
                                      reply_to_uid=self.orig)
        self.assertEqual(out["status"], "sent")
        msg = self.parsed(FakeSMTP.sent[-1])
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        self.assertIn("Shall we meet", msg.get_body(("plain",)).get_content())

    def test_update_draft_becomes_reply(self):
        d = self.store.add(DRAFTS, draft_bytes())
        out = server._update_draft_sync(d, None, None, "New text", None, None, None, None, True,
                                        None, reply_to_uid=self.orig)
        self.assertEqual(out["quoted_original"]["uid"], self.orig)
        raw = self.store.raw(DRAFTS, out["new_uid"])
        msg = self.parsed(raw)
        self.assertEqual(msg["In-Reply-To"], "<orig@example.org>")
        self.assertEqual(msg["References"], "<first@example.org> <orig@example.org>")
        text, _html = self.parts(raw)
        self.assertTrue(text.startswith("New text"))
        self.assertIn("Shall we meet", text)

    def test_reply_reads_original_read_only(self):
        server._save_draft_sync(["ann@example.org"], "Re", "ok", None, None, None, None, None,
                                reply_to_uid=self.orig)
        fetches = [c for c in self.store.commands if c[0] == "UID" and c[1][0].upper() == "FETCH"]
        self.assertTrue(fetches)
        self.assertTrue(all("BODY[]" not in " ".join(map(str, c[1])).replace("BODY.PEEK[]", "")
                            for c in fetches))
        self.assertNotIn("\\Seen", self.store.boxes["INBOX"]["msgs"][self.orig].get("flags", set()))

    def test_unknown_reply_uid(self):
        with self.assertRaises(server.ToolError):
            server._save_draft_sync(["ann@example.org"], "Re", "ok", None, None, None, None, None,
                                    reply_to_uid=999)
        self.assertEqual(self.store.uids(DRAFTS), [])


# --------------------------------------------------------------------------
# send_email with draft_uid
# --------------------------------------------------------------------------


class SendFromDraftTests(Base):
    def setUp(self):
        super().setUp()
        self.draft = self.store.add(DRAFTS, draft_bytes())

    def send(self, **kw):
        return server._send_email_sync(["friend@example.org"], "Draft", "Final text", None, None,
                                       draft_uid=self.draft, **kw)

    def test_draft_moved_to_trash_after_send(self):
        out = self.send()
        self.assertEqual(out["status"], "sent")
        self.assertTrue(out["draft_removed"])
        self.assertEqual(out["draft_mailbox"], DRAFTS)
        self.assertIsInstance(out["uid_in_trash"], int)
        self.assertEqual(self.store.uids(DRAFTS), [])
        self.assertEqual(self.store.uids(TRASH), [out["uid_in_trash"]])
        self.assertEqual(len(FakeSMTP.sent), 1)
        log = [json.loads(l) for l in server.SEND_LOG.read_text().splitlines()]
        self.assertEqual([r["status"] for r in log], ["sent", "moved_to_trash"])

    def test_draft_kept_when_send_fails(self):
        FakeSMTP.fail = True
        with self.assertRaises(server.ToolError):
            self.send()
        self.assertEqual(self.store.uids(DRAFTS), [self.draft])
        self.assertEqual(self.store.uids(TRASH), [])

    def test_refused_when_modify_disabled(self):
        with mock.patch.object(server, "MODIFY_ENABLED", False):
            with self.assertRaises(server.ToolError) as cm:
                self.send()
        self.assertIn("nothing was sent", str(cm.exception))
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual(self.store.uids(DRAFTS), [self.draft])

    def test_refused_when_uid_missing(self):
        self.draft = 999
        with self.assertRaises(server.ToolError) as cm:
            self.send()
        self.assertIn("not found", str(cm.exception))
        self.assertIn("nothing was sent", str(cm.exception))
        self.assertEqual(FakeSMTP.sent, [])

    def test_refused_when_draft_is_in_trash(self):
        self.draft = self.store.add(TRASH, draft_bytes("<t@example.com>"))
        with self.assertRaises(server.ToolError):
            self.send(draft_mailbox=TRASH)
        self.assertEqual(FakeSMTP.sent, [])

    def test_refused_without_modify_permission(self):
        token = SimpleNamespace(scopes=["mail.read", "mail.send"])
        with mock.patch.object(server, "AUTH_ENABLED", True), \
                mock.patch.object(server, "get_access_token", lambda: token):
            with self.assertRaises(server.ToolError) as cm:
                asyncio.run(server.send_email(["friend@example.org"], "Draft", "Final text",
                                              draft_uid=self.draft))
        self.assertIn("Nothing was sent", str(cm.exception))
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual(self.store.uids(DRAFTS), [self.draft])

    def test_tool_with_modify_permission(self):
        token = SimpleNamespace(scopes=["mail.read", "mail.send", "mail.modify"])
        with mock.patch.object(server, "AUTH_ENABLED", True), \
                mock.patch.object(server, "get_access_token", lambda: token):
            out = asyncio.run(server.send_email(["friend@example.org"], "Draft", "Final text",
                                                draft_uid=self.draft))
        self.assertTrue(out["draft_removed"])

    def test_sent_but_removal_fails(self):
        def boom(*a, **k):
            raise server.ToolError("trash is full")
        with mock.patch.object(server, "_trash_locked", boom):
            out = self.send()
        self.assertEqual(out["status"], "sent")
        self.assertFalse(out["draft_removed"])
        self.assertIn("trash is full", out["draft_remove_error"])
        self.assertNotIn("uid_in_trash", out)
        self.assertEqual(self.store.uids(DRAFTS), [self.draft])

    def test_draft_changed_after_check_is_left(self):
        real = server._check_draft_for_send

        def check(uid, box):
            info = real(uid, box)
            info["message_id"] = "<someone-else@example.com>"
            return info
        with mock.patch.object(server, "_check_draft_for_send", check):
            out = self.send()
        self.assertFalse(out["draft_removed"])
        self.assertIn("no longer the same message", out["draft_remove_error"])
        self.assertEqual(self.store.uids(DRAFTS), [self.draft])

    def test_reply_and_draft_together(self):
        orig = self.store.add("INBOX", ORIGINAL)
        out = self.send(reply_to_uid=orig)
        self.assertTrue(out["draft_removed"])
        self.assertEqual(self.parsed(FakeSMTP.sent[-1])["In-Reply-To"], "<orig@example.org>")


if __name__ == "__main__":
    unittest.main()
