"""Offline tests for the owner sign-in lockout in oauth.py: it is kept per
source address, it survives a restart, and the source address is read from
X-Forwarded-For only when a trusted proxy sent it.

Run from the repository root:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT)]

import anyio  # noqa: E402
from pydantic import AnyUrl  # noqa: E402
from starlette.requests import Request  # noqa: E402

import oauth  # noqa: E402
from mcp.server.auth.provider import AuthorizationParams  # noqa: E402

PASSPHRASE = "correct horse battery staple"
HASH = oauth.hash_passphrase(PASSPHRASE)


def _request(form: dict[str, str], peer: str = "203.0.113.7",
             forwarded: str | None = None) -> Request:
    body = urlencode(form).encode()
    headers = [(b"content-type", b"application/x-www-form-urlencoded"),
               (b"content-length", str(len(body)).encode())]
    if forwarded is not None:
        headers.append((b"x-forwarded-for", forwarded.encode()))
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    scope = {"type": "http", "method": "POST", "path": "/login", "query_string": b"",
             "headers": headers, "client": (peer, 50000), "server": ("127.0.0.1", 8765),
             "scheme": "http", "http_version": "1.1"}
    return Request(scope, receive)


class LockoutTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.provider = self._new_provider()

    def _new_provider(self, trusted: str | None = "127.0.0.1/32,::1/128") -> oauth.OwnerOAuthProvider:
        return oauth.OwnerOAuthProvider(
            issuer_url="https://mail.example.com", resource_url="https://mail.example.com/mcp",
            password_hash=HASH, state_path=self.dir / "oauth-state.json",
            audit_path=self.dir / "auth-log.jsonl", scopes=[oauth.SCOPE_READ],
            extra_redirect_uris=[], allow_loopback_redirects=False,
            access_ttl=3600, refresh_ttl=86400, trusted_proxies=trusted)

    def _pending(self, provider=None) -> str:
        provider = provider or self.provider
        req = os.urandom(8).hex()
        provider._pending[req] = {
            "client_id": "client-1", "client_name": "test",
            "params": AuthorizationParams(
                state="s", scopes=[oauth.SCOPE_READ], code_challenge="x" * 43,
                redirect_uri=AnyUrl("https://claude.ai/api/mcp/auth_callback"),
                redirect_uri_provided_explicitly=True, resource=None),
            "send_requested": False, "expires_at": time.time() + 600, "attempts": 0}
        return req

    def _try(self, passphrase: str, provider=None, **kw) -> int:
        provider = provider or self.provider
        req = self._pending(provider)
        resp = anyio.run(provider.login, _request(
            {"req": req, "action": "allow", "passphrase": passphrase}, **kw))
        return resp.status_code

    def _fail(self, n: int, provider=None, **kw) -> list[int]:
        return [self._try("wrong passphrase!!", provider, **kw) for _ in range(n)]

    def test_five_failures_lock_that_source(self):
        self.assertEqual(self._fail(5), [403] * 5)
        self.assertEqual(self._try(PASSPHRASE), 429)
        # Another source still signs in.
        self.assertEqual(self._try(PASSPHRASE, peer="198.51.100.20"), 303)

    def test_three_tries_per_request_unchanged(self):
        req = self._pending()
        codes = []
        for _ in range(3):
            resp = anyio.run(self.provider.login, _request(
                {"req": req, "action": "allow", "passphrase": "nope nope nope nope"}))
            codes.append(resp.status_code)
        self.assertEqual(codes, [403, 403, 403])
        self.assertNotIn(req, self.provider._pending)  # the request is gone after 3

    def test_lockout_survives_a_restart(self):
        self._fail(5)
        path = self.dir / "oauth-lockout.json"
        self.assertTrue(path.exists())
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        restarted = self._new_provider()
        self.assertEqual(self._try(PASSPHRASE, restarted), 429)
        self.assertEqual(self._try(PASSPHRASE, restarted, peer="198.51.100.20"), 303)

    def test_stale_entries_expire_on_load_and_read(self):
        path = self.dir / "oauth-lockout.json"
        old = time.time() - oauth.LOCKOUT_WINDOW - 5
        path.write_text(json.dumps({"failures": {
            "203.0.113.7": [old] * 5, "198.51.100.9": [time.time()], "bad": "x"}}))
        p = self._new_provider()
        self.assertEqual(list(p._failures), ["198.51.100.9"])
        self.assertEqual(self._try(PASSPHRASE, p), 303)
        # An entry that ages out while running is dropped on the next check.
        p._failures["198.51.100.9"] = [old]
        self.assertEqual(p._locked_out("198.51.100.9", time.time()), 0.0)
        self.assertNotIn("198.51.100.9", p._failures)
        self.assertNotIn("198.51.100.9", json.loads(path.read_text())["failures"])

    def test_unreadable_lockout_file_starts_empty(self):
        (self.dir / "oauth-lockout.json").write_text("{not json")
        self.assertEqual(self._new_provider()._failures, {})

    def test_prober_cannot_lock_out_the_owner(self):
        # Many addresses fail until the overall ceiling is reached.
        n = 0
        while n < oauth.LOCKOUT_GLOBAL_FAILURES:
            ip = f"203.0.113.{n // 4 + 1}"
            self._fail(4, peer=ip)
            n += 4
        # Each prober address that has failed is now locked...
        self.assertEqual(self._try(PASSPHRASE, peer="203.0.113.1"), 429)
        # ...a fresh prober address gets one guess at most...
        self.assertEqual(self._try("still wrong pass", peer="192.0.2.50"), 403)
        self.assertEqual(self._try(PASSPHRASE, peer="192.0.2.50"), 429)
        # ...and the owner, from an address with no failures, still gets in.
        self.assertEqual(self._try(PASSPHRASE, peer="198.51.100.20"), 303)

    def test_forwarded_address_used_behind_trusted_proxy(self):
        # Tailscale serve in the sidecar connects from 127.0.0.1 and sets
        # X-Forwarded-For to the real client.
        self._fail(5, peer="127.0.0.1", forwarded="203.0.113.7")
        self.assertEqual(self._try(PASSPHRASE, peer="127.0.0.1", forwarded="203.0.113.7"), 429)
        self.assertEqual(self._try(PASSPHRASE, peer="127.0.0.1", forwarded="198.51.100.20"), 303)
        self.assertIn("203.0.113.7", self.provider._failures)
        self.assertNotIn("127.0.0.1", self.provider._failures)

    def test_only_rightmost_forwarded_entry_counts(self):
        # A client can put anything on the left; the proxy appends the real peer.
        self._fail(5, peer="127.0.0.1", forwarded="1.1.1.1, 203.0.113.7")
        self.assertEqual(self._try(PASSPHRASE, peer="127.0.0.1",
                                   forwarded="9.9.9.9, 203.0.113.7"), 429)

    def test_forwarded_header_ignored_from_untrusted_peer(self):
        self._fail(5, peer="203.0.113.7", forwarded="10.0.0.1")
        # Changing the header does not escape the lock.
        self.assertEqual(self._try(PASSPHRASE, peer="203.0.113.7", forwarded="10.0.0.2"), 429)
        self.assertEqual(list(self.provider._failures), ["203.0.113.7"])

    def test_source_parsing(self):
        trusted = oauth._parse_trusted_proxies("127.0.0.1/32,::1/128,not-a-net")
        self.assertEqual(len(trusted), 2)

        def src(peer, fwd=None):
            return oauth.client_source(_request({}, peer=peer, forwarded=fwd), trusted)

        self.assertEqual(src("127.0.0.1", "203.0.113.7"), "203.0.113.7")
        self.assertEqual(src("127.0.0.1", "[2001:db8::1]:443"), "2001:db8::/64")
        self.assertEqual(src("127.0.0.1", "203.0.113.7:5555"), "203.0.113.7")
        self.assertEqual(src("::ffff:203.0.113.8"), "203.0.113.8")
        self.assertEqual(src("2001:db8:1:2::5"), "2001:db8:1:2::/64")
        self.assertEqual(src("2001:db8:1:2::6"), "2001:db8:1:2::/64")
        self.assertEqual(src("127.0.0.1", "garbage"), "127.0.0.1")
        self.assertEqual(src("127.0.0.1"), "127.0.0.1")

    def test_audit_log_records_source(self):
        self._fail(1, peer="127.0.0.1", forwarded="203.0.113.7")
        self._try(PASSPHRASE, peer="127.0.0.1", forwarded="198.51.100.20")
        events = [json.loads(x) for x in (self.dir / "auth-log.jsonl").read_text().splitlines()]
        self.assertEqual([(e["event"], e.get("source")) for e in events],
                         [("sign_in_failed", "203.0.113.7"), ("sign_in_ok", "198.51.100.20")])

    def test_lockout_file_is_gitignored(self):
        for gi in (ROOT / ".gitignore",):
            self.assertIn("data/*", gi.read_text().split(), gi)


if __name__ == "__main__":
    unittest.main()
