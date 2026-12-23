"""Offline tests for the clients beside Claude in oauth.py: an entry of
OAUTH_EXTRA_REDIRECT_URIS that ends in "/*" admits the callbacks below it and
nothing else, and only Google keeps the same refresh token.

Run from the repository root:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT)]

import anyio  # noqa: E402
from mcp.server.auth.provider import RegistrationError  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402

import oauth  # noqa: E402

CLAUDE = "https://claude.ai/api/mcp/auth_callback"
CHATGPT = "https://chatgpt.com/connector/oauth/"
GOOGLE = "https://oauth-redirect.googleusercontent.com/r/"
HASH = oauth.hash_passphrase("correct horse battery staple")


def _client(*uris: str) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id="client-1", redirect_uris=list(uris), token_endpoint_auth_method="none",
        grant_types=["authorization_code", "refresh_token"])


class VendorClientTests(unittest.TestCase):
    def _provider(self, *entries: str) -> oauth.OwnerOAuthProvider:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return oauth.OwnerOAuthProvider(
            issuer_url="https://mail.example.com", resource_url="https://mail.example.com/mcp",
            password_hash=HASH, state_path=Path(tmp.name) / "oauth-state.json",
            audit_path=Path(tmp.name) / "auth-log.jsonl", scopes=[oauth.SCOPE_READ],
            extra_redirect_uris=list(entries), allow_loopback_redirects=False,
            access_ttl=3600, refresh_ttl=86400, trusted_proxies=None)

    def _refreshed_twice(self, provider, client) -> list:
        """The tokens of the sign-in and of two refreshes with the newest refresh token."""
        async def run():
            await provider.register_client(client)
            tokens = [provider._issue(client.client_id, [oauth.SCOPE_READ])]
            for _ in range(2):
                current = await provider.load_refresh_token(client, tokens[-1].refresh_token)
                self.assertIsNotNone(current)
                tokens.append(await provider.exchange_refresh_token(client, current, []))
            return tokens
        return anyio.run(run)

    def test_star_entry_accepts_callbacks_below_it(self):
        for uri in (f"{CHATGPT}aB3_x-9", f"{CHATGPT}a/b", f"{GOOGLE}my-project"):
            with self.subTest(uri=uri):
                provider = self._provider(f"{CHATGPT}*", f"{GOOGLE}*")
                anyio.run(provider.register_client, _client(uri))
                self.assertIsNotNone(anyio.run(provider.get_client, "client-1"))

    def test_star_entry_opens_nothing_else(self):
        for entry, uri in (
                (f"{CHATGPT}*", CHATGPT),
                (f"{CHATGPT}*", f"{CHATGPT}*"),
                (f"{CHATGPT}*", f"{CHATGPT}../../x"),
                (f"{CHATGPT}*", f"{CHATGPT}%2e%2e/x"),
                (f"{CHATGPT}*", f"{CHATGPT}a?next=https://evil.example"),
                (f"{CHATGPT}*", f"{CHATGPT}a#b"),
                (f"{CHATGPT}*", "https://chatgpt.com.evil.example/connector/oauth/a"),
                (f"{CHATGPT}*", "http://chatgpt.com/connector/oauth/a"),
                ("https://chatgpt.com/con*", "https://chatgpt.com/connector"),
                ("https://*", "https://intranet/cb"),
                ("https://*/cb/*", "https://evil.example/cb/a"),
                ("http://a.example/*", "http://a.example/cb")):
            with self.subTest(entry=entry, uri=uri), self.assertRaises(RegistrationError):
                anyio.run(self._provider(entry).register_client, _client(uri))

    def test_google_refresh_token_stays_the_same(self):
        # Google's account linking stores one refresh token and doesn't take a new one.
        provider, client = self._provider(f"{GOOGLE}*"), _client(f"{GOOGLE}my-project")
        tokens = self._refreshed_twice(provider, client)
        self.assertEqual(len({t.refresh_token for t in tokens}), 1)
        alive = [anyio.run(provider.load_access_token, t.access_token) is not None for t in tokens]
        self.assertEqual(alive, [False, False, True])
        current = anyio.run(provider.load_refresh_token, client, tokens[0].refresh_token)
        anyio.run(provider.revoke_token, current)
        self.assertIsNone(anyio.run(provider.load_refresh_token, client, tokens[0].refresh_token))
        self.assertIsNone(anyio.run(provider.load_access_token, tokens[-1].access_token))

    def test_every_other_refresh_token_rotates(self):
        for uris in ([f"{CHATGPT}abc"], [f"{GOOGLE}my-project", CLAUDE]):
            with self.subTest(uris=uris):
                provider, client = self._provider(f"{CHATGPT}*", f"{GOOGLE}*"), _client(*uris)
                tokens = self._refreshed_twice(provider, client)
                self.assertEqual(len({t.refresh_token for t in tokens}), 3)
                # A rotated token that comes back revokes the client.
                self.assertIsNone(anyio.run(provider.load_refresh_token, client, tokens[0].refresh_token))
                self.assertIsNone(anyio.run(provider.load_access_token, tokens[-1].access_token))


if __name__ == "__main__":
    unittest.main()
