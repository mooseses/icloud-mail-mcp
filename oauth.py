"""Single-owner OAuth 2.1 authorization server for the MCP Python SDK.

The SDK provides the protocol endpoints (metadata, /authorize, /token with
PKCE, /register, /revoke) and the bearer-token middleware. This module adds:

- storage for clients and tokens (data/oauth-state.json, tokens stored only
  as SHA-256 hashes, written atomically with mode 0600),
- an owner sign-in page at /login, checked against an scrypt hash of the
  owner passphrase, with a lockout after repeated failures that is kept
  per source address and survives a restart (data/oauth-lockout.json),
- restrictions: registered redirect URIs must be on an allow-list, tokens
  are bound to this server's resource URL, refresh tokens rotate, and the
  reuse of a rotated refresh token revokes every token of that client.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

log = logging.getLogger("icloud-mail-mcp.oauth")

# Shown on the owner sign-in page. The iCloud server leaves it unset; a server
# for another provider sets it before importing this module.
SERVICE_NAME = os.environ.get("MCP_SERVICE_NAME", "").strip() or "iCloud Mail"

SCOPE_READ = "mail.read"
SCOPE_SEND = "mail.send"
SCOPE_MODIFY = "mail.modify"
SCOPE_LABELS = {
    SCOPE_READ: "Read your mail (search and read; nothing is marked read)",
    SCOPE_SEND: "Send email from your address",
    SCOPE_MODIFY: "Edit drafts and delete mail (deleted mail goes to the trash first)",
}

DEFAULT_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]

CODE_TTL = 300            # authorization code lifetime (s)
PENDING_TTL = 600         # time allowed to finish the sign-in page (s)
MAX_PENDING = 20
MAX_CLIENTS = 50
MAX_REGISTRATIONS_PER_HOUR = 20
LOCKOUT_FAILURES = 5      # failed sign-ins from one source within LOCKOUT_WINDOW lock that source
LOCKOUT_WINDOW = 900
# Overall ceiling: once this many failures from all sources fall within the
# window, every source that has failed at least once is locked too, while a
# source with no failure (the owner, in the normal case) can still sign in.
# A prober with many addresses therefore gets one guess per address at most,
# and cannot lock the owner out with failures of its own.
LOCKOUT_GLOBAL_FAILURES = 20
MAX_LOCKOUT_SOURCES = 1000  # sources remembered at once (oldest dropped first)
MAX_ATTEMPTS_PER_REQUEST = 3
MIN_PASSPHRASE_CHARS = 16

# --------------------------------------------------------------------------
# Passphrase hashing (scrypt; parameters follow the OWASP N=2^14, r=8, p=5
# equivalent, which needs 16 MB per check and fits the 128 MB container).
# The format avoids "$" so that the value is safe in a Compose env file.
# --------------------------------------------------------------------------

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 5


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_passphrase(passphrase: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(passphrase.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
                        p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt:{_SCRYPT_N}:{_SCRYPT_R}:{_SCRYPT_P}:{_b64e(salt)}:{_b64e(dk)}"


def parse_passphrase_hash(stored: str) -> tuple[int, int, int, bytes, bytes]:
    parts = stored.strip().split(":")
    if len(parts) != 6 or parts[0] != "scrypt":
        raise ValueError("OWNER_PASSWORD_HASH has an unknown format; create it with "
                         "'python server.py hash-password'")
    n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
    if n < 2**14 or r < 8 or p < 1 or n * r * 128 > 48 * 1024 * 1024:
        raise ValueError("OWNER_PASSWORD_HASH has unsupported scrypt parameters")
    return n, r, p, _b64d(parts[4]), _b64d(parts[5])


def verify_passphrase(passphrase: str, stored: str) -> bool:
    n, r, p, salt, expected = parse_passphrase_hash(stored)
    dk = hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=r, p=p,
                        maxmem=64 * 1024 * 1024, dklen=len(expected))
    return hmac.compare_digest(dk, expected)


class StateSaveError(Exception):
    """The OAuth state could not be written to disk."""


def check_dir_writable(path: Path) -> str | None:
    """Return None if a file can be created, written and removed in path."""
    try:
        fd, tmp = tempfile.mkstemp(dir=str(path), prefix=".write-check.")
        os.close(fd)
        os.unlink(tmp)
        return None
    except OSError as exc:
        return f"{type(exc).__name__}: {exc.strerror or exc}"


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _norm_url(u: str | None) -> str:
    return (u or "").rstrip("/")


_LOOPBACK_RE = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?(/[^\s#]*)?$")
# What a "*" entry of the allow-list may look like, and what may stand for its "*".
_STAR_BASE_RE = re.compile(r"https://[^/*\s]+/([^*\s]*/)?")
_STAR_REST_RE = re.compile(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")
# Google's account linking, which stores one refresh token and doesn't take a new one.
_GOOGLE_LINK_RE = re.compile(r"https://oauth-redirect(-sandbox|-test)?\.googleusercontent\.com/")


def _parse_trusted_proxies(value: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            log.warning("Ignoring invalid OAUTH_TRUSTED_PROXIES entry %r", item)
    return nets


# Peers whose X-Forwarded-For header is believed. The default covers a proxy
# in the same network namespace, such as the Tailscale sidecar (tailscale
# serve sets X-Forwarded-For to the address it accepted the connection from,
# which for Funnel is the public client). Without a trusted proxy, the TCP
# peer address is used.
DEFAULT_TRUSTED_PROXIES = os.environ.get("OAUTH_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")


def _ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    value = value.strip()
    if value.startswith("[") and "]" in value:  # [v6]:port
        value = value[1:value.index("]")]
    elif value.count(":") == 1:  # v4:port
        value = value.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _source_key(addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> str:
    """Failures are counted per IPv4 address and per IPv6 /64, since one
    IPv6 client usually controls a whole /64."""
    if addr is None:
        return "unknown"
    if isinstance(addr, ipaddress.IPv6Address):
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def client_source(request: Request, trusted_proxies) -> str:
    """The address a sign-in attempt comes from.

    Only the right-most X-Forwarded-For entry is used, and only when the TCP
    peer is a trusted proxy: that entry is the one the proxy itself added,
    whereas entries further left come from the client and can be forged."""
    peer = _ip(request.client.host if request.client else None)
    if peer is not None and any(peer in net for net in trusted_proxies):
        forwarded = request.headers.get("x-forwarded-for", "")
        last = forwarded.split(",")[-1] if forwarded else ""
        fwd = _ip(last)
        if fwd is not None:
            return _source_key(fwd)
    return _source_key(peer)


def redirect_matches(entry: str, uri: str) -> bool:
    """True when `uri` is the allow-list's `entry`, or a callback below an `entry` that ends
    in "/*": ChatGPT and Google put an ID that isn't known in advance at the callback's end."""
    if not entry.endswith("*"):
        return uri == entry
    base = entry[:-1]
    return bool(
        _STAR_BASE_RE.fullmatch(base)
        and uri.startswith(base)
        and _STAR_REST_RE.fullmatch(uri[len(base) :])
    )


def keeps_refresh_token(client: OAuthClientInformationFull) -> bool:
    """True for a client whose callbacks are all Google's: its refresh token never rotates."""
    uris = [str(u) for u in client.redirect_uris or []]
    return bool(uris) and all(_GOOGLE_LINK_RE.match(u) for u in uris)


class OwnerOAuthProvider:
    """OAuthAuthorizationServerProvider for exactly one human owner."""

    def __init__(self, *, issuer_url: str, resource_url: str, password_hash: str,
                 state_path: Path, audit_path: Path, scopes: list[str],
                 extra_redirect_uris: list[str], allow_loopback_redirects: bool,
                 access_ttl: int, refresh_ttl: int, send_note: str = "",
                 modify_note: str = "",
                 lockout_path: Path | None = None,
                 trusted_proxies: str | None = None) -> None:
        parse_passphrase_hash(password_hash)  # fail fast on a bad value
        self.issuer_url = issuer_url.rstrip("/")
        self.resource_url = resource_url
        self.password_hash = password_hash
        self.state_path = state_path
        self.audit_path = audit_path
        self.lockout_path = lockout_path or state_path.parent / "oauth-lockout.json"
        self.trusted_proxies = _parse_trusted_proxies(
            DEFAULT_TRUSTED_PROXIES if trusted_proxies is None else trusted_proxies)
        self.scopes = scopes
        # mail.send is never granted automatically: the owner ticks it on the
        # sign-in page, whatever scope the client asked for or registered.
        self.send_available = SCOPE_SEND in scopes
        self.send_note = send_note
        # mail.modify (edit drafts, delete mail) works the same way: only a
        # tick by the owner on the sign-in page grants it.
        self.modify_available = SCOPE_MODIFY in scopes
        self.modify_note = modify_note
        self.allowed_redirects = set(DEFAULT_REDIRECT_URIS) | set(extra_redirect_uris)
        self.allow_loopback = allow_loopback_redirects
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl

        self._lock = threading.RLock()
        self._codes: dict[str, AuthorizationCode] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        # Failed passphrases per source: {source: [time, ...]}, oldest first.
        self._failures: dict[str, list[float]] = self._load_failures()
        self._registrations: deque[float] = deque()
        self._verify_lock = anyio.Lock()  # one scrypt check at a time (memory)
        self._state = self._load()

    # ---------------- persistence ----------------

    def _load(self) -> dict[str, Any]:
        empty = {"clients": {}, "access": {}, "refresh": {}, "rotated": {}}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            for k in empty:
                data.setdefault(k, {})
            return data
        except FileNotFoundError:
            return empty
        except (ValueError, OSError) as exc:
            log.error("Cannot read %s (%s); starting with no clients or tokens",
                      self.state_path, exc)
            return empty

    def _save(self) -> None:
        """Write the state atomically; on failure, discard the unsaved change.

        Raises StateSaveError, which the server turns into a clear 503
        response instead of an unhandled 500.
        """
        now = time.time()
        for table in ("access", "refresh", "rotated"):
            tbl = self._state[table]
            for k in [k for k, v in tbl.items() if v.get("expires_at") and v["expires_at"] < now]:
                del tbl[k]
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=str(self.state_path.parent), prefix=".oauth-state.")
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:  # some ACL file systems refuse chmod
                log.warning("Cannot set mode 0600 on the OAuth state file: %s", exc)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._state, fh)
            os.replace(tmp, self.state_path)
            tmp = None
        except OSError as exc:
            log.error("Cannot save OAuth state to %s: %s (running as uid %s, gid %s)",
                      self.state_path, exc, os.getuid(), os.getgid())
            self._state = self._load()  # roll back to what is on disk
            raise StateSaveError(
                f"The server cannot write its OAuth state ({type(exc).__name__}: {exc.strerror or exc}). "
                f"Check that {self.state_path.parent} is writable by uid {os.getuid()}."
            ) from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _load_failures(self) -> dict[str, list[float]]:
        """Read the lockout state kept across restarts, without stale entries."""
        try:
            raw = json.loads(self.lockout_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (ValueError, OSError) as exc:
            log.warning("Cannot read %s (%s); starting with no failed sign-ins",
                        self.lockout_path, exc)
            return {}
        out: dict[str, list[float]] = {}
        cutoff = time.time() - LOCKOUT_WINDOW
        items = raw.get("failures", {}) if isinstance(raw, dict) else {}
        if not isinstance(items, dict):
            return {}
        for source, times in items.items():
            if not isinstance(source, str) or not isinstance(times, list):
                continue
            kept = sorted(float(t) for t in times
                          if isinstance(t, (int, float)) and t >= cutoff)
            if kept:
                out[source[:64]] = kept[-LOCKOUT_GLOBAL_FAILURES:]
        return out

    def _save_failures(self) -> None:
        """Write the lockout state atomically (mode 0600). A failed write is
        logged and the state is kept in memory, so a full disk never opens
        the sign-in page wider than it was."""
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=str(self.lockout_path.parent), prefix=".oauth-lockout.")
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"failures": self._failures}, fh)
            os.replace(tmp, self.lockout_path)
            tmp = None
        except OSError as exc:
            log.warning("Cannot save the sign-in lockout state: %s", exc)
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _prune_failures(self, now: float) -> bool:
        cutoff = now - LOCKOUT_WINDOW
        changed = False
        for source in list(self._failures):
            kept = [t for t in self._failures[source] if t >= cutoff]
            if len(kept) != len(self._failures[source]):
                changed = True
                if kept:
                    self._failures[source] = kept
                else:
                    del self._failures[source]
        return changed

    def _record_failure(self, source: str, now: float) -> None:
        self._prune_failures(now)
        times = self._failures.setdefault(source, [])
        times.append(now)
        del times[:-LOCKOUT_GLOBAL_FAILURES]
        while len(self._failures) > MAX_LOCKOUT_SOURCES:
            oldest = min(self._failures, key=lambda s: self._failures[s][-1])
            del self._failures[oldest]
        self._save_failures()

    def _audit(self, event: str, **fields: Any) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
        log.info("auth %s %s", event, json.dumps(fields, ensure_ascii=False))
        try:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as exc:
            log.warning("Cannot write auth audit log: %s", exc)

    # ---------------- clients ----------------

    def _redirect_allowed(self, uri: str) -> bool:
        if self.allow_loopback and _LOOPBACK_RE.match(uri):
            return True
        return any(redirect_matches(entry, uri) for entry in self.allowed_redirects)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock:
            rec = self._state["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(rec["info"]) if rec else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        bad = [u for u in uris if not self._redirect_allowed(u)]
        if bad:
            self._audit("register_rejected", redirect_uris=uris, client_name=client_info.client_name)
            raise RegistrationError("invalid_redirect_uri",
                                    f"Redirect URI not allowed by this server: {bad[0]}")
        grants = set(client_info.grant_types or [])
        if not grants <= {"authorization_code", "refresh_token"}:
            raise RegistrationError("invalid_client_metadata", "Unsupported grant_types")
        now = time.time()
        with self._lock:
            while self._registrations and self._registrations[0] < now - 3600:
                self._registrations.popleft()
            if len(self._registrations) >= MAX_REGISTRATIONS_PER_HOUR:
                raise RegistrationError("invalid_client_metadata",
                                        "Too many registrations; try again later")
            self._registrations.append(now)
            clients = self._state["clients"]
            while len(clients) >= MAX_CLIENTS:
                oldest = min(clients, key=lambda c: clients[c].get("last_used", 0))
                self._drop_client(oldest)
            clients[client_info.client_id] = {
                "info": client_info.model_dump(mode="json", exclude_none=True),
                "registered_at": now, "last_used": now,
            }
            self._save()
        self._audit("client_registered", client_id=client_info.client_id,
                    client_name=client_info.client_name, redirect_uris=uris)

    def _drop_client(self, client_id: str) -> None:
        self._state["clients"].pop(client_id, None)
        for table in ("access", "refresh"):
            tbl = self._state[table]
            for k in [k for k, v in tbl.items() if v["client_id"] == client_id]:
                del tbl[k]

    # ---------------- authorization ----------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and _norm_url(params.resource) != _norm_url(self.resource_url):
            raise AuthorizeError("invalid_request",
                                 f"Unknown resource; this server is {self.resource_url}")
        requested = params.scopes or [SCOPE_READ]
        if not set(requested) <= set(self.scopes):
            raise AuthorizeError("invalid_scope", "Requested scope is not available")
        now = time.time()
        with self._lock:
            for k in [k for k, v in self._pending.items() if v["expires_at"] < now]:
                del self._pending[k]
            while len(self._pending) >= MAX_PENDING:
                del self._pending[min(self._pending, key=lambda k: self._pending[k]["expires_at"])]
            req = secrets.token_urlsafe(32)
            self._pending[req] = {
                "client_id": client.client_id,
                "client_name": client.client_name or "(no name given)",
                "params": params,
                "send_requested": SCOPE_SEND in requested,
                "modify_requested": SCOPE_MODIFY in requested,
                "expires_at": now + PENDING_TTL,
                "attempts": 0,
            }
        return f"{self.issuer_url}/login?req={req}"

    async def load_authorization_code(self, client: OAuthClientInformationFull,
                                      authorization_code: str) -> AuthorizationCode | None:
        with self._lock:
            code = self._codes.get(authorization_code)
        if code and code.client_id == client.client_id:
            return code
        return None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        with self._lock:
            self._codes.pop(authorization_code.code, None)  # single use
            tok = self._issue(client.client_id, authorization_code.scopes)
        self._audit("token_issued", client_id=client.client_id, grant="authorization_code",
                    scopes=authorization_code.scopes)
        return tok

    def _issue(self, client_id: str, scopes: list[str],
               refresh: str | None = None) -> OAuthToken:
        """New tokens for the client; `refresh` is the refresh token to keep, if any."""
        now = int(time.time())
        access = "imcp_at_" + secrets.token_urlsafe(32)
        refresh = refresh or "imcp_rt_" + secrets.token_urlsafe(32)
        a_sha, r_sha = _sha(access), _sha(refresh)
        self._state["access"][a_sha] = {
            "client_id": client_id, "scopes": scopes, "resource": self.resource_url,
            "expires_at": now + self.access_ttl, "refresh": r_sha,
        }
        self._state["refresh"][r_sha] = {
            "client_id": client_id, "scopes": scopes, "resource": self.resource_url,
            "expires_at": now + self.refresh_ttl, "access": a_sha,
        }
        if client_id in self._state["clients"]:
            self._state["clients"][client_id]["last_used"] = now
        self._save()
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=self.access_ttl,
                          scope=" ".join(scopes), refresh_token=refresh)

    # ---------------- tokens ----------------

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str) -> RefreshToken | None:
        h = _sha(refresh_token)
        with self._lock:
            rec = self._state["refresh"].get(h)
            if rec is None:
                rotated = self._state["rotated"].get(h)
                if rotated and rotated["client_id"] == client.client_id:
                    # A rotated refresh token was presented again: treat it as theft.
                    for table in ("access", "refresh"):
                        tbl = self._state[table]
                        for k in [k for k, v in tbl.items() if v["client_id"] == client.client_id]:
                            del tbl[k]
                    self._save()
                    self._audit("refresh_reuse_detected", client_id=client.client_id)
                return None
            if rec["client_id"] != client.client_id or rec["expires_at"] < time.time():
                return None
            return RefreshToken(token=refresh_token, client_id=rec["client_id"],
                                scopes=self._current(rec["scopes"]),
                                expires_at=rec["expires_at"], resource=rec["resource"], subject="owner")

    async def exchange_refresh_token(self, client: OAuthClientInformationFull,
                                     refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        h = _sha(refresh_token.token)
        keep = keeps_refresh_token(client)
        with self._lock:
            old = self._state["refresh"].pop(h, None)
            if old:
                self._state["access"].pop(old.get("access", ""), None)
                if not keep:
                    self._state["rotated"][h] = {"client_id": client.client_id,
                                                 "expires_at": old["expires_at"]}
            tok = self._issue(client.client_id, scopes or refresh_token.scopes,
                              refresh_token.token if keep else None)
        self._audit("token_refreshed", client_id=client.client_id)
        return tok

    async def load_access_token(self, token: str) -> AccessToken | None:
        with self._lock:
            rec = self._state["access"].get(_sha(token))
        if not rec or rec["expires_at"] < time.time():
            return None
        return AccessToken(token=token, client_id=rec["client_id"], scopes=self._current(rec["scopes"]),
                           expires_at=rec["expires_at"], resource=rec["resource"], subject="owner")

    def _current(self, scopes: list[str]) -> list[str]:
        """Drop scopes that are no longer offered, e.g. mail.send after
        SEND_ENABLED is switched off again."""
        return [s for s in scopes if s in self.scopes]

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        h = _sha(token.token)
        with self._lock:
            a = self._state["access"].pop(h, None)
            r = self._state["refresh"].pop(h, None)
            if a:
                self._state["refresh"].pop(a.get("refresh", ""), None)
            if r:
                self._state["access"].pop(r.get("access", ""), None)
            self._save()
        self._audit("token_revoked", client_id=token.client_id)

    # ---------------- sign-in page ----------------

    def _locked_out(self, source: str, now: float) -> float:
        """Seconds until this source may try again (0 when it may try now)."""
        if self._prune_failures(now):
            self._save_failures()
        own = self._failures.get(source, [])
        if len(own) >= LOCKOUT_FAILURES:
            return own[-LOCKOUT_FAILURES] + LOCKOUT_WINDOW - now
        if own:
            everyone = sorted(t for times in self._failures.values() for t in times)
            if len(everyone) >= LOCKOUT_GLOBAL_FAILURES:
                # Wait until the overall count drops below the ceiling, or
                # until this source's own failures expire, whichever is first.
                return min(everyone[-LOCKOUT_GLOBAL_FAILURES] + LOCKOUT_WINDOW,
                           own[-1] + LOCKOUT_WINDOW) - now
        return 0.0

    async def login(self, request: Request) -> Response:
        if request.method == "GET":
            req = request.query_params.get("req", "")
            with self._lock:
                pending = self._pending.get(req)
            if not pending or pending["expires_at"] < time.time():
                return _page("Sign-in request expired",
                             "<p>This sign-in request is unknown or has expired. "
                             "Start the connection again from your MCP client.</p>", 400)
            return _login_form(req, pending, self.send_available, self.send_note,
                               modify_available=self.modify_available,
                               modify_note=self.modify_note)

        form = await request.form()
        req = str(form.get("req", ""))
        action = str(form.get("action", ""))
        passphrase = str(form.get("passphrase", ""))
        allow_send = str(form.get("allow_send", "")) == "1"
        allow_modify = str(form.get("allow_modify", "")) == "1"
        source = client_source(request, self.trusted_proxies)
        now = time.time()
        with self._lock:
            pending = self._pending.get(req)
            if not pending or pending["expires_at"] < now:
                return _page("Sign-in request expired",
                             "<p>This sign-in request is unknown or has expired.</p>", 400)
            params: AuthorizationParams = pending["params"]

            if action == "deny":
                del self._pending[req]
                self._audit("sign_in_denied_by_owner", client_id=pending["client_id"])
                return RedirectResponse(construct_redirect_uri(
                    str(params.redirect_uri), error="access_denied", state=params.state), 303)

            wait = self._locked_out(source, now)
            if wait > 0:
                self._audit("sign_in_locked_out", client_id=pending["client_id"], source=source)
                return _page("Too many attempts",
                             f"<p>Sign-in is locked for about {int(wait // 60) + 1} minutes "
                             "after repeated wrong passphrases.</p>", 429)

        async with self._verify_lock:
            ok = await anyio.to_thread.run_sync(verify_passphrase, passphrase, self.password_hash)

        with self._lock:
            pending = self._pending.get(req)
            if not pending:
                return _page("Sign-in request expired", "<p>Start again from your MCP client.</p>", 400)
            if not ok:
                self._record_failure(source, time.time())
                pending["attempts"] += 1
                self._audit("sign_in_failed", client_id=pending["client_id"], source=source)
                if pending["attempts"] >= MAX_ATTEMPTS_PER_REQUEST:
                    del self._pending[req]
                    return _page("Sign-in failed",
                                 "<p>Too many wrong passphrases for this request. "
                                 "Start again from your MCP client.</p>", 403)
                return _login_form(req, pending, self.send_available, self.send_note,
                                   error="Wrong passphrase.", status=403, send_checked=allow_send,
                                   modify_available=self.modify_available,
                                   modify_note=self.modify_note, modify_checked=allow_modify)

            del self._pending[req]
            # mail.read is always granted (/mcp requires it); mail.send and
            # mail.modify only when enabled on the server AND ticked by the owner.
            granted = [SCOPE_READ]
            if self.send_available and allow_send:
                granted.append(SCOPE_SEND)
            if self.modify_available and allow_modify:
                granted.append(SCOPE_MODIFY)
            code = secrets.token_urlsafe(32)
            self._codes = {k: v for k, v in self._codes.items() if v.expires_at > time.time()}
            self._codes[code] = AuthorizationCode(
                code=code, scopes=granted, expires_at=time.time() + CODE_TTL,
                client_id=pending["client_id"], code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=self.resource_url, subject="owner",
            )
        self._audit("sign_in_ok", client_id=pending["client_id"], scopes=granted, source=source,
                    redirect_host=urlparse(str(params.redirect_uri)).netloc)
        return RedirectResponse(construct_redirect_uri(
            str(params.redirect_uri), code=code, state=params.state), 303)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

_SEC_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                               "frame-ancestors 'none'; base-uri 'none'",
}

_CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#5b6474;--bd:#d9dde4;--acc:#2456d6;--err:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--fg:#e8ebf0;--mut:#a3abb8;--bd:#343a45;--acc:#7aa2ff;--err:#ff8a80}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:440px;margin:8vh auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:24px}
h1{font-size:1.25rem;margin:0 0 12px}p,li{color:var(--mut)}dt{font-weight:600}dd{margin:0 0 10px;color:var(--mut);word-break:break-all}
input[type=password]{width:100%;box-sizing:border-box;padding:10px;border:1px solid var(--bd);border-radius:8px;background:var(--bg);color:var(--fg);font-size:1rem}
.row{display:flex;gap:8px;margin-top:16px}button{flex:1;padding:10px;border-radius:8px;border:1px solid var(--bd);font-size:1rem;cursor:pointer;background:var(--card);color:var(--fg)}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff}.err{color:var(--err);font-weight:600}
"""


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
           f"<meta name=viewport content='width=device-width,initial-scale=1'>"
           f"<title>{html.escape(title)}</title><style>{_CSS}</style></head>"
           f"<body><main><div class=card><h1>{html.escape(title)}</h1>{body}</div></main></body></html>")
    return HTMLResponse(doc, status_code=status, headers=_SEC_HEADERS)


def _login_form(req: str, pending: dict[str, Any], send_available: bool, send_note: str,
                error: str | None = None, status: int = 200,
                send_checked: bool = False, *, modify_available: bool = False,
                modify_note: str = "", modify_checked: bool = False) -> HTMLResponse:
    params: AuthorizationParams = pending["params"]
    dest = urlparse(str(params.redirect_uri))
    scopes = f"<li>{html.escape(SCOPE_LABELS[SCOPE_READ])}</li>"
    if send_available:
        asked = " (requested by the application)" if pending.get("send_requested") else ""
        note = f"<br><small>{html.escape(send_note)}</small>" if send_note else ""
        checked = " checked" if send_checked else ""
        scopes += (f"<li><label><input type=checkbox name=allow_send value=1{checked}> "
                   f"Also allow sending email from your address{html.escape(asked)}</label>{note}</li>")
    if modify_available:
        asked = " (requested by the application)" if pending.get("modify_requested") else ""
        note = f"<br><small>{html.escape(modify_note)}</small>" if modify_note else ""
        checked = " checked" if modify_checked else ""
        scopes += (f"<li><label><input type=checkbox name=allow_modify value=1{checked}> "
                   f"Also allow editing drafts and deleting mail{html.escape(asked)}</label>{note}</li>")
    err = f"<p class=err>{html.escape(error)}</p>" if error else ""
    # Everything, including the permission checkboxes, must sit inside the
    # <form>: a browser submits only the fields of the form itself.
    body = (
        "<form method=post action='login' autocomplete=off>"
        f"<p>An application is asking for access to your {html.escape(SERVICE_NAME)} through this server.</p>"
        "<dl>"
        f"<dt>Application (name supplied by the application)</dt><dd>{html.escape(pending['client_name'])}</dd>"
        f"<dt>Access is returned to</dt><dd>{html.escape(dest.scheme + '://' + dest.netloc)}</dd>"
        f"<dt>Permissions</dt><dd><ul>{scopes}</ul></dd>"
        "</dl>"
        "<p>Continue only if you started this connection yourself.</p>"
        f"{err}"
        f"<input type=hidden name=req value='{html.escape(req, quote=True)}'>"
        "<label for=pp>Owner passphrase</label>"
        "<input id=pp type=password name=passphrase autocomplete=current-password autofocus>"
        # Allow comes first so that pressing Enter in the passphrase field allows.
        "<div class=row><button class=primary type=submit name=action value=allow>Allow</button>"
        "<button type=submit name=action value=deny formnovalidate>Deny</button></div>"
        "</form>"
    )
    return _page(f"Sign in to {SERVICE_NAME} MCP", body, status)
