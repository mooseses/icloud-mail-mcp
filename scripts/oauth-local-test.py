#!/usr/bin/env python3
"""Run the full MCP OAuth flow against the local server and check the results.

Steps: unauthenticated /mcp -> 401 with resource_metadata; protected-resource
and authorization-server metadata; dynamic client registration with a
loopback redirect; /authorize; owner sign-in on /login; code exchange with
PKCE; tools/list with the token; a wrong token -> 401; refresh-token rotation
and reuse detection; revocation.

Standard library only (works with Python 3.8). Talks to --base (default
http://127.0.0.1:8765) even when the issuer is a public https URL, so it can
run before any public exposure exists. The passphrase is read with getpass,
or from stdin with --passphrase-stdin (for scripted tests).

Options:
  --search                  also run search_messages(limit=1); print only the counts
  --allow-send              tick "Also allow sending" on the sign-in page and check
                            that the token carries mail.send (needs SEND_ENABLED=true)
  --send-to ADDRESS         with --allow-send: send ONE plain-text test message to
                            ADDRESS through send_email (use your own address)
  --check-wrong-passphrase  also check that a wrong passphrase is refused; this counts
                            towards the sign-in lockout (5 failures in 15 minutes)
  --print-token             print a fresh access token at the end and do not revoke it
                            (masked on stdout; the full token goes to stderr)

Without --allow-send, and when the server offers send_email, the script checks
that a read-only token is refused by send_email before anything is sent.
"""
import base64
import getpass
import hashlib
import html.parser
import http.client
import json
import secrets
import sys
import urllib.parse

BASE = "http://127.0.0.1:8765"
REDIRECT = "http://127.0.0.1:53682/callback"
results = []


def check(cond, label, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + label + (("  [" + detail + "]") if detail and not cond else ""))
    return cond


class _FormFields(html.parser.HTMLParser):
    """Collect the fields a browser would submit: only those inside <form>."""

    def __init__(self):
        html.parser.HTMLParser.__init__(self)
        self.in_form = 0
        self.fields = {}       # name -> (type, value, checked)
        self.outside = set()   # named inputs that are NOT inside the form

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.in_form += 1
        elif tag == "input" and a.get("name"):
            if self.in_form:
                self.fields[a["name"]] = (a.get("type", "text"), a.get("value") or "", "checked" in a)
            else:
                self.outside.add(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self.in_form:
            self.in_form -= 1


def browser_submit(page, passphrase, tick_send, action="allow"):
    """Build the POST body exactly as a browser would from the sign-in page."""
    p = _FormFields()
    p.feed(page.decode("utf-8", "replace"))
    body = {"action": action}
    for name, (typ, value, checked) in p.fields.items():
        if typ == "password":
            body[name] = passphrase
        elif typ == "checkbox":
            if checked or (tick_send and name == "allow_send"):
                body[name] = value or "on"
        else:
            body[name] = value
    return body, p


def request(method, path, body=None, headers=None, form=False):
    u = urllib.parse.urlsplit(BASE)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=30)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw


def mcp_call(token, method, params=None, rid=1):
    hdrs = {"Accept": "application/json, text/event-stream"}
    if token:
        hdrs["Authorization"] = "Bearer " + token
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return request("POST", "/mcp", msg, hdrs)


def path_of(url):
    p = urllib.parse.urlsplit(url)
    return p.path + (("?" + p.query) if p.query else "")


def main():
    global BASE
    args = sys.argv[1:]
    if "--base" in args:
        BASE = args[args.index("--base") + 1].rstrip("/")
    if "--passphrase-stdin" in args:
        passphrase = sys.stdin.readline().rstrip("\n")
    else:
        passphrase = None

    print("== 1. unauthenticated request")
    st, h, _ = mcp_call(None, "tools/list")
    www = h.get("www-authenticate", "")
    check(st == 401, "POST /mcp without token -> 401", "got %s" % st)
    check("resource_metadata=" in www, "WWW-Authenticate names resource_metadata", www)
    st, h, _ = mcp_call("imcp_at_not-a-real-token", "tools/list")
    check(st == 401, "POST /mcp with a made-up token -> 401", "got %s" % st)

    print("== 2. metadata")
    st, _, raw = request("GET", "/.well-known/oauth-protected-resource/mcp")
    prm = json.loads(raw) if st == 200 else {}
    check(st == 200 and prm.get("authorization_servers"), "protected-resource metadata", raw[:200].decode(errors="replace"))
    resource = prm.get("resource", "")
    print("     resource:", resource, "| authorization server:", (prm.get("authorization_servers") or ["?"])[0])
    st, _, raw = request("GET", "/.well-known/oauth-authorization-server")
    asm = json.loads(raw) if st == 200 else {}
    check(st == 200 and asm.get("registration_endpoint") and "S256" in asm.get("code_challenge_methods_supported", []),
          "authorization-server metadata with registration and S256", raw[:200].decode(errors="replace"))
    scope = " ".join(prm.get("scopes_supported") or ["mail.read"])

    print("== 3. dynamic client registration")
    st, _, raw = request("POST", "/register", {"redirect_uris": ["https://evil.example/cb"], "client_name": "bad"})
    check(st == 400, "registration with a non-allowed redirect URI is refused", "got %s %s" % (st, raw[:120]))
    st, _, raw = request("POST", "/register", {
        "redirect_uris": [REDIRECT], "client_name": "oauth-local-test",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
        "token_endpoint_auth_method": "none"})
    reg = json.loads(raw) if st in (200, 201) else {}
    if not check(reg.get("client_id"), "registered a test client", "got %s %s" % (st, raw[:200])):
        return finish()
    client_id = reg["client_id"]

    print("== 4. authorize and sign in")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(16)
    q = urllib.parse.urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
                                "code_challenge": challenge, "code_challenge_method": "S256",
                                "state": state, "scope": scope, "resource": resource})
    st, h, raw = request("GET", "/authorize?" + q)
    loc = h.get("location", "")
    if not check(st in (302, 303, 307) and "/login?req=" in loc, "/authorize redirects to the sign-in page",
                 "got %s %s" % (st, raw[:200])):
        return finish()
    req = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)["req"][0]
    st, _, page = request("GET", "/login?req=" + urllib.parse.quote(req))
    check(st == 200 and b"Owner passphrase" in page, "sign-in page renders")

    allow_send = "--allow-send" in args or "--send-to" in args
    fields = browser_submit(page, "", False)[1]
    if allow_send:
        check(b'name=allow_send' in page, "sign-in page offers 'Also allow sending' (SEND_ENABLED=true)")
    if b'name=allow_send' in page:
        # A checkbox outside <form> is never submitted by a browser.
        check("allow_send" in fields.fields and "allow_send" not in fields.outside,
              "the 'Also allow sending' checkbox is inside the sign-in form")
    if "--check-wrong-passphrase" in args:
        body, _ = browser_submit(page, "definitely wrong", allow_send)
        st, _, page = request("POST", "/login", body, form=True)
        check(st == 403 and b"Wrong passphrase" in page, "a wrong passphrase is refused", "got %s" % st)
        if allow_send:
            p2 = browser_submit(page, "", False)[1]
            check(p2.fields.get("allow_send", (0, 0, False))[2], "the ticked box stays ticked after a wrong passphrase")

    if passphrase is None:
        passphrase = getpass.getpass("Owner passphrase (the one you hashed into OWNER_PASSWORD_HASH): ")
    form, _ = browser_submit(page, passphrase, allow_send)  # exactly what a browser sends
    st, h, _ = request("POST", "/login", form, form=True)
    loc = h.get("location", "")
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
    if not check(st == 303 and loc.startswith(REDIRECT) and qs.get("code"), "correct passphrase -> code sent to redirect URI",
                 "got %s %s" % (st, loc[:120])):
        return finish()
    check(qs.get("state", [""])[0] == state, "state is returned unchanged")
    code = qs["code"][0]

    print("== 5. token exchange (PKCE)")
    st, _, raw = request("POST", "/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                            "client_id": client_id, "code_verifier": "wrong-" + verifier,
                                            "resource": resource}, form=True)
    check(st == 400, "wrong code_verifier is refused", "got %s" % st)
    # The SDK keeps the code after a failed verifier check, so the real exchange still works once.
    st, _, raw = request("POST", "/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                            "client_id": client_id, "code_verifier": verifier,
                                            "resource": resource}, form=True)
    tok = json.loads(raw) if st == 200 else {}
    if not check(tok.get("access_token") and tok.get("refresh_token"), "access and refresh token issued",
                 "got %s %s" % (st, raw[:200])):
        return finish()
    print("     scope:", tok.get("scope"), "| expires_in:", tok.get("expires_in"))
    granted = (tok.get("scope") or "").split()
    if allow_send:
        check("mail.send" in granted, "token carries mail.send after ticking the box", tok.get("scope") or "")
    else:
        check("mail.send" not in granted, "token has no mail.send without ticking the box", tok.get("scope") or "")
    st, _, raw = request("POST", "/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                            "client_id": client_id, "code_verifier": verifier}, form=True)
    check(st == 400, "the authorization code cannot be used twice", "got %s" % st)

    print("== 6. using the token")
    at = tok["access_token"]
    st, _, raw = mcp_call(at, "tools/list")
    names = []
    if st == 200:
        names = [t["name"] for t in json.loads(raw)["result"]["tools"]]
    check(st == 200, "tools/list with the token -> 200", "got %s %s" % (st, raw[:200]))
    print("     tools:", ", ".join(names))
    check(set(names) >= {"list_mailboxes", "search_messages", "read_message"}, "read tools are listed")
    if "--search" in args:
        st, _, raw = mcp_call(at, "tools/call", {"name": "search_messages", "arguments": {"limit": 1}}, 2)
        ok = st == 200 and not json.loads(raw)["result"].get("isError")
        detail = ""
        if ok:
            res = json.loads(raw)["result"]
            data = res.get("structuredContent") or json.loads(res["content"][0]["text"])
            d = data.get("untrusted_email_data", data)
            print("     INBOX total %s, returned %s message(s) (content not printed)" % (d.get("mailbox_total"), d.get("returned")))
        else:
            detail = raw[:300].decode(errors="replace")
        check(ok, "search_messages(limit=1) with the token works", detail)
    if "send_email" in names and not allow_send:
        # Refused by the permission check before any address is examined or any mail is sent.
        st, _, raw = mcp_call(at, "tools/call", {"name": "send_email", "arguments": {
            "to": ["nobody@example.invalid"], "subject": "must not be sent", "body": "must not be sent"}}, 3)
        res = json.loads(raw).get("result", {}) if st == 200 else {}
        text = json.dumps(res)
        check(res.get("isError") and "not granted permission to send" in text,
              "send_email is refused for a read-only token", text[:200])
    if "--send-to" in args:
        to = args[args.index("--send-to") + 1]
        if check("send_email" in names, "send_email is offered (SEND_ENABLED=true)"):
            st, _, raw = mcp_call(at, "tools/call", {"name": "send_email", "arguments": {
                "to": [to], "subject": "iCloud Mail MCP send test",
                "body": "This is a test message sent by scripts/oauth-local-test.py through the "
                        "iCloud Mail MCP server. No reply is needed."}}, 4)
            res = json.loads(raw).get("result", {}) if st == 200 else {}
            data = res.get("structuredContent") or {}
            if not data and res.get("content") and not res.get("isError"):
                data = json.loads(res["content"][0]["text"])
            if check(st == 200 and not res.get("isError") and data.get("status") == "sent",
                     "send_email to %s -> sent" % to, raw[:300].decode(errors="replace")):
                print("     message_id %s | saved_to %r | sends today %s of %s" % (
                    data.get("message_id"), data.get("saved_to"), data.get("sends_today"),
                    data.get("max_sends_per_day")))
                check(data.get("saved_to"), "a copy was saved to Sent", data.get("save_error", ""))

    print("== 7. refresh-token rotation")
    rt = tok["refresh_token"]
    st, _, raw = request("POST", "/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": client_id}, form=True)
    tok2 = json.loads(raw) if st == 200 else {}
    check(tok2.get("access_token") and tok2.get("refresh_token") != rt, "refresh gives a new token pair", "got %s" % st)
    check(tok2.get("scope") == tok.get("scope"), "refresh keeps the granted scope", "%s vs %s" % (tok2.get("scope"), tok.get("scope")))
    st, _, _ = mcp_call(at, "tools/list")
    check(st == 401, "the old access token stops working after refresh", "got %s" % st)
    st, _, _ = mcp_call(tok2.get("access_token", "x"), "tools/list")
    check(st == 200, "the new access token works", "got %s" % st)
    st, _, _ = request("POST", "/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": client_id}, form=True)
    check(st == 400, "reusing the old refresh token is refused", "got %s" % st)
    st, _, _ = mcp_call(tok2.get("access_token", "x"), "tools/list")
    check(st == 401, "refresh-token reuse revokes the client's tokens", "got %s" % st)

    if "--print-token" in args:
        print("== 8. fresh token for manual use (valid for %s s)" % tok.get("expires_in"))
        # Step 7 revoked every token of this client, so sign in once more.
        st, h, _ = request("GET", "/authorize?" + q.replace(urllib.parse.quote(state), "s2"))
        req = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("location", "")).query).get("req", [""])[0]
        st, h, _ = request("POST", "/login", {"req": req, "action": "allow", "passphrase": passphrase}, form=True)
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(h.get("location", "")).query).get("code", [""])[0]
        st, _, raw = request("POST", "/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                                "client_id": client_id, "code_verifier": verifier}, form=True)
        t3 = json.loads(raw) if st == 200 else {}
        if check(t3.get("access_token"), "fresh token issued"):
            at3 = t3["access_token"]
            # Mask the token on stdout (logs, CI output); the real value goes to
            # stderr only, e.g. 2>token.txt to capture it.
            print("ACCESS_TOKEN=%s...%s (full token written to stderr)" % (at3[:8], at3[-4:]))
            print("ACCESS_TOKEN=" + at3, file=sys.stderr)
    return finish()


def finish():
    passed, total = sum(results), len(results)
    print("== %d/%d checks passed" % (passed, total))
    print("ALL PASS" if passed == total else "SOME CHECKS FAILED")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
