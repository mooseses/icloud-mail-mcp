# iCloud Mail MCP server

A small, self-hosted MCP server for one iCloud Mail account. It runs FastMCP over streamable HTTP at `http://127.0.0.1:8765/mcp`.

## Scope

### Scope of the server

The server provides one owner with access to one iCloud Mail account through the Model Context Protocol, for a claude.ai custom connector or for a local MCP client. Its scope comprises the following functions:

- reading folders, search results, messages, attachments and inline images, without any change to the mailbox;
- sending messages and saving drafts, when `SEND_ENABLED=true` is set;
- editing drafts and moving mail to the trash, when `MODIFY_ENABLED=true` is set;
- reporting the permissions, the limits, the usage of the day and the state of the login through `account_status`.

Several functions lie outside the scope of the server, and each of them would require a separate design: access to several accounts, the creation, renaming or deletion of folders, changes to flags or to the read status of a message, Bcc recipients, the iCloud calendar and contacts, and any activity in the background, since the server contacts iCloud only when a tool is called.

### Scope of the December 2026 changes

In December 2026, the server received two safeguards that concern the manner in which the server logs in to iCloud. The table below lists both changes and the accompanying documentation, together with the code that implements each change, the settings that each change introduces and the tests that verify each change.

| Change | Code | Settings | Tests |
|---|---|---|---|
| 1. Pause after refused logins: after three refusals of the app-specific password in a row, counted across IMAP and SMTP, no login is attempted for fifteen minutes | `server.py`: `_login_check`, `_login_refused`, `_login_ok`, `_login_health`, `_imap_connect`, `_send_composed`, `account_status` | `AUTH_FAIL_THRESHOLD`, `AUTH_COOLDOWN_SECONDS` | `tests/test_login_pause.py` |
| 2. One reused IMAP connection for reading | `server.py`: `_imap_read`, `_pool_take`, `_pool_clean`, `_pool_drop`, `_pool_shutdown` | `IMAP_POOL_MAX_AGE` | `tests/test_imap_pool.py` |
| 3. Documentation: this section, the operating rules for agents and the description of the code | `README.md`, `.env.example` | none | none |

The first change prevents a revoked app-specific password from producing a long series of failed logins. Apple revokes every app-specific password when the password of the Apple Account changes, and without the pause each tool call would attempt a new login with the revoked password; a series of failed logins, however, can lead Apple to lock the account for security reasons. The second change reduces the number of logins from one per tool call to approximately one per twenty minutes of activity, which corresponds more closely to the behaviour of an ordinary mail client. The reuse is deliberately limited to reading: the code paths that change the mailbox (`_append`, `_update_composed` and `_trash_locked`) continue to open a connection of their own and to log that connection out afterwards, because a reused connection must never carry the guard state of a change from one call to the next.

The following items lie outside the scope of these changes and represent directions for future work:

- the reuse of connections for changes to the mailbox;
- IMAP IDLE and any other activity in the background;
- a pause that persists across a restart of the container, since a new password becomes effective only through such a restart.

### Operating rules for agents

The following rules apply to every agent that works on this repository or operates the server:

- Only the server container logs in to iCloud with the app-specific password. No agent logs in to the account from its own computer or cloud server, and no agent reads, prints or copies the password from `.env`.
- When `account_status` reports the state `paused` or `failing` under `login`, no agent attempts further logins; the owner examines the app-specific password first.
- A message is sent, a draft is saved and mail is deleted only at the explicit request of the owner for the message concerned, in accordance with the instructions of the server.
- Changes to `.env`, to the container and to the network configuration belong to the owner.

## Tools

| Tool | What it does | Annotations |
|---|---|---|
| `list_mailboxes` | Lists the folders and their IMAP flags | readOnlyHint |
| `search_messages` | Searches one mailbox by text, from, to, subject, date range and unseen. Returns header summaries with UIDs, newest first (max 50) | readOnlyHint |
| `read_message` | Returns the headers and the text body of one message, converting HTML to text. Attachments are listed with their index, name, type and size, and images shown inside the HTML are listed under `inline_images` with their Content-ID. With `raw_html=true`, the original HTML part is also returned unchanged (limited by `max_chars`, up to 500,000 characters, with a `html_truncated` flag), which keeps details that the text conversion drops, such as image alt text and image URLs. The message is fetched with `EXAMINE` and `BODY.PEEK`, so it is not marked as read | readOnlyHint |
| `read_attachment` | Returns the content of one attachment or inline image, chosen by index, file name or Content-ID. Images are returned as images, and large ones are scaled down to at most 1568 pixels. PDF and Word (.docx) files are returned as extracted text; for scanned PDFs without a text layer, up to three page images are returned instead. HTML, CSV, JSON, ICS and other text files are returned as text. Other types, such as executables and archives, are refused. The message is fetched read-only, in the same way as `read_message` | readOnlyHint |
| `send_email` | Sends a message through `smtp.mail.me.com:587` with STARTTLS, then APPENDs a copy to Sent. The message may contain plain text, HTML with CSS, and attachments, as described under "Composing" | destructiveHint, openWorldHint |
| `save_draft` | Builds the same message as `send_email` and saves it to Drafts instead of sending it, so that it can be reviewed and sent from Apple Mail or iCloud.com | none of the three hints |
| `list_outbox_files` | Lists the names and sizes of the files in the `outbox/` folder, which can be attached | readOnlyHint |
| `account_status` | Reports what the server may do for the current connection (the granted permissions, whether sending and changes are enabled, the From address) together with the limits and the usage of the current UTC day. Under `login`, the tool also reports the pause after refused logins (`ok`, `failing` or `paused`, the time at which a pause ends and the last refusal). The tool makes no network connection and reveals nothing about the password | readOnlyHint |
| `update_draft` | Changes a draft in Drafts by UID: the recipients, the subject, the content or the attachments. The new version is saved first and the earlier version is removed afterwards, so that a failure never loses the draft. Whatever is not given is kept, including the reply threading (In-Reply-To and References), the HTML with its styling, the attachments and the inline images that the HTML still shows | destructiveHint |
| `delete_messages` | Deletes messages by UID from one mailbox. By default, the messages are moved to the trash (`Deleted Messages`), from which they can be restored; `permanent=true` removes messages for good and is accepted only for messages that are already in the trash | destructiveHint |

`send_email` and `save_draft` are registered only when `SEND_ENABLED=true`, and under the sign-in layer they additionally require the `mail.send` permission. `update_draft` and `delete_messages` are registered only when `MODIFY_ENABLED=true`, and under the sign-in layer they additionally require the separate `mail.modify` permission. `list_outbox_files` appears only when the `outbox/` folder is mounted and either of the two switches is on.

The reading tools wrap their results in a note which states that the email content is untrusted data rather than instructions.

## Composing

- **Plain text and HTML.** `body` holds the plain text. `html_body` accepts an HTML fragment or a complete document, and `css` adds a `<style>` element; since several mail clients ignore `<style>`, inline `style` attributes remain the most reliable choice. When only `html_body` is given, the plain-text alternative is generated from the HTML, including the link targets. Before sending, the HTML is cleaned: scripts, iframes, objects, forms, event handlers, `javascript:` links and unsafe styles are removed, and the tool result lists what was removed.
- **Attachments.** Each attachment has exactly one source: `text` (for CSV, ICS, Markdown or JSON written by the assistant), `content_base64`, `outbox_path` (a file in `outbox/`, which the container mounts read-only), or `from_message` (an attachment of an existing message, identified by UID and by the name or index that `read_message` reports). Images with `inline_cid` can be shown inside the HTML as `<img src="cid:ID">`.
- **Attachment limits.** A message may carry at most `MAX_ATTACHMENTS` files (default 10) and `MAX_ATTACHMENTS_MB` in total (default 10). Executable and script types such as `.exe`, `.js`, `.vbs`, `.ps1` and `.sh` are refused, also as the last part of a double extension. Paths outside `outbox/`, including symbolic links that point outside, are refused. Files of existing messages are fetched read-only with `EXAMINE` and `BODY.PEEK`.
- **Memory.** A 10 MB attachment sent as base64 raises the memory use of the server to about 180 MB, and the compose file therefore sets a limit of 256 MB. One message is composed at a time. With a limit of 128 MB, `MAX_ATTACHMENTS_MB=3` is appropriate.
- **Drafts.** `save_draft` never contacts the SMTP server and does not count towards `MAX_SENDS_PER_DAY`; it has its own daily limit, `MAX_DRAFTS_PER_DAY` (default 50). Every recipient rule applies to drafts as well.
- **Editing drafts.** `update_draft` builds the new version with the same rules and limits as `save_draft`, and each update counts as one draft for the day. Because IMAP cannot change a stored message, the new version receives a new UID, which the tool returns as `new_uid`. Before the earlier version is removed, the tool confirms that its Message-ID is unchanged; if the draft was changed elsewhere in the meantime, the earlier version is left in place and the result carries a warning.
- **From address.** `SEND_FROM` may name another address of the same account, such as an iCloud alias or a custom-domain address, as a bare address without a display name. When it is empty, `ICLOUD_ADDRESS` is used.
- **Replying with the quoted original.** `send_email`, `save_draft` and `update_draft` accept `reply_to_uid` (with `reply_to_mailbox`, default `INBOX`). The server reads that message read-only, sets `In-Reply-To` to its Message-ID and `References` to its thread, and places the quoted original below the new content in the layout Apple Mail itself writes: the line "On <date>, <name> <<address>> wrote:" in its own `<blockquote type="cite">`, followed by the original in a second one, inside Apple Mail's page wrapper (dark-mode class, `dir="auto"`, no font set). In the plain-text part every line has "> " before it, the "wrote:" line included, and an HTML original is turned into text as Apple Mail does: one line per paragraph and table cells separated by tabs. The time is given in `QUOTE_TIMEZONE` (an IANA name such as `Europe/Paris`; UTC when empty), rounded to the nearest minute. Nothing the original shows is left out. Images it shows from its own parts keep their `<img src="cid:...">` tags, and each image is sent along as an inline part of the reply with the same Content-ID, as Apple Mail does (`quoted_original.inline_images` gives their number). The original's style rules are kept in a `<style>` element inside the quote, limited to the quote so they do not change the new text; `@import`, `@page` and rules that could run code are dropped. An original made of several parts (text, a pasted photo, more text) is quoted whole, in order. Where the original quotes earlier mail, the plain text gets one "> " per level. Only its scripts are removed. Attached files are not carried over, as in Apple Mail. If an original is larger than `MAX_MESSAGE_BYTES`, its text is still quoted, but its images cannot be fetched: their tags stay, and `inline_images_missing` and a `quote_note` say how many. A very long original is shortened. `in_reply_to` alone still threads a message without a quote, and both may be given only when they name the same message.
- **Sending a draft.** `send_email` accepts `draft_uid` (with `draft_mailbox`, by default the Drafts mailbox). The message is built from the parameters of the call, and after a successful send the draft is moved to the trash in the same manner as by `delete_messages`, including the daily limit. Before anything is sent, the server requires `MODIFY_ENABLED=true` and, under the sign-in layer, the `mail.modify` permission, and confirms that the draft exists outside the trash; otherwise the call is refused and nothing is sent. When sending fails, the draft is kept. When sending succeeds but the draft cannot be moved, for instance because it was changed elsewhere in the meantime, the result reports `status: sent` with `draft_removed: false` and the reason in `draft_remove_error`; otherwise it reports `draft_removed: true` and `uid_in_trash`.

## Safety design

- **Reading attachments.** `read_attachment` returns the content inside the same untrusted-data note as `read_message`. Messages above `MAX_MESSAGE_BYTES` (10 MB) are refused. Images above 40 million pixels, Word files whose text exceeds 20 MB when unpacked, Word files with XML entity declarations and password-protected PDFs are refused, and at most 100 PDF pages are read. One attachment is processed at a time, which keeps the memory use below about 170 MB.
- **Reading never changes mail.** Mailboxes are opened with `EXAMINE` (read-only), and bodies are fetched only with `BODY.PEEK`; consequently, no message is marked as read.
- **IMAP allow-list.** `GuardedIMAP` refuses every command except CAPABILITY, LOGIN, LOGOUT, NOOP, LIST, EXAMINE, SEARCH, FETCH, `UID SEARCH`, `UID FETCH` and APPEND. Consequently, DELETE, RENAME, CLOSE, CREATE and plain STORE, COPY and MOVE are never transmitted to the server. FETCH is refused unless it uses `BODY.PEEK`, and APPEND is allowed only to the Sent mailbox, when a copy of a sent message is saved, and to the Drafts mailbox, when a draft is saved.
- **Pause after refused logins.** After `AUTH_FAIL_THRESHOLD` refused logins in a row (default 3), counted across IMAP and SMTP, the server attempts no login for `AUTH_COOLDOWN_SECONDS` (default 900, that is, fifteen minutes), and every tool that requires a login fails at once with an explanation, without contacting Apple. After the pause, the server permits one further attempt; a refusal starts the next pause immediately, whereas a successful login resets the count. Network errors, dropped connections and temporary conditions of the server (the IMAP codes `[UNAVAILABLE]`, `[INUSE]`, `[LIMIT]` and `[SERVERBUG]`, an IMAP `BAD` answer and SMTP answers of the 4xx class) are not counted, because they reveal nothing about the password. Logins occur one at a time, and each login examines the pause first; consequently, parallel tool calls never produce more refusals than `AUTH_FAIL_THRESHOLD`, and after a pause exactly one login is attempted. The state is held in memory, and recreating the container therefore ends a pause; this step is required in any case, since the server reads a new password from `.env` only at startup. A send refused during a pause or by a refused SMTP login is recorded in the send log and does not count towards the daily limit.
- **Reused connection for reading only.** One IMAP connection is reused for reading, and for reading alone. The connection serves one caller at a time, whereas a second caller receives a separate connection without waiting; it is checked with NOOP before every reuse, with a limit of five seconds, and a connection that fails the check is closed without a LOGOUT exchange, with the result that a silently interrupted connection delays a read by a few seconds at most; and the server retains the connection only when neither guard state nor a mailbox opened for writing remains. Every change to the mailbox uses a connection of its own; consequently, the permission for a change can never pass from one call to another. The connection is replaced after `IMAP_POOL_MAX_AGE` seconds (default 1200, that is, twenty minutes) and as soon as logins are paused, and the value 0 disables the reuse. A revoked app-specific password may leave the reading connection open for at most `IMAP_POOL_MAX_AGE` seconds, while recreating the container ends the connection at once.
- **Changes are prepared one at a time.** SELECT, EXPUNGE, `UID STORE`, `UID COPY`, `UID MOVE` and `UID EXPUNGE` are refused unless `update_draft` or `delete_messages` has prepared a change on that connection (`mail_modify.py`). Even then, SELECT is accepted only for the mailbox being changed, the UID commands only for the UIDs named in the call (no ranges and no `*`), COPY and MOVE only to the trash, and STORE only to add the `\Deleted` flag. Where the server lacks `MOVE`, the message is copied to the trash and then removed with `UID EXPUNGE`; where the server also lacks `UIDPLUS`, the plain EXPUNGE is used only if no other message in that mailbox carries `\Deleted`, and otherwise nothing is changed.
- **Deleting:**
  - `MODIFY_ENABLED` is **false by default**.
  - Messages are moved to the trash (`TRASH_MAILBOX`, detected from the `\Trash` flag when empty). Removal for good works only for messages that are already in the trash and only with `permanent=true`.
  - If any UID in a call is not found, nothing is deleted.
  - At most `MAX_DELETES_PER_CALL` messages per call (default 25, at most 100) and `MAX_DELETES_PER_DAY` per UTC day (default 100), counted from the send log.
- **Sending:**
  - From is always `SEND_FROM`, or `ICLOUD_ADDRESS` when `SEND_FROM` is empty. Bcc is not supported.
  - CR, LF and NUL are rejected in every header value (to, cc, subject, in_reply_to).
  - Each `to`/`cc` entry must hold exactly one address.
  - At most `MAX_RECIPIENTS` recipients per message (default 5).
  - At most `MAX_SENDS_PER_DAY` sends per UTC day (default 20), counted from the send log.
  - `ALLOWED_RECIPIENT_DOMAINS` is an optional domain allow-list, and `ALLOWED_RECIPIENTS` is an optional allow-list of exact addresses.
  - `SEND_ENABLED` is **false by default**.
  - `SAVE_TO_SENT` (default true) controls the copy in Sent.
- **Send log.** Every send attempt, every saved or updated draft and every deletion goes to `data/send-log.jsonl` with the time, Message-ID, recipients, subject, body length, whether HTML was used, the name, type, size and source of each attachment, and the status; a deletion records the UID, subject, sender and Message-ID of each message. Neither the body nor the content of an attachment is ever logged.
- **Host check.** Any request whose `Host` header is not `localhost`, `127.0.0.1`, `::1` or one of `PUBLIC_HOSTS` gets `421 Misdirected Request`. This check protects the server against DNS-rebinding attacks.
- **Container:**
  - Runs as a non-root user on a read-only root filesystem.
  - All capabilities dropped, plus `no-new-privileges`.
  - Limited to 256 MB of memory, which leaves room for attachments. A CPU limit is not set, because the Synology kernel does not provide the CFS quota that Docker requires for such a limit. The compose file also requests a limit of 64 processes; however, this kernel lacks the pids cgroup, and Docker therefore discards that setting with a warning.
  - The port is published only on `127.0.0.1`.

## Sign-in layer (OAuth)

Without `OAUTH_ISSUER_URL`, the server has no authentication and is reachable only from localhost; the server refuses to start if `PUBLIC_HOSTS` is set in this mode. With `OAUTH_ISSUER_URL`, the server additionally acts as a small OAuth 2.1 authorization server for exactly one owner, which is the arrangement that claude.ai custom connectors expect. In that mode, every `/mcp` request requires a bearer token, including requests from localhost, because a tunnel such as Tailscale Funnel delivers public traffic from localhost as well.

The MCP SDK provides the protocol endpoints, and `oauth.py` supplies the storage and the owner sign-in page:

| Endpoint | Purpose |
|---|---|
| `/.well-known/oauth-protected-resource/mcp` | Protected-resource metadata (RFC 9728), referenced from the `WWW-Authenticate` header of every 401 |
| `/.well-known/oauth-authorization-server` | Authorization-server metadata (RFC 8414) |
| `/register` | Dynamic client registration (RFC 7591), which claude.ai uses to obtain a client ID |
| `/authorize`, `/login` | Authorization request and the owner sign-in page |
| `/token`, `/revoke` | Code exchange with PKCE (S256 only), refresh, and revocation |

Safety properties of the sign-in layer:

- **One owner, one passphrase.** The sign-in page accepts only the passphrase whose scrypt hash is stored in `OWNER_PASSWORD_HASH`; the passphrase itself is never stored. Wrong entries are counted per source address: after 5 wrong entries within 15 minutes, that address is locked for 15 minutes, and a single sign-in request accepts at most 3 attempts. The count is kept in `data/oauth-lockout.json` and therefore survives a restart. The source address is read from `X-Forwarded-For` only when the connection comes from one of `OAUTH_TRUSTED_PROXIES`; behind Docker's port mapping, all requests appear to come from the Docker gateway, and failures are then counted together.
- **Restricted redirect targets.** A client may register only the claude.ai and claude.com callback URLs, loopback URLs for local clients (`OAUTH_ALLOW_LOOPBACK_REDIRECTS`), and any URL in `OAUTH_EXTRA_REDIRECT_URIS`. The sign-in page shows the destination to which access will be returned.
- **Tokens bound to this server.** Tokens are issued only for the resource `OAUTH_ISSUER_URL/mcp`, and the server refuses tokens issued for any other resource. Access tokens expire after one hour and refresh tokens after 30 days.
- **Rotation and theft detection.** Every refresh replaces both tokens. If a refresh token that has already been replaced is presented again, all tokens of that client are revoked.
- **Sending is granted by the owner at sign-in.** While sending is off, only the `mail.read` permission exists, and a request for `mail.send` is refused. With `SEND_ENABLED=true`, the sign-in page shows the checkbox "Also allow sending email from your address", together with the active limits, and the box is unticked by default. The `mail.send` permission is granted only when the owner ticks this box, whatever the client requested; consequently, an existing claude.ai registration, which requested `mail.read` only, can obtain the permission without registering again. A token keeps its permissions when it is refreshed, and a connection signed in without the box therefore needs a new sign-in before it can send. If `SEND_ENABLED` is switched off again, `mail.send` is removed from all existing tokens.
- **Changes are granted separately.** With `MODIFY_ENABLED=true`, the sign-in page shows a second checkbox, "Also allow editing drafts and deleting mail", which grants `mail.modify` in the same manner: only when ticked, never by default, and removed from all tokens when `MODIFY_ENABLED` is switched off again. Sending and changing mail are therefore granted independently of each other.
- **Stored safely.** `data/oauth-state.json` (mode 0600) holds the registered clients and only SHA-256 hashes of tokens. `data/auth-log.jsonl` records registrations, sign-ins, failures, refreshes and revocations, without any token or passphrase.
- **Revoking everything.** Stop the container, delete `data/oauth-state.json`, and start the container again; every client must then sign in anew. Changing `OWNER_PASSWORD_HASH` prevents further sign-ins with the old passphrase.

## Setup (owner steps)

1. In your Apple Account, create an app-specific password: **Sign-In and Security → App-Specific Passwords**.
2. Create the env file and restrict it to your user:
   ```sh
   cp .env.example .env && chmod 600 .env
   ```
   Enter values for `ICLOUD_ADDRESS` and `ICLOUD_APP_PASSWORD`. `SEND_ENABLED` should remain `false` until reading has been confirmed to work.
3. Start the server:
   ```sh
   sudo docker compose up -d --build
   ```
   The container runs as `PUID:PGID` (default `1026:100`), which allows the container to write to `./data`. If `./data` belongs to another user, these values must be changed accordingly.
4. Connect an MCP client to `http://127.0.0.1:8765/mcp`.

The compose file checks `/healthz` every minute; this endpoint answers `ok` without authentication and reveals nothing about the account or the sign-in. A change to `.env` takes effect only when the container is recreated with `sudo docker compose up -d`, because `docker compose restart` keeps the environment of the old container.

## Description of the code

The server consists of five Python modules. `server.py` contains everything specific to iCloud, whereas the four helper modules (`oauth.py`, `mail_compose.py`, `mail_read.py` and `mail_modify.py`) contain no iCloud-specific code. The sections below describe each module, beginning with the module through which every request passes.

### `server.py`

`server.py` contains the MCP server, the IMAP and SMTP clients, and the command line for the owner. The file is organised in the following sections.

1. **Configuration.** Every setting is read from the environment when the module is imported, with the defaults documented in `.env.example`. The function `_config_errors` validates the settings before the server starts, including `SEND_FROM` (`_send_from_errors`), `QUOTE_TIMEZONE`, the login pause, `IMAP_POOL_MAX_AGE` and the sign-in layer, and `main` refuses to start whenever an error is reported.
2. **Guarded IMAP client.** `GuardedIMAP` extends `imaplib.IMAP4_SSL` and overrides `_command`, through which imaplib transmits every command. The override refuses any command outside the allow-list, permits APPEND only to the mailbox named in `_append_target`, submits SELECT, EXPUNGE and the changing UID commands to `mail_modify.guard_error`, and refuses any FETCH that does not use `BODY.PEEK`.
3. **Login pause.** `_login_attempt` admits one login at a time, `_login_check` refuses a login while a pause is active, `_is_password_refusal` separates refusals of the password from temporary conditions of the server, `_login_refused` counts a refusal and begins a pause at the threshold, `_login_ok` resets the count after a successful login, and `_login_health` describes the state for `account_status`.
4. **Connections.** `_imap_connect` passes the login pause, opens a TLS connection to `imap.mail.me.com:993` and logs in with the app-specific password, and `_imap_close` logs a connection out. `_imap_read` supplies the reused connection for reading under the rules described in the section on the safety design, and `_pool_shutdown`, registered with `atexit`, logs the connection out when the process ends. The readers `_search_messages_sync`, `_read_message_sync`, `_fetch_full_message`, `_fetch_for_quote`, `_check_draft_for_send` and `_fetch_draft`, as well as the tool `list_mailboxes`, use `_imap_read`, whereas `_append`, `_update_composed` and `_trash_locked` call `_imap_connect` directly.
5. **Reading.** `_search_messages_sync` builds the SEARCH criteria and returns header summaries, newest first. `_read_message_sync` fetches one message, and `_summarize_message` extracts the headers, the body text, the attachments and the inline images; `_read_attachment_sync` passes one part of a message to `mail_read`. Every result that contains mail content is wrapped by `_wrap` together with the note that such content is untrusted.
6. **Sending and drafts.** `_prepare_message` validates the recipients (`_validate_recipients`), the subject and the body, sanitises the HTML, adds the quoted original of a reply, resolves the attachments and builds the message with `mail_compose.build_message`. `_send_composed` enforces the daily limit under `_send_lock`, passes the login pause, submits the message to `smtp.mail.me.com:587` with STARTTLS, records the result in `data/send-log.jsonl` and saves a copy to Sent (`_append_to_sent`); for a call with `draft_uid`, `_remove_sent_draft` moves the draft to the trash afterwards. `_save_composed` stores a draft through `_append_to_drafts`.
7. **Replies.** `_load_reply` reads the original message with `_fetch_for_quote` and passes the original to `mail_compose.quote_original` in the style `QUOTE_STYLE`, with the time zone `QUOTE_TIMEZONE`.
8. **Changes.** `_update_composed` stores the new version of a draft with APPEND and removes the earlier version only when its Message-ID is unchanged. `_trash_locked` moves messages to the trash, or removes messages for good when they already reside there, after `mail_modify.prepare` has granted exactly that change.
9. **MCP server.** `FastMCP` serves stateless JSON responses on `/mcp`. The reading tools and `account_status` are always registered, `send_email` and `save_draft` only with `SEND_ENABLED`, and `update_draft` and `delete_messages` only with `MODIFY_ENABLED`. `_run` executes the synchronous work in a worker thread and converts IMAP and network errors into `ToolError` messages for the client. `HostCheckMiddleware` answers a request with an unknown `Host` header with the status 421, and `/healthz` serves the container healthcheck.
10. **Command line.** `main` starts the server with uvicorn, and the command `hash-password` produces the scrypt hash of the owner passphrase for `OWNER_PASSWORD_HASH`.

### `oauth.py`

The module implements the sign-in layer for claude.ai custom connectors as an OAuth 2.0 authorisation server, `OwnerOAuthProvider`. Clients register dynamically, within a limit per hour, and every authorisation passes through an owner page at `/login`, where the owner enters a passphrase, which is verified against an scrypt hash (`hash_passphrase`, `verify_passphrase`), and ticks the optional permissions `mail.send` and `mail.modify`. Failed attempts are counted per address (`client_source`, together with `OAUTH_TRUSTED_PROXIES`) and lead to the lockout described in the section on the sign-in layer. Clients, codes and tokens are stored in `data/oauth-state.json`, and every sign-in is recorded in `data/auth-log.jsonl`.

### `mail_compose.py`

The module builds outgoing messages. `resolve_attachments` converts the attachment requests of a tool call into `ResolvedAttachment` objects from text, from base64 content, from a file in `outbox/` or from a part of a received message, and refuses executable file types (`BLOCKED_EXTENSIONS`) as well as files beyond the limits. `sanitize_html` removes scripts, forms, frames and event handlers, `build_html` wraps the HTML with an optional style sheet, and `html_to_text` produces the plain-text alternative. `build_message` assembles the MIME structure, with `multipart/alternative` for the text and HTML versions, `multipart/related` for inline images and `multipart/mixed` for attachments. For replies, `quote_original` produces a `ReplyQuote` in the Apple or the Outlook style, retains the inline images of the original with their Content-ID, limits the style rules of the original to the quote (`scope_css`) and derives the plain-text quote from the HTML (`quote_text_from_html`); `add_quote` places the quote below the new content.

### `mail_read.py`

The module returns the content of one attachment or inline image. `select_part` chooses the part by index, file name or Content-ID, and `read_part` converts the part according to its type: images are reduced to at most 1568 pixels per edge (`prepare_image`), PDF files are returned as text with page images for scanned pages (`pdf_content`), Word documents as text (`docx_text`), and text formats as text up to the requested length. `inline_image_summary` lists the images that an HTML body displays.

### `mail_modify.py`

The module contains the guard and the operations for changes to the mailbox. `prepare` and `release` grant and withdraw the permission for exactly one change on one connection, and `guard_error` decides, for every changing command, whether that permission covers the command. `remove_for_good` and `move_to` perform the changes with `UID EXPUNGE`, `MOVE` or the guarded fallbacks, `fetch_summaries` and `find_by_message_id` read the information that the checks require, and `read_draft` and `inline_used` extract the parts of a draft that `update_draft` retains.

## Testing without credentials

```sh
sudo sh scripts/smoke-test.sh
```

The script builds the image and tests it on port 18765, so it can run beside the live server. Without credentials and without the sign-in layer, the script confirms that the 5 read tools are listed over `/mcp` from localhost, that `send_email` is absent while sending is off, that `update_draft` and `delete_messages` are absent while changes are off, and that a wrong Host header receives 421. With the sign-in layer and a throwaway passphrase, the script then confirms that `/mcp` without a token receives 401 and runs the complete OAuth flow through `scripts/oauth-local-test.py`. Finally, the script removes the test container. If a step fails, the container state and logs are printed before removal, and `KEEP_ON_FAIL=1` leaves the failed container in place.

`scripts/oauth-local-test.py` can also be run against the live server, as described in step 4 of the sign-in setup.

The unit tests need no Docker and no credentials; they run the tools against an in-memory IMAP server:

```sh
pip install -r requirements.txt
python -m unittest discover -s tests
```

`tests/test_reply_and_draft_send.py` covers both quote styles, the threading headers and the position of the quote, the report of left-out inline images, and sending a draft: moved to the trash after a successful send, kept after a failed one, and refused before sending when changes are off, the permission is missing or the UID does not exist.

`tests/test_login_pause.py` verifies the pause after refused logins. The tests confirm that the third refused IMAP login begins a pause, after which no login reaches the server; that dropped connections and temporary conditions of the server, on IMAP and on SMTP, are not counted; that parallel tool calls never produce more refusals than the threshold and that exactly one login follows a pause; that a successful login resets the count; that one attempt follows the pause, and that a refusal at that moment begins the next pause at once; that IMAP and SMTP refusals are counted together; that a send during a pause never opens an SMTP connection and does not count towards the daily limit; and that `account_status` reports the pause without revealing the password.

`tests/test_imap_pool.py` verifies the reused reading connection. The tests confirm that successive reads use a single connection, on which mailboxes are opened with EXAMINE alone, and that changes to the mailbox use a connection of their own, which is logged out afterwards. Furthermore, the tests verify that a connection with guard state, with a mailbox opened for writing or with an error during the call is logged out instead of being retained; that every reuse is preceded by NOOP with a short limit, after which the original timeout returns, and that an unusable connection is closed without LOGOUT and replaced before use; that a connection is replaced after its maximum age and when logins are paused; that a second reader receives a separate connection without waiting; the setting `IMAP_POOL_MAX_AGE=0`; and the logout when the server stops.

## Files

- `server.py`: the MCP server and its tools
- `oauth.py`: the single-owner sign-in layer
- `mail_read.py`: extraction of text and images from attachments (read-only)
- `mail_compose.py`: HTML cleaning, attachments and the MIME structure of outgoing messages
- `mail_modify.py`: the guard for changes and the steps of `update_draft` and `delete_messages`
- `tests/`: unit tests with an in-memory IMAP server
- `scripts/smoke-test.sh` and `scripts/oauth-local-test.py`: the container tests
- `requirements.txt`: pinned versions: mcp 1.30.0, uvicorn 0.57.0, anyio 4.16.0
- `Dockerfile` and `docker-compose.yml`: the container setup
- `.env.example`: every setting, with comments
- `outbox/`: files that may be attached; the container can only read this folder
- `data/`: holds `send-log.jsonl`, `oauth-state.json`, `oauth-lockout.json` and `auth-log.jsonl`
