# iCloud Mail MCP server

A small, self-hosted MCP server for one iCloud Mail account. The server logs in to iCloud over IMAP and SMTP with an app-specific password and serves FastMCP over streamable HTTP at `http://127.0.0.1:8765/mcp`, either for a local MCP client or, through its optional sign-in layer, for a claude.ai custom connector.

## Tools

| Tool | Purpose |
|---|---|
| `list_mailboxes` | Lists the folders and their IMAP flags. |
| `search_messages` | Searches one mailbox by text, sender, recipient, subject, date range and unread state, and returns up to 50 header summaries, newest first. |
| `read_message` | Provides the headers and the text of one message, together with its attachments and inline images; `raw_html=true` adds the original HTML. |
| `read_attachment` | Delivers one attachment or inline image: images as images, PDF and Word files as text, and text formats as text. Executables and archives are refused. |
| `account_status` | Reports the granted permissions, the limits, the usage of the current UTC day and the state of the login, without any network connection. |
| `send_email` | Sends a message with plain text, HTML and attachments through SMTP and saves a copy to Sent. Accepts `reply_to_uid` to quote the original in the layout of Apple Mail, and `draft_uid` to send an existing draft. |
| `save_draft` | Builds the same message as `send_email` and stores the result in Drafts instead of transmitting the message. |
| `update_draft` | Changes the recipients, the subject, the content or the attachments of a draft, and keeps every field that the call does not mention. |
| `delete_messages` | Moves messages to the trash; `permanent=true` removes messages for good, and only messages that already reside in the trash. |
| `list_outbox_files` | Lists the files in `outbox/` that a message can attach. |

The reading tools and `account_status` are always available. `send_email` and `save_draft` require `SEND_ENABLED=true`, whereas `update_draft` and `delete_messages` require `MODIFY_ENABLED=true`; `list_outbox_files` appears when `outbox/` is mounted and either of the two switches is on. Reading never marks a message as read, and every result that carries mail content is labelled as untrusted data.

## Setup

1. Create an app-specific password in your Apple Account under **Sign-In and Security → App-Specific Passwords**.
2. Create the environment file, restrict its permissions and enter `ICLOUD_ADDRESS` and `ICLOUD_APP_PASSWORD`:
   ```sh
   cp .env.example .env && chmod 600 .env
   ```
3. Start the container:
   ```sh
   sudo docker compose up -d --build
   ```
   The container runs as `PUID:PGID` (default `1026:100`), which must be permitted to write to `./data`.
4. Connect an MCP client to `http://127.0.0.1:8765/mcp`.

A change to `.env` becomes effective only when the container is recreated with `sudo docker compose up -d`, since `docker compose restart` retains the environment of the previous container.

## Configuration

`.env.example` documents every setting with its default. The principal settings are the following:

| Setting | Effect |
|---|---|
| `ICLOUD_ADDRESS`, `ICLOUD_APP_PASSWORD` | The account and its app-specific password; `ICLOUD_USERNAME` overrides the login name where required. |
| `SEND_ENABLED` | Enables `send_email` and `save_draft` (default `false`). |
| `MODIFY_ENABLED` | Enables `update_draft` and `delete_messages` (default `false`). |
| `SEND_FROM` | An alternative From address of the same account, such as an alias; empty means `ICLOUD_ADDRESS`. |
| `MAX_RECIPIENTS`, `MAX_SENDS_PER_DAY`, `MAX_DRAFTS_PER_DAY` | Upper bounds per message and per UTC day (defaults 5, 20 and 50). |
| `ALLOWED_RECIPIENT_DOMAINS`, `ALLOWED_RECIPIENTS` | Optional allow-lists of domains and of exact addresses. |
| `MAX_ATTACHMENTS`, `MAX_ATTACHMENTS_MB` | Attachment limits per message (defaults 10 files and 10 MB, which presuppose the 256 MB memory limit of the compose file). |
| `MAX_DELETES_PER_CALL`, `MAX_DELETES_PER_DAY` | Maximum deletions per call and per UTC day (defaults 25 and 100). |
| `AUTH_FAIL_THRESHOLD`, `AUTH_COOLDOWN_SECONDS` | After three refused logins in a row, no login is attempted for fifteen minutes, in order to prevent a revoked password from causing a series of failed logins at Apple. |
| `LOGIN_CHECK_HOURS` | After twelve hours without a successful login, the server tests the password with one login of its own, and refrains from further tests after a refusal. The state (`ok`, `refused` or `unknown`) is written to `data/login-status`, which the alert script of the NAS reads; `0` turns the test off. |
| `IMAP_POOL_MAX_AGE` | Lifetime of the reused reading connection in seconds (default 1200; `0` disables the reuse). |
| `QUOTE_TIMEZONE` | IANA time zone for the "wrote:" line of quoted replies (default UTC). |
| `PUBLIC_HOSTS` | Public host names that may reach the server; every other `Host` header receives `421`. |

## Sign-in layer for claude.ai

Without `OAUTH_ISSUER_URL`, the server has no authentication and accepts requests only from localhost. With `OAUTH_ISSUER_URL`, the server acts as an OAuth 2.1 authorisation server for a single owner, and every request to `/mcp` requires a bearer token, including calls that originate from localhost. To enable this mode, the owner proceeds as follows:

1. Set `OAUTH_ISSUER_URL` to the public base URL, and add its host to `PUBLIC_HOSTS`.
2. Generate the hash of a passphrase and store the result in `OWNER_PASSWORD_HASH`:
   ```sh
   sudo docker run --rm -it icloud-mail-mcp:latest python server.py hash-password
   ```
3. Recreate the container and add `OAUTH_ISSUER_URL/mcp` as a custom connector in claude.ai.

The owner signs in with the passphrase, and the sign-in page offers two separate checkboxes, one for sending (`mail.send`) and one for editing drafts and deleting mail (`mail.modify`); both remain unticked by default. Access tokens expire after one hour, refresh tokens after 30 days, and repeated wrong passphrases lock the source address for fifteen minutes. Deleting `data/oauth-state.json` while the container is stopped revokes every client.

### ChatGPT and Gemini

Only the Claude callback addresses are allowed by default. Other clients are added through `OAUTH_EXTRA_REDIRECT_URIS` in `.env`, as a comma-separated list that names only the clients in use:

| Client | Entry |
|---|---|
| ChatGPT | `https://chatgpt.com/connector/oauth/*` |
| Gemini app | `https://oauth-redirect.googleusercontent.com/r/*,https://oauth-redirect.googleusercontent.com/a/*` |
| Antigravity CLI | `https://antigravity.google/oauth-callback` |

An https entry that ends in `/*` allows every callback below that path, since ChatGPT and Google append an identifier that is not known in advance. Refresh tokens rotate for every client except Google, whose account linking requires a token that never changes. Gemini CLI uses a loopback callback, which is already allowed.

Both boxes on the sign-in page should remain unticked for these clients, as the connection is then limited to reading mail.

## Safety design

- The IMAP client permits only an allow-list of commands, opens mailboxes with `EXAMINE` and fetches with `BODY.PEEK`. A change to the mailbox is accepted only for the UIDs that `update_draft` or `delete_messages` names, and only on a connection reserved for that change.
- Every send, draft and deletion is recorded in `data/send-log.jsonl`, without message bodies or attachment content.
- The container runs as a non-root user on a read-only root filesystem, without capabilities, and publishes its port only on `127.0.0.1`.

## Testing

The unit tests require neither Docker nor credentials, since they run the tools against an in-memory IMAP server:

```sh
pip install -r requirements.txt
python -m unittest discover -s tests
```

`sudo sh scripts/smoke-test.sh` builds the image, tests the container on port 18765 beside the live server, including the complete OAuth flow, and removes the test container afterwards.
