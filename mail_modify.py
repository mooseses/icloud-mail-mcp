"""Guarded mailbox changes for an IMAP mail server (used by server.py).

Three changes are possible, and nothing else:

- moving messages to the trash (Deleted Messages on iCloud, Deleted Items on
  Exchange), which is how delete_messages deletes by default;
- removing messages for good, which is allowed only for messages that are
  already in the trash, and for the earlier version of a draft that
  update_draft has just replaced;
- replacing a draft: the new version is APPENDed to Drafts first, and only
  then is the earlier version removed.

The server's GuardedIMAP class calls ``guard_error`` for every command that
can change a mailbox (SELECT, EXPUNGE and UID STORE, COPY, MOVE, EXPUNGE). The
check refuses the command unless a change has been prepared on that
connection with ``prepare``, and then only for the prepared mailbox, the
prepared destination and the prepared UIDs. STORE may only add \\Deleted.
"""

from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass, field
from email.utils import getaddresses
from typing import Any, Iterable

from mail_compose import ResolvedAttachment, _clean_filename, attachment_parts, html_to_text

# Special-use names, tried in this order when no mailbox carries the \Trash flag.
TRASH_NAMES = ("Deleted Items", "Deleted Messages", "Trash", "Deleted")

_UID_SET_RE = re.compile(r"^\d+(,\d+)*$")
_MSGID_RE = re.compile(r"<[^<>\s]+>")


class ModifyError(Exception):
    pass


# --------------------------------------------------------------------------
# Protocol guard
# --------------------------------------------------------------------------


def _as_str(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("ascii", "replace")
    return str(value)


def prepare(conn: Any, mailbox_arg: str, uids: Iterable[int], dest_arg: str | None = None) -> None:
    """Allow changes on ``conn`` to ``mailbox_arg`` for these UIDs only."""
    conn._modify_source = mailbox_arg
    conn._modify_dest = dest_arg
    conn._modify_uids = {int(u) for u in uids}
    conn._allow_plain_expunge = False


def release(conn: Any) -> None:
    conn._modify_source = None
    conn._modify_dest = None
    conn._modify_uids = set()
    conn._allow_plain_expunge = False


def _uids_allowed(conn: Any, uid_set: Any) -> bool:
    text = _as_str(uid_set)
    if not _UID_SET_RE.match(text):
        return False  # no ranges and no "*"
    allowed = getattr(conn, "_modify_uids", None) or set()
    return all(int(u) in allowed for u in text.split(","))


def guard_error(conn: Any, cmd: str, args: tuple) -> str | None:
    """Why a mailbox-changing command must be refused, or None to let it through.

    ``cmd`` is the upper-case IMAP command, ``args`` the arguments passed to
    imaplib's ``_command``; for UID commands args[0] is the UID sub-command."""
    source = getattr(conn, "_modify_source", None)
    label = cmd if cmd != "UID" else f"UID {_as_str(args[0]).upper() if args else ''}"
    if source is None:
        return f"IMAP {label} is blocked by server policy"
    if cmd == "SELECT":
        return None if args and _as_str(args[0]) == source else \
            "IMAP SELECT is allowed only on the mailbox being changed"
    if cmd == "EXPUNGE":
        return None if getattr(conn, "_allow_plain_expunge", False) else \
            "IMAP EXPUNGE is blocked by server policy"
    if cmd != "UID":
        return f"IMAP {label} is blocked by server policy"
    sub = _as_str(args[0]).upper() if args else ""
    if sub == "STORE":
        op = _as_str(args[2]).upper() if len(args) > 2 else ""
        flags = _as_str(args[3]).strip() if len(args) > 3 else ""
        if op not in ("+FLAGS", "+FLAGS.SILENT") or flags not in ("(\\Deleted)", "\\Deleted"):
            return "IMAP STORE may only add the \\Deleted flag"
    elif sub in ("COPY", "MOVE"):
        dest = getattr(conn, "_modify_dest", None)
        if dest is None or len(args) < 3 or _as_str(args[2]) != dest:
            return f"IMAP UID {sub} is allowed only to the trash mailbox"
    elif sub != "EXPUNGE":
        return f"IMAP UID {sub} is blocked by server policy"
    if len(args) < 2 or not _uids_allowed(conn, args[1]):
        return f"IMAP UID {sub} is allowed only for the messages being changed"
    return None


# --------------------------------------------------------------------------
# Small IMAP helpers
# --------------------------------------------------------------------------


def check_uids(uids: Iterable[Any], max_count: int) -> list[int]:
    out: list[int] = []
    for u in uids:
        try:
            n = int(u)
        except (TypeError, ValueError):
            raise ModifyError(f"Invalid UID {u!r}") from None
        if n <= 0:
            raise ModifyError("UIDs must be positive integers")
        if n not in out:
            out.append(n)
    if not out:
        raise ModifyError("Give at least one UID")
    if len(out) > max_count:
        raise ModifyError(f"Too many messages in one call ({len(out)} > {max_count})")
    return out


def uid_set(uids: Iterable[int]) -> str:
    return ",".join(str(int(u)) for u in uids)


def capabilities(conn: Any) -> set[str]:
    """Capabilities as advertised after sign-in (they can differ from before)."""
    try:
        typ, data = conn.capability()
    except Exception:
        typ, data = "NO", []
    words: set[str] = set()
    if typ == "OK":
        for item in data or []:
            words.update(_as_str(item).upper().split())
    if not words:
        words = {str(c).upper() for c in getattr(conn, "capabilities", ())}
    return words


def find_trash(boxes: list[dict[str, Any]], configured: str = "") -> str:
    if configured:
        return configured
    for b in boxes:
        if "\\Trash" in b.get("flags", []):
            return b["name"]
    for cand in TRASH_NAMES:
        if any(b["name"] == cand for b in boxes):
            return cand
    raise ModifyError("Could not find the trash mailbox; set TRASH_MAILBOX")


def _expand(set_text: str, limit: int = 1000) -> list[int]:
    out: list[int] = []
    for piece in set_text.split(","):
        if ":" in piece:
            a, b = (int(x) for x in piece.split(":", 1))
            lo, hi = min(a, b), max(a, b)
            if hi - lo > limit:
                return []
            out.extend(range(lo, hi + 1))
        elif piece.isdigit():
            out.append(int(piece))
    return out


def _response_texts(conn: Any, data: Any, code: str) -> list[str]:
    texts = [_as_str(d) for d in (data or []) if isinstance(d, (bytes, bytearray, str))]
    untagged = getattr(conn, "untagged_responses", {}) or {}
    for item in untagged.pop(code, []) or []:
        texts.append(f"[{code} {_as_str(item)}]")
    return texts


def parse_copyuid(conn: Any, data: Any) -> dict[int, int]:
    """Old UID -> new UID from a COPYUID response code (RFC 4315), when given."""
    for text in _response_texts(conn, data, "COPYUID"):
        m = re.search(r"\[COPYUID \d+ ([\d:,]+) ([\d:,]+)\]", text, re.I)
        if m:
            src, dst = _expand(m.group(1)), _expand(m.group(2))
            if src and len(src) == len(dst):
                return dict(zip(src, dst))
    return {}


def parse_appenduid(conn: Any, data: Any) -> int | None:
    for text in _response_texts(conn, data, "APPENDUID"):
        m = re.search(r"\[APPENDUID \d+ (\d+)\]", text, re.I)
        if m:
            return int(m.group(1))
    return None


def _search_uids(conn: Any, *criteria: str) -> list[int]:
    typ, data = conn.uid("SEARCH", *criteria)
    if typ != "OK":
        raise ModifyError("IMAP SEARCH failed")
    return [int(x) for x in b" ".join(d for d in data or [] if isinstance(d, bytes)).split()]


def find_by_message_id(conn: Any, message_id: str) -> int | None:
    """UID of the message with this Message-ID in the selected mailbox, if any."""
    if not _MSGID_RE.fullmatch(message_id or ""):
        return None
    uids = _search_uids(conn, "HEADER", "Message-ID", f'"{message_id}"')
    return max(uids) if uids else None


def fetch_summaries(conn: Any, uids: list[int]) -> dict[int, dict[str, Any]]:
    """Subject, sender, date, Message-ID and flags of each UID (BODY.PEEK only)."""
    typ, data = conn.uid("FETCH", uid_set(uids),
                         "(UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE MESSAGE-ID)])")
    if typ != "OK":
        raise ModifyError("IMAP FETCH failed")
    out: dict[int, dict[str, Any]] = {}
    for item in data or []:
        if not isinstance(item, tuple):
            continue
        head = _as_str(item[0])
        m_uid = re.search(r"UID (\d+)", head)
        if not m_uid:
            continue
        m_flags = re.search(r"FLAGS \(([^)]*)\)", head)
        hdr = email.message_from_bytes(item[1] or b"", policy=email.policy.default)
        out[int(m_uid.group(1))] = {
            "uid": int(m_uid.group(1)),
            "subject": str(hdr.get("Subject", "")),
            "from": str(hdr.get("From", "")),
            "date": str(hdr.get("Date", "")),
            "message_id": str(hdr.get("Message-ID", "")).strip(),
            "flags": m_flags.group(1).split() if m_flags else [],
        }
    return out


# --------------------------------------------------------------------------
# Changes (the mailbox must be SELECTed read-write and prepared)
# --------------------------------------------------------------------------


def _check_plain_expunge_safe(conn: Any, uids: list[int], caps: set[str]) -> None:
    """Without UIDPLUS only a plain EXPUNGE exists, which would also remove
    every other message already flagged \\Deleted in the mailbox."""
    if "UIDPLUS" in caps:
        return
    others = set(_search_uids(conn, "DELETED")) - set(uids)
    if others:
        raise ModifyError(
            "This mail server cannot remove single messages (no UIDPLUS), and other "
            "messages in this mailbox are already marked as deleted; nothing was changed")


def remove_for_good(conn: Any, uids: list[int], caps: set[str]) -> None:
    """Flag the UIDs \\Deleted and expunge exactly them (UID EXPUNGE with
    UIDPLUS; otherwise a plain EXPUNGE, only when no other message is flagged)."""
    _check_plain_expunge_safe(conn, uids, caps)
    typ, _ = conn.uid("STORE", uid_set(uids), "+FLAGS.SILENT", "(\\Deleted)")
    if typ != "OK":
        raise ModifyError("IMAP STORE failed")
    if "UIDPLUS" in caps:
        typ, _ = conn.uid("EXPUNGE", uid_set(uids))
    else:
        conn._allow_plain_expunge = True
        try:
            typ, _ = conn.expunge()
        finally:
            conn._allow_plain_expunge = False
    if typ != "OK":
        raise ModifyError("IMAP EXPUNGE failed")


def move_to(conn: Any, uids: list[int], dest_arg: str, caps: set[str]) -> dict[int, int]:
    """Move the UIDs to ``dest_arg``; returns old UID -> new UID when the server says."""
    untagged = getattr(conn, "untagged_responses", None)
    if isinstance(untagged, dict):
        untagged.pop("COPYUID", None)
    if "MOVE" in caps:
        typ, data = conn.uid("MOVE", uid_set(uids), dest_arg)
        if typ != "OK":
            raise ModifyError("IMAP MOVE failed")
        return parse_copyuid(conn, data)
    _check_plain_expunge_safe(conn, uids, caps)  # before COPY, so no duplicate is left
    typ, data = conn.uid("COPY", uid_set(uids), dest_arg)
    if typ != "OK":
        raise ModifyError("IMAP COPY failed")
    mapping = parse_copyuid(conn, data)
    remove_for_good(conn, uids, caps)
    return mapping


# --------------------------------------------------------------------------
# Drafts
# --------------------------------------------------------------------------


@dataclass
class DraftContent:
    to: list[str]
    cc: list[str]
    subject: str
    message_id: str
    in_reply_to: str | None
    references: str | None
    text: str
    html: str | None
    attachments: list[ResolvedAttachment] = field(default_factory=list)
    inline: list[ResolvedAttachment] = field(default_factory=list)


def _addresses(msg: email.message.Message, name: str) -> list[str]:
    values = [str(v) for v in msg.get_all(name, [])]
    return [addr for _n, addr in getaddresses(values) if addr]


def _msgids(value: str | None, limit: int = 50) -> str | None:
    ids = _MSGID_RE.findall(value or "")
    return " ".join(ids[-limit:]) if ids else None


def _decode(part: email.message.Message) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", "replace")


def read_draft(raw: bytes) -> DraftContent:
    """The parts of an existing draft that update_draft can keep."""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    plain: list[str] = []
    html: list[str] = []
    inline: list[ResolvedAttachment] = []
    inline_ids: set[int] = set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        # An image the HTML shows by cid: stays inline, even though read_message
        # lists it among the attachments (it has a file name).
        cid = (part.get("Content-ID") or "").strip().strip("<>").strip()
        if (part.get_content_maintype() == "image" and cid
                and part.get_content_disposition() != "attachment"
                and not re.search(r"[\s<>\x00]", cid)):
            inline.append(ResolvedAttachment(
                _clean_filename(part.get_filename() or "image"), "image",
                part.get_content_subtype(), part.get_payload(decode=True) or b"",
                "kept_from_draft", cid))
            inline_ids.add(id(part))
    listed = [p for p in attachment_parts(msg) if id(p) not in inline_ids]
    skip = {id(p) for p in listed} | inline_ids
    for part in msg.walk():
        if part.is_multipart() or id(part) in skip:
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain.append(_decode(part))
        elif ctype == "text/html":
            html.append(_decode(part))
    attachments = [
        ResolvedAttachment(_clean_filename(p.get_filename() or "attachment"),
                           p.get_content_maintype(), p.get_content_subtype(),
                           p.get_payload(decode=True) or b"", "kept_from_draft", None)
        for p in listed
    ]
    html_text = html[0] if html else None
    text = "\n\n".join(plain).strip("\n") if plain else (html_to_text(html_text) if html_text else "")
    in_reply_to = _MSGID_RE.findall(str(msg.get("In-Reply-To", "")))
    return DraftContent(
        to=_addresses(msg, "To"), cc=_addresses(msg, "Cc"),
        subject=str(msg.get("Subject", "")), message_id=str(msg.get("Message-ID", "")).strip(),
        in_reply_to=in_reply_to[0] if in_reply_to else None,
        references=_msgids(str(msg.get("References", ""))),
        text=text, html=html_text, attachments=attachments, inline=inline)


def inline_used(inline: list[ResolvedAttachment], html: str | None) -> list[ResolvedAttachment]:
    """The kept inline images that the HTML still shows (cid:...)."""
    if not html:
        return []
    return [a for a in inline if f"cid:{a.cid}".lower() in html.lower()]
