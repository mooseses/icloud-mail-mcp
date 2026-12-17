"""Building outgoing messages: plain text, HTML with CSS, and attachments.

Everything here is pure (no network): server.py validates recipients and
limits, fetches attachments from existing messages through the read-only
IMAP client, and does the SMTP and APPEND work.
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import mimetypes
import os
import re
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field

# --------------------------------------------------------------------------
# Tool parameter models
# --------------------------------------------------------------------------


class SourceMessage(BaseModel):
    """An attachment of a message already in the mailbox (for forwarding a file)."""

    uid: int = Field(description="UID of the message, as returned by search_messages")
    mailbox: str = Field(default="INBOX", description="Mailbox that holds the message")
    attachment_filename: str | None = Field(
        default=None, description="Filename of the attachment, as listed by read_message")
    attachment_index: int | None = Field(
        default=None, description="Index of the attachment, as listed by read_message "
                                  "(use when filenames repeat)")


class Attachment(BaseModel):
    """One attachment. Give exactly one source: text, content_base64,
    outbox_path or from_message."""

    filename: str | None = Field(
        default=None, description="File name shown to the recipient. Required for text and "
                                  "content_base64; optional otherwise (the original name is kept)")
    content_type: str | None = Field(
        default=None, description="MIME type such as text/csv or application/pdf; guessed from "
                                  "the file name when omitted")
    text: str | None = Field(
        default=None, description="Text content (UTF-8), e.g. a CSV, ICS, Markdown or JSON file")
    content_base64: str | None = Field(
        default=None, description="Binary content, base64-encoded")
    outbox_path: str | None = Field(
        default=None, description="Path of a file in the server's outbox folder, relative to "
                                  "that folder, as listed by list_outbox_files")
    from_message: SourceMessage | None = Field(
        default=None, description="Take the file from an attachment of an existing message")
    inline_cid: str | None = Field(
        default=None, description="Only for images used in html_body: a short id such as 'logo'; "
                                  "refer to it in the HTML as <img src=\"cid:logo\">")


# --------------------------------------------------------------------------
# Limits and helpers
# --------------------------------------------------------------------------

BLOCKED_EXTENSIONS = {
    ".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".msi", ".msp", ".dll", ".sys", ".cpl",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".psm1", ".hta", ".jar", ".lnk",
    ".reg", ".scf", ".inf", ".application", ".gadget", ".app", ".command", ".sh",
}
_CID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CTYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$")


class ComposeError(Exception):
    pass


def _clean_filename(name: str) -> str:
    if any(c in name for c in "\r\n\x00"):
        raise ComposeError("Attachment file names must not contain control characters")
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not name or name in (".", "..") or len(name) > 200:
        raise ComposeError(f"Invalid attachment file name: {name!r}")
    ext = os.path.splitext(name)[1].lower()
    if ext in BLOCKED_EXTENSIONS:
        raise ComposeError(f"Attachments of type {ext} are not allowed")
    return name


def _ctype(content_type: str | None, filename: str) -> tuple[str, str]:
    ct = (content_type or mimetypes.guess_type(filename)[0] or "application/octet-stream").lower()
    ct = ct.split(";", 1)[0].strip()
    if not _CTYPE_RE.match(ct):
        raise ComposeError(f"Invalid content_type {content_type!r}")
    maintype, subtype = ct.split("/", 1)
    if maintype in ("multipart", "message"):
        raise ComposeError("content_type may not be multipart/* or message/*")
    return maintype, subtype


# --------------------------------------------------------------------------
# Finding attachments in an existing message (shared with read_message)
# --------------------------------------------------------------------------


def attachment_parts(msg: email.message.Message) -> list[email.message.Message]:
    """The parts that read_message lists as attachments, in the same order."""
    parts = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename()
        if disp == "attachment" or (filename and disp != "inline") or (
                filename and not ctype.startswith("text/")):
            parts.append(part)
    return parts


# --------------------------------------------------------------------------
# HTML: cleaning, CSS and the plain-text alternative
# --------------------------------------------------------------------------

_DROP_WITH_CONTENT = {"script", "iframe", "object", "embed", "applet", "frame", "frameset",
                      "noscript", "template", "svg", "math"}
_DROP_TAG_ONLY = {"form", "input", "button", "textarea", "select", "option", "base", "meta",
                  "link", "portal"}
_URL_ATTRS = {"href", "src", "action", "formaction", "background", "poster", "xlink:href",
              "srcset", "lowsrc", "dynsrc"}


def _bad_url(value: str, attr: str) -> bool:
    v = re.sub(r"[\x00-\x20]+", "", value).lower()
    if v.startswith(("javascript:", "vbscript:", "livescript:")):
        return True
    if v.startswith("data:"):
        return not (attr in ("src", "srcset") and v.startswith("data:image/") and "svg" not in v[:20])
    return False


class _Sanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self.skip = 0
        self.removed: set[str] = set()

    def _attrs(self, attrs: list[tuple[str, str | None]]) -> str:
        kept = []
        for k, v in attrs:
            k = k.lower()
            if k.startswith("on"):
                self.removed.add("event handlers")
                continue
            if v is not None and k in _URL_ATTRS and _bad_url(v, k):
                self.removed.add("unsafe links")
                continue
            if k == "style" and v and re.search(r"expression\s*\(|javascript:|behavior\s*:|-moz-binding",
                                                v, re.I):
                self.removed.add("unsafe styles")
                continue
            if v is None:
                kept.append(f" {k}")
            else:
                # HTMLParser has already decoded entities in v, so encode once.
                kept.append(' %s="%s"' % (k, v.replace("&", "&amp;").replace('"', "&quot;")))
        return "".join(kept)

    def handle_starttag(self, tag, attrs):
        if tag in _DROP_WITH_CONTENT:
            self.skip += 1
            self.removed.add(f"<{tag}>")
            return
        if self.skip:
            return
        if tag in _DROP_TAG_ONLY:
            self.removed.add(f"<{tag}>")
            return
        self.out.append(f"<{tag}{self._attrs(attrs)}>")

    def handle_startendtag(self, tag, attrs):
        if tag in _DROP_WITH_CONTENT or tag in _DROP_TAG_ONLY:
            self.removed.add(f"<{tag}>")
            return
        if not self.skip:
            self.out.append(f"<{tag}{self._attrs(attrs)} />")

    def handle_endtag(self, tag):
        if tag in _DROP_WITH_CONTENT:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip or tag in _DROP_TAG_ONLY:
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)

    def handle_entityref(self, name):
        if not self.skip:
            self.out.append(f"&{name};")

    def handle_charref(self, name):
        if not self.skip:
            self.out.append(f"&#{name};")

    def handle_comment(self, data):
        # Comments cannot run code; Outlook templates rely on <!--[if mso]> blocks.
        if not self.skip:
            self.out.append(f"<!--{data}-->")

    def handle_decl(self, decl):
        if not self.skip and decl.lower().startswith("doctype"):
            self.out.append(f"<!{decl}>")


def sanitize_html(html: str) -> tuple[str, list[str]]:
    s = _Sanitizer()
    s.feed(html)
    s.close()
    return "".join(s.out), sorted(s.removed)


class _HTMLToText(HTMLParser):
    _BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6",
              "blockquote", "pre", "table", "section", "article", "header", "footer"}
    _SKIP = {"script", "style", "head", "title", "noscript"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0
        self._href: str | None = None

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip += 1
        elif tag in self._BLOCK:
            self.parts.append("\n")
        if tag == "li":
            self.parts.append("- ")
        if tag == "a":
            self._href = dict(attrs).get("href")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        elif tag in self._BLOCK:
            self.parts.append("\n")
        if tag == "a" and self._href and self._href.startswith(("http://", "https://", "mailto:")):
            self.parts.append(f" <{self._href}>")
            self._href = None

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

    def text(self) -> str:
        raw = "".join(self.parts)
        raw = re.sub(r"[ \t\r\f\v]+", " ", raw)
        raw = re.sub(r" *\n *", "\n", raw)
        return re.sub(r"\n{3,}", "\n\n", raw).strip()


def html_to_text(html: str) -> str:
    p = _HTMLToText()
    try:
        p.feed(html)
        p.close()
    except Exception:
        return re.sub(r"<[^>]+>", " ", html)
    return p.text()


def build_html(html_body: str, css: str | None) -> str:
    """Wrap a fragment in a full document and add the CSS as <style>."""
    style = ""
    if css:
        if re.search(r"</\s*style", css, re.I):
            raise ComposeError("css must not contain a closing </style> tag")
        style = f"<style>\n{css}\n</style>\n"
    if re.search(r"<html[\s>]", html_body, re.I):
        if style:
            if re.search(r"</head\s*>", html_body, re.I):
                html_body = re.sub(r"</head\s*>", lambda m: style + m.group(0), html_body,
                                   count=1, flags=re.I)
            else:
                html_body = re.sub(r"<html[^>]*>", lambda m: m.group(0) + "<head>" + style + "</head>",
                                   html_body, count=1, flags=re.I)
        return html_body
    return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{style}"
            f"</head><body>\n{html_body}\n</body></html>")


# --------------------------------------------------------------------------
# Attachments
# --------------------------------------------------------------------------


class ResolvedAttachment:
    def __init__(self, filename: str, maintype: str, subtype: str, data: bytes,
                 source: str, cid: str | None) -> None:
        self.filename, self.maintype, self.subtype = filename, maintype, subtype
        self.data, self.source, self.cid = data, source, cid

    def summary(self) -> dict[str, Any]:
        d = {"filename": self.filename, "content_type": f"{self.maintype}/{self.subtype}",
             "bytes": len(self.data), "source": self.source}
        if self.cid:
            d["inline_cid"] = self.cid
        return d


def resolve_attachments(
    items: list[Attachment], *, max_count: int, max_total_bytes: int, outbox_dir: Path | None,
    fetch_message: Callable[[str, int], bytes],
) -> list[ResolvedAttachment]:
    if len(items) > max_count:
        raise ComposeError(f"Too many attachments ({len(items)} > MAX_ATTACHMENTS={max_count})")
    out: list[ResolvedAttachment] = []
    total = 0
    cache: dict[tuple[str, int], email.message.Message] = {}
    for n, a in enumerate(items, 1):
        sources = [s for s in ("text", "content_base64", "outbox_path", "from_message")
                   if getattr(a, s) is not None]
        if len(sources) != 1:
            raise ComposeError(f"Attachment {n}: give exactly one of text, content_base64, "
                               "outbox_path or from_message")
        src = sources[0]
        name: str | None = a.filename
        ctype_hint = a.content_type

        if src == "text":
            if not name:
                raise ComposeError(f"Attachment {n}: filename is required for text")
            data = a.text.encode("utf-8")
            if not ctype_hint:
                guessed = mimetypes.guess_type(name)[0] or "text/plain"
                ctype_hint = guessed if guessed.startswith("text/") or guessed in (
                    "application/json", "application/xml") else "text/plain"
        elif src == "content_base64":
            if not name:
                raise ComposeError(f"Attachment {n}: filename is required for content_base64")
            if len(a.content_base64) > (max_total_bytes - total) * 4 // 3 + 8:
                raise ComposeError(f"Attachments exceed the total limit of {max_total_bytes // 1048576} MB")
            try:
                data = base64.b64decode(re.sub(r"\s+", "", a.content_base64), validate=True)
            except (binascii.Error, ValueError):
                raise ComposeError(f"Attachment {n}: content_base64 is not valid base64") from None
        elif src == "outbox_path":
            if outbox_dir is None or not outbox_dir.is_dir():
                raise ComposeError("The outbox folder is not available on this server")
            rel = a.outbox_path
            if any(c in rel for c in "\r\n\x00"):
                raise ComposeError(f"Attachment {n}: invalid outbox_path")
            root = outbox_dir.resolve()
            path = (root / rel.lstrip("/")).resolve()
            if root not in path.parents or not path.is_file():
                raise ComposeError(f"Attachment {n}: {rel!r} is not a file in the outbox folder")
            size = path.stat().st_size
            if total + size > max_total_bytes:
                raise ComposeError(f"Attachments exceed the total limit of {max_total_bytes // 1048576} MB")
            data = path.read_bytes()
            name = name or path.name
        else:  # from_message
            fm = a.from_message
            key = (fm.mailbox, int(fm.uid))
            if key not in cache:
                cache[key] = email.message_from_bytes(fetch_message(*key), policy=email.policy.default)
            parts = attachment_parts(cache[key])
            part = None
            if fm.attachment_index is not None:
                if 0 <= fm.attachment_index < len(parts):
                    part = parts[fm.attachment_index]
            elif fm.attachment_filename:
                matches = [p for p in parts if p.get_filename() == fm.attachment_filename]
                if len(matches) > 1:
                    raise ComposeError(f"Attachment {n}: several attachments are named "
                                       f"{fm.attachment_filename!r}; use attachment_index")
                part = matches[0] if matches else None
            else:
                raise ComposeError(f"Attachment {n}: from_message needs attachment_filename "
                                   "or attachment_index")
            if part is None:
                raise ComposeError(f"Attachment {n}: that attachment was not found in message "
                                   f"UID {fm.uid} in {fm.mailbox!r}")
            data = part.get_payload(decode=True) or b""
            name = name or part.get_filename() or "attachment"
            ctype_hint = ctype_hint or part.get_content_type()

        name = _clean_filename(name)
        maintype, subtype = _ctype(ctype_hint, name)
        total += len(data)
        if total > max_total_bytes:
            raise ComposeError(f"Attachments exceed the total limit of {max_total_bytes // 1048576} MB")
        cid = None
        if a.inline_cid is not None:
            if not _CID_RE.match(a.inline_cid):
                raise ComposeError(f"Attachment {n}: inline_cid may use only letters, digits, . _ -")
            if maintype != "image":
                raise ComposeError(f"Attachment {n}: inline_cid is only for images")
            cid = a.inline_cid
        out.append(ResolvedAttachment(name, maintype, subtype, data, src, cid))
    cids = [r.cid for r in out if r.cid]
    if len(cids) != len(set(cids)):
        raise ComposeError("Each inline_cid must be unique")
    return out


# --------------------------------------------------------------------------
# Message
# --------------------------------------------------------------------------


def build_message(*, from_addr: str, to: list[str], cc: list[str], subject: str, date: str,
                  message_id: str, in_reply_to: str | None, text: str, html: str | None,
                  attachments: list[ResolvedAttachment],
                  references: str | None = None) -> EmailMessage:
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = from_addr
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = subject
    msg["Date"] = date
    msg["Message-ID"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
    # References carries the whole thread when it is known (update_draft keeps
    # it from the earlier version); otherwise the message replied to.
    refs = references or in_reply_to
    if refs:
        msg["References"] = refs
    msg.set_content(text, subtype="plain", charset="utf-8")
    inline = [a for a in attachments if a.cid]
    if html is not None:
        msg.add_alternative(html, subtype="html", charset="utf-8")
        html_part = msg.get_payload()[-1]
        for a in inline:
            html_part.add_related(a.data, maintype=a.maintype, subtype=a.subtype,
                                  cid=f"<{a.cid}>", filename=a.filename, disposition="inline")
    elif inline:
        raise ComposeError("inline_cid images need an html_body")
    for a in attachments:
        if a.cid:
            continue
        msg.add_attachment(a.data, maintype=a.maintype, subtype=a.subtype, filename=a.filename)
    if "Bcc" in msg:
        raise ComposeError("Bcc is not supported")
    return msg
