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
import hashlib
import html as _html
import mimetypes
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote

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


def _bad_scheme(value: str, attr: str) -> bool:
    v = re.sub(r"[\x00-\x20]+", "", value).lower()
    if v.startswith(("javascript:", "vbscript:", "livescript:")):
        return True
    if v.startswith("data:"):
        return not (attr in ("src", "srcset") and v.startswith("data:image/") and "svg" not in v[:20])
    return False


def _bad_url(value: str, attr: str) -> bool:
    if _bad_scheme(value, attr):
        return True
    if attr == "srcset":
        # Every candidate of a srcset list is a URL, not only the first one:
        # check the URL (first whitespace-delimited token) of each candidate.
        for candidate in value.split(","):
            parts = candidate.split()
            if parts and _bad_scheme(parts[0], attr):
                return True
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



# --------------------------------------------------------------------------
# Replies: threading headers and the quoted original
# --------------------------------------------------------------------------

QUOTE_MAX_CHARS = 200_000
_MSGID_TOKEN = re.compile(r"<[^<>\s]+>")
_MONTHS_LONG = ["January", "February", "March", "April", "May", "June", "July", "August",
                "September", "October", "November", "December"]
_DAYS_LONG = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


class _QuoteText(HTMLParser):
    """HTML to text for a quoted original, as Apple Mail writes it: one line
    per block (no blank line between every <div>), <br> as a line break,
    table cells separated by tabs, and "> " for each level of <blockquote>
    the line is in."""

    _BLOCK = {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "table",
              "section", "article", "header", "footer", "ul", "ol", "hr"}
    _SKIP = {"script", "style", "head", "title", "noscript"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.lines: list[tuple[int, str, bool]] = []
        self._text: list[str] = []
        self._depth_at_start: int | None = None
        self._depth = 0
        self._skip = 0
        self._pre = 0
        self._cells = 0

    def _has_text(self) -> bool:
        return any(t.strip(" ") for t in self._text)

    def _end_line(self, force: bool) -> None:
        """Finish the current line; an empty one only when ``force`` (<br>)."""
        if self._has_text() or force:
            depth = self._depth if self._depth_at_start is None else self._depth_at_start
            self.lines.append((depth, "".join(self._text), self._pre > 0))
        self._text = []
        self._depth_at_start = None

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip += 1
            return
        if self._skip:
            return
        if tag == "br":
            self._end_line(True)
        elif tag == "blockquote":
            self._end_line(False)
            self._depth += 1
        elif tag == "tr":
            self._end_line(False)
            self._cells = 0
        elif tag in ("td", "th"):
            if self._cells:
                self._text.append("\t")
            self._cells += 1
        elif tag in self._BLOCK:
            self._end_line(False)
        if tag == "pre":
            self._pre += 1
        if tag == "li":
            self._data("- ")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in ("br", "hr", "img"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in self._SKIP:
            self._skip = max(0, self._skip - 1)
            return
        if self._skip:
            return
        if tag == "blockquote":
            self._end_line(False)
            self._depth = max(0, self._depth - 1)
        elif tag in self._BLOCK:
            self._end_line(False)
        if tag == "pre":
            self._pre = max(0, self._pre - 1)

    def _data(self, data: str) -> None:
        if self._depth_at_start is None and data.strip(" "):
            self._depth_at_start = self._depth
        self._text.append(data)

    def handle_data(self, data):
        if self._skip:
            return
        data = data.replace("\xa0", " ")
        if self._pre:
            parts = data.replace("\r\n", "\n").split("\n")
            for n, piece in enumerate(parts):
                if n:
                    self._end_line(True)
                if piece:
                    self._data(piece)
        else:
            self._data(re.sub(r"\s+", " ", data))

    def text(self) -> str:
        self._end_line(False)
        out: list[str] = []
        for depth, line, pre in self.lines:
            if pre:  # preformatted: keep the indentation
                line = line.rstrip()
            else:
                line = re.sub(r"[ \r\f\v]+", " ", line)
                line = re.sub(r" *\t *", "\t", line).strip(" ")
            prefix = "> " * depth
            entry = prefix + line
            # No more than one empty line in a row (at the same depth).
            if not line and out and out[-1] == prefix:
                continue
            out.append(entry)
        while out and not out[0].replace(">", "").strip():
            out.pop(0)
        while out and not out[-1].replace(">", "").strip():
            out.pop()
        return "\n".join(out)


def quote_text_from_html(html: str) -> str:
    p = _QuoteText()
    try:
        p.feed(html)
        p.close()
    except Exception:
        return html_to_text(html)
    return p.text()


# CSS from the original, kept inside the quote ---------------------------------

QUOTE_CSS_MAX_CHARS = 100_000
_CSS_UNSAFE = re.compile(r"expression\s*\(|javascript:|vbscript:|behavior\s*:|-moz-binding"
                         r"|@import", re.I)
_CSS_KEEP_AS_IS = ("@font-face", "@keyframes", "@-webkit-keyframes")
_CSS_RECURSE = ("@media", "@supports")


def _css_block_end(css: str, start: int) -> int:
    """Index just after the "}" that closes the "{" at ``start``."""
    depth, i, n = 0, start, len(css)
    quote = None
    while i < n:
        c = css[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _scope_selector(sel: str, scope: str) -> str:
    s = sel.strip()
    # html, body and :root of the original mean the quote itself.
    m = re.match(r"^(?:(?:html|body|:root)\b[^\s>+~]*\s*(?:>\s*)?)+", s, re.I)
    if m:
        rest = s[m.end():].strip()
        return f"{scope} {rest}" if rest else scope
    return f"{scope} {s}"


def scope_css(css: str, scope: str) -> str:
    """The rules of ``css`` limited to elements inside ``scope`` (a selector
    such as ".quoted-1a2b3c4d"). @import, @charset, @namespace and @page are
    dropped, as are rules that could run code; @media and @supports keep
    their condition with the rules inside scoped."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    css = css.replace("<!--", " ").replace("-->", " ")
    out: list[str] = []
    i, n = 0, len(css)
    while i < n:
        brace = css.find("{", i)
        semi = css.find(";", i)
        if brace < 0:
            break
        prelude = css[i:brace].strip()
        if prelude.startswith("@") and 0 <= semi < brace:
            i = semi + 1            # a statement at-rule such as @import or @charset
            continue
        end = _css_block_end(css, brace)
        body = css[brace + 1:end - 1]
        low = prelude.lower()
        if low.startswith(_CSS_RECURSE):
            inner = scope_css(body, scope)
            if inner:
                out.append(f"{prelude}{{{inner}}}")
        elif low.startswith(_CSS_KEEP_AS_IS):
            if not _CSS_UNSAFE.search(body):
                out.append(f"{prelude}{{{body}}}")
        elif prelude and not prelude.startswith("@") and not _CSS_UNSAFE.search(body):
            sels = [_scope_selector(s, scope) for s in prelude.split(",") if s.strip()]
            if sels:
                out.append(f"{', '.join(sels)} {{{body.strip()}}}")
        i = end
    text = "\n".join(out)
    # Nothing in the style element may close it or open markup.
    return text.replace("<", "\\3c ")


_STYLE_BLOCK = re.compile(r"<style\b[^>]*>(.*?)</style\s*>", re.I | re.S)


APPLE_HTML_OPEN = ('<html class="apple-mail-supports-explicit-dark-mode"><head>'
                   '<meta http-equiv="content-type" content="text/html; charset=utf-8">')
APPLE_BODY_OPEN = '</head><body dir="auto">'


def apple_html(body_inner: str, head_extra: str = "") -> str:
    """Apple Mail's page wrapper: no DOCTYPE, no viewport, no font."""
    return f"{APPLE_HTML_OPEN}{head_extra}{APPLE_BODY_OPEN}{body_inner}</body></html>"


@dataclass
class ReplyQuote:
    """What a reply takes from the message it answers."""
    message_id: str | None          # becomes In-Reply-To
    references: str | None          # the thread, ending with message_id
    subject: str
    text: str                       # quote block for the plain-text part
    html: str                       # quote block for the HTML part
    truncated: bool
    style: str = ""
    # The original's inline parts that the quote shows by cid:, to be sent
    # along as related parts with the same Content-ID.
    inline_images: list = field(default_factory=list)
    # cid: references that could not be resolved (part missing, or the
    # original was fetched only partially); their tags are kept.
    inline_images_missing: int = 0


def _part_text(part: email.message.Message) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", "replace")


def _thread_ids(*values: str | None, limit: int = 50) -> list[str]:
    seen: list[str] = []
    for value in values:
        for mid in _MSGID_TOKEN.findall(value or ""):
            if mid in seen:
                seen.remove(mid)
            seen.append(mid)
    return seen[-limit:]


def _people(values: list[str]) -> list[tuple[str, str]]:
    return [(name.strip(), addr.strip()) for name, addr in getaddresses(values) if addr.strip()]


def _person(name: str, addr: str) -> str:
    return f"{name} <{addr}>" if name and name != addr else addr


def _clock(dt: datetime) -> str:
    hour = dt.hour % 12 or 12
    return f"{hour}:{dt.minute:02d} {'AM' if dt.hour < 12 else 'PM'}"


def _date_outlook(dt: datetime) -> str:
    # Outlook: "Wednesday, December 16, 2026 3:45 PM"
    return f"{_DAYS_LONG[dt.weekday()]}, {_MONTHS_LONG[dt.month - 1]} {dt.day}, {dt.year} {_clock(dt)}"


def _date_apple(dt: datetime) -> str:
    # Apple Mail: "Dec 16, 2026, at 3:45 PM"
    return f"{_MONTHS_LONG[dt.month - 1][:3]} {dt.day}, {dt.year}, at {_clock(dt)}"


def _body_inner(html: str) -> str:
    """The content of <body>, without the document around it (head, styles)."""
    m = re.search(r"<body[^>]*>(.*?)(?:</body\s*>|\Z)", html, re.I | re.S)
    if m:
        return m.group(1)
    html = re.sub(r"<head[^>]*>.*?</head\s*>", "", html, flags=re.I | re.S)
    return re.sub(r"</?(?:html|body)[^>]*>|<!doctype[^>]*>", "", html, flags=re.I)


_CID_REF = re.compile(r"""\bcid:([^"'\s<>()]+)""", re.I)
_CID_OK = re.compile(r"^[^\s<>\x00-\x1f\"]{1,250}$")


def text_to_html(text: str) -> str:
    """Plain text as HTML lines (escaped), one <div> per line."""
    lines = text.splitlines() or [""]
    return "\n".join(f"<div>{_html.escape(line) or '<br>'}</div>" for line in lines)


def _content_id(part: email.message.Message) -> str:
    return str(part.get("Content-ID", "")).strip().strip("<>").strip()


def _has_html(part: email.message.Message) -> bool:
    return any(p.get_content_type() == "text/html" for p in part.walk())


def _body_pieces(msg: email.message.Message) -> list[tuple[str, Any]]:
    """What a mail app shows as the message, in order: ("html", str),
    ("text", str) and ("image", part) for images shown inline without a
    cid: reference. multipart/alternative shows its richest version and
    multipart/related its root; its other parts are found by cid. Attached
    files and attached messages are not part of the content."""
    pieces: list[tuple[str, Any]] = []

    def walk(part: email.message.Message) -> None:
        ctype = part.get_content_type()
        if ctype == "message/rfc822":
            return
        if part.is_multipart():
            subs = [p for p in part.get_payload() if isinstance(p, email.message.Message)]
            if not subs:
                return
            if ctype == "multipart/alternative":
                html = [p for p in subs if _has_html(p)]
                plain = [p for p in subs if p.get_content_type() == "text/plain"]
                walk(html[-1] if html else plain[-1] if plain else subs[-1])
            elif ctype == "multipart/related":
                start = str(part.get_param("start") or "").strip().strip("<>")
                root = next((p for p in subs if start and _content_id(p) == start), subs[0])
                walk(root)
            else:
                for p in subs:
                    walk(p)
            return
        disp = part.get_content_disposition()
        if disp == "attachment":
            return
        if ctype == "text/html":
            pieces.append(("html", _part_text(part)))
        elif ctype == "text/plain":
            if not (part.get_filename() and disp != "inline"):
                pieces.append(("text", _part_text(part)))
        elif part.get_content_maintype() == "image":
            pieces.append(("image", part))

    walk(msg)
    return pieces


def quote_original(raw: bytes, style: str, tz: tzinfo | None = None,
                   max_chars: int = QUOTE_MAX_CHARS, partial: bool = False) -> ReplyQuote:
    """Threading headers and a quote block for a reply to the message ``raw``.

    style "outlook": a rule, then From/Sent/To/Cc/Subject lines, then the
    original (as Outlook on the web and Windows write it). style "apple":
    "On <date>, <name> <<address>> wrote:" and the original in
    <blockquote type="cite">, with "> " before each line in plain text (as
    Apple Mail writes it). Dates are shown in ``tz``, or in the original's
    own offset when tz is None.

    Nothing the original shows is left out: images it shows from its own
    parts keep their <img src="cid:..."> and are returned in
    ``inline_images`` to be sent along with the same Content-ID; its style
    rules are kept, limited to the quote. Attached files are not carried
    over. ``partial``: ``raw`` is only the start of a larger message, so its
    images are not taken (their tags stay; inline_images_missing counts them)."""
    if style not in ("outlook", "apple"):
        raise ComposeError(f"Unknown quote style {style!r}")
    msg = email.message_from_bytes(raw, policy=email.policy.default)

    mid = str(msg.get("Message-ID", "")).strip()
    mid_ok = bool(re.fullmatch(r"<[^<>\s]+>", mid))
    refs = _thread_ids(str(msg.get("References", "")) or str(msg.get("In-Reply-To", "")),
                       mid if mid_ok else None)

    by_cid: dict[str, email.message.Message] = {}
    for part in msg.walk():
        if not part.is_multipart():
            cid = _content_id(part)
            if cid:
                by_cid.setdefault(cid, part)

    pieces = _body_pieces(msg)
    css_parts: list[str] = []
    chunks: list[str] = []
    n_html = 0
    for kind, value in pieces:
        if kind == "html":
            n_html += 1
            css_parts += _STYLE_BLOCK.findall(value)
            inner = _STYLE_BLOCK.sub("", sanitize_html(_body_inner(value))[0])
            chunks.append(inner)
        elif kind == "text":
            chunks.append(text_to_html(value.replace("\r\n", "\n").strip("\n")))
        else:  # an image shown inline without a cid: reference
            cid = _content_id(value)
            if not cid or by_cid.get(cid) is not value:
                digest = hashlib.sha256(value.get_payload(decode=True) or b"").hexdigest()[:12]
                cid = f"quoted-image-{len(chunks) + 1}.{digest}@local"
                by_cid[cid] = value
            chunks.append(f'<div><img src="cid:{_html.escape(cid)}"></div>')
    inner = "\n".join(chunks)

    plain_parts = [v for k, v in pieces if k == "text"]
    if style == "outlook" and len(pieces) == 1 and pieces[0][0] == "text":
        orig_text = plain_parts[0]
    elif style == "outlook" and len(pieces) == 1 and n_html == 1:
        # Outlook writes the original's own plain-text version when there is one.
        alt = next((p for p in msg.walk() if p.get_content_type() == "text/plain"
                    and p.get_content_disposition() != "attachment"), None)
        orig_text = _part_text(alt) if alt is not None else html_to_text(inner)
    elif style == "outlook":
        orig_text = html_to_text(inner)
    else:
        orig_text = quote_text_from_html(inner)
    orig_text = orig_text.replace("\r\n", "\n").strip("\n")

    truncated = False
    if len(orig_text) > max_chars:
        orig_text = orig_text[:max_chars].rstrip() + "\n[...]"
        truncated = True
    if len(inner) > max_chars:
        inner = text_to_html(orig_text)
        css_parts = []
        truncated = True

    scope = "quoted-" + hashlib.sha256((mid if mid_ok else "").encode() + raw[:4096]).hexdigest()[:10]
    css = scope_css("\n".join(css_parts)[:QUOTE_CSS_MAX_CHARS], "." + scope) if css_parts else ""
    style_el = f"<style>{css}</style>" if css else ""
    cls = f' class="{scope}"' if css else ""

    images: list[ResolvedAttachment] = []
    missing = 0
    seen: set[str] = set()
    for m in _CID_REF.finditer(inner + css):
        cid = unquote(_html.unescape(m.group(1)))
        if cid in seen:
            continue
        seen.add(cid)
        part = by_cid.get(cid) or next((p for c, p in by_cid.items() if c.lower() == cid.lower()),
                                       None)
        data = part.get_payload(decode=True) if part is not None and not partial else None
        if part is None or not data or not _CID_OK.match(cid):
            missing += 1
            continue
        maintype, subtype = part.get_content_maintype(), part.get_content_subtype()
        name = _clean_filename(part.get_filename() or f"image{len(images) + 1}.{subtype}")
        images.append(ResolvedAttachment(name, maintype, subtype, data, "quoted_original", cid))

    sender = _people([str(v) for v in msg.get_all("From", [])])
    to = _people([str(v) for v in msg.get_all("To", [])])
    cc = _people([str(v) for v in msg.get_all("Cc", [])])
    subject = str(msg.get("Subject", ""))
    raw_date = str(msg.get("Date", "")).strip()
    try:
        dt = parsedate_to_datetime(raw_date) if raw_date else None
        if dt is not None and tz is not None and dt.tzinfo is not None:
            dt = dt.astimezone(tz)
        if dt is not None and style == "apple":
            # Apple Mail rounds to the nearest minute (20:50:54 shows as 20:51).
            dt = (dt + timedelta(seconds=30)).replace(second=0, microsecond=0)
    except (TypeError, ValueError, IndexError, OverflowError):
        dt = None
    esc = _html.escape

    if style == "outlook":
        when = _date_outlook(dt) if dt else raw_date
        fields = [("From", "; ".join(_person(*p) for p in sender)), ("Sent", when),
                  ("To", "; ".join(_person(*p) for p in to))]
        if cc:
            fields.append(("Cc", "; ".join(_person(*p) for p in cc)))
        fields.append(("Subject", subject))
        text = ("________________________________\n"
                + "\n".join(f"{k}: {v}" for k, v in fields) + "\n\n" + orig_text)
        head = "<br>\n".join(f"<b>{k}:</b> {esc(v)}" for k, v in fields)
        html = ('<hr style="display:inline-block;width:98%" tabindex="-1">\n'
                '<div id="divRplyFwdMsg" dir="ltr"><font face="Calibri, sans-serif" '
                f'style="font-size:11pt" color="#000000">{head}</font>\n<div>&nbsp;</div></div>\n'
                f"<div{cls}>{style_el}{inner}</div>")
    else:
        when = _date_apple(dt) if dt else raw_date
        who = _person(*sender[0]) if sender else "(unknown sender)"
        line = f"On {when}, {who} wrote:" if when else f"{who} wrote:"
        # As Apple Mail: "> " before every line, the attribution included and
        # followed by one "> " line; nested quotes get one "> " per level.
        lines = [line, ""] + (orig_text.split("\n") if orig_text else [])
        text = "\n".join(f"> {l}" for l in lines)
        html = (f'<div><div dir="ltr"><br><blockquote type="cite">{esc(line)}<br><br>'
                f'</blockquote></div><blockquote type="cite"><div dir="ltr"{cls}>{style_el}'
                f"{inner}</div></blockquote></div>")

    return ReplyQuote(message_id=mid if mid_ok else None,
                      references=" ".join(refs) if refs else None, subject=subject,
                      text=text, html=html, truncated=truncated, style=style,
                      inline_images=images, inline_images_missing=missing)


def add_quote(text: str, html: str | None, quote: ReplyQuote) -> tuple[str, str]:
    """The new text and HTML with the quote below the new content."""
    new_text = (text.rstrip() + "\n\n" + quote.text) if text.strip() else quote.text
    if quote.style == "apple":
        # Apple Mail's wrapper around the new content and the quote; styles
        # from a given html_body/css stay in the head.
        if html is None:
            inner, styles = text_to_html(text), ""
        else:
            head = re.search(r"<head[^>]*>(.*?)</head\s*>", html, re.I | re.S)
            styles = "".join(re.findall(r"<style\b[^>]*>.*?</style\s*>", head.group(1),
                                        re.I | re.S)) if head else ""
            inner = _body_inner(html).strip("\n")
        return new_text, apple_html(inner + quote.html, styles)
    base = html if html is not None else build_html(text_to_html(text), None)
    m = None
    for m in re.finditer(r"</body\s*>", base, re.I):
        pass
    if m:
        new_html = base[:m.start()] + quote.html + "\n" + base[m.start():]
    else:
        new_html = base + "\n" + quote.html
    return new_text, new_html
