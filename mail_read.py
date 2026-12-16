"""Reading the content of attachments and inline images (read-only).

Everything here works on bytes that were already fetched with EXAMINE and
BODY.PEEK; nothing in this module talks to the mail server. All content is
untrusted: the caller wraps text in the untrusted-data note, and images are
returned as images only (they are never interpreted or executed here).
"""

from __future__ import annotations

import email.message
import io
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any
from xml.etree import ElementTree

from mail_compose import attachment_parts, html_to_text

# Images: Claude accepts JPEG, PNG, GIF and WebP up to about 5 MB, and it
# scales anything larger than about 1568 px down anyway. Larger pictures are
# therefore reduced here, which also keeps the response small.
IMAGE_MAX_EDGE = 1568
IMAGE_MAX_BYTES = 3_500_000          # after re-encoding; base64 stays under 5 MB
IMAGE_MAX_PIXELS = 40_000_000        # refuse decompression bombs (about 120 MB decoded)
DIRECT_IMAGE_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp"}

PDF_MAX_PAGES = 100
PDF_SCAN_IMAGES = 3                  # page images returned for a scanned PDF
DOCX_MAX_XML_BYTES = 20 * 1024 * 1024  # uncompressed document.xml (zip-bomb guard)

TEXT_TYPES = {"application/json", "application/xml", "application/csv",
              "application/x-csv", "application/rtf", "application/x-sh",
              "application/javascript", "application/x-yaml", "application/yaml",
              "application/ics", "application/x-ndjson"}
TEXT_EXTENSIONS = {".txt", ".csv", ".tsv", ".md", ".json", ".xml", ".ics", ".vcf",
                   ".log", ".yaml", ".yml", ".html", ".htm", ".eml", ".ini", ".cfg"}
DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


class ReadError(Exception):
    """A user-facing reason why a part cannot be read."""


@dataclass
class PartContent:
    """What read_attachment returns for one part."""
    meta: dict[str, Any]
    text: str | None = None
    text_truncated: bool = False
    images: list[tuple[bytes, str]] = field(default_factory=list)  # (data, "jpeg"/"png"/...)
    notes: list[str] = field(default_factory=list)


def inline_image_parts(msg: email.message.Message) -> list[email.message.Message]:
    """Images shown inside the HTML body (cid:), which are not listed as attachments."""
    listed = {id(p) for p in attachment_parts(msg)}
    out = []
    for part in msg.walk():
        if part.is_multipart() or id(part) in listed:
            continue
        if part.get_content_maintype() == "image":
            out.append(part)
    return out


def _cid(part: email.message.Message) -> str:
    return (part.get("Content-ID") or "").strip().strip("<>").strip()


def inline_image_summary(msg: email.message.Message) -> list[dict[str, Any]]:
    out = []
    for part in inline_image_parts(msg):
        payload = part.get_payload(decode=True) or b""
        out.append({"cid": _cid(part) or None, "content_type": part.get_content_type(),
                    "size_bytes": len(payload)})
    return out


def select_part(msg: email.message.Message, index: int | None, filename: str | None,
                cid: str | None) -> tuple[email.message.Message, dict[str, Any]]:
    """Pick exactly one attachment (by index or filename) or inline image (by cid)."""
    given = sum(x is not None and x != "" for x in (index, filename, cid))
    if given != 1:
        raise ReadError("Give exactly one of index, filename or cid "
                        "(read_message lists them under attachments and inline_images)")
    if cid:
        want = cid.strip()
        if want.lower().startswith("cid:"):
            want = want[4:]
        want = want.strip().strip("<>").strip()
        for part in inline_image_parts(msg) + attachment_parts(msg):
            if _cid(part) and _cid(part) == want:
                return part, {"cid": want}
        raise ReadError(f"No inline image with cid {want!r} in this message")
    parts = attachment_parts(msg)
    if index is not None:
        if not 0 <= int(index) < len(parts):
            raise ReadError(f"Attachment index {index} does not exist "
                            f"(this message has {len(parts)} attachment(s))")
        return parts[int(index)], {"index": int(index)}
    matches = [i for i, p in enumerate(parts) if (p.get_filename() or "") == filename]
    if not matches:
        names = [p.get_filename() or "(unnamed)" for p in parts]
        raise ReadError(f"No attachment named {filename!r}; the attachments are {names}")
    if len(matches) > 1:
        raise ReadError(f"Several attachments are named {filename!r}; use index "
                        f"(one of {matches})")
    return parts[matches[0]], {"index": matches[0]}


# --------------------------------------------------------------------------
# Images
# --------------------------------------------------------------------------

def prepare_image(data: bytes, content_type: str) -> tuple[bytes, str, str | None]:
    """Return (bytes, format, note). Small JPEG/PNG/GIF/WebP pass through unchanged;
    anything larger or in another format is decoded and re-encoded with Pillow."""
    try:
        from PIL import Image as PILImage
    except ImportError:  # pragma: no cover
        PILImage = None

    fmt = content_type.split("/", 1)[1].lower()
    if content_type in DIRECT_IMAGE_TYPES and len(data) <= IMAGE_MAX_BYTES and PILImage is None:
        return data, fmt, None
    if PILImage is None:  # pragma: no cover
        raise ReadError(f"{content_type} images of this size cannot be shown (Pillow missing)")

    PILImage.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
    try:
        img = PILImage.open(io.BytesIO(data))
        w, h = img.size
        if w * h > IMAGE_MAX_PIXELS:
            raise ReadError(f"The image is too large to decode safely ({w}x{h} pixels)")
        if (content_type in DIRECT_IMAGE_TYPES and len(data) <= IMAGE_MAX_BYTES
                and max(w, h) <= IMAGE_MAX_EDGE):
            return data, fmt, None
        if img.format == "JPEG":
            img.draft("RGB", (IMAGE_MAX_EDGE, IMAGE_MAX_EDGE))  # decode at reduced size
        img.load()
        img.thumbnail((IMAGE_MAX_EDGE, IMAGE_MAX_EDGE))
        has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
        out = io.BytesIO()
        if has_alpha:
            img.convert("RGBA").save(out, "PNG", optimize=True)
            new_fmt = "png"
        else:
            img.convert("RGB").save(out, "JPEG", quality=85)
            new_fmt = "jpeg"
        result = out.getvalue()
        if len(result) > IMAGE_MAX_BYTES:
            raise ReadError("The image is still too large after scaling it down")
        return result, new_fmt, f"scaled from {w}x{h} to {img.size[0]}x{img.size[1]} for viewing"
    except ReadError:
        raise
    except PILImage.DecompressionBombError:
        raise ReadError("The image is too large to decode safely") from None
    except Exception as exc:  # Pillow raises many types for broken or hostile files
        raise ReadError(f"The image could not be decoded ({type(exc).__name__})") from None


# --------------------------------------------------------------------------
# Documents
# --------------------------------------------------------------------------

def _decode_text(data: bytes, charset: str | None) -> str:
    for cs in (charset, "utf-8", "cp1252", "latin-1"):
        if not cs:
            continue
        try:
            return data.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def pdf_content(data: bytes, max_chars: int) -> tuple[str, list[tuple[bytes, str]], list[str]]:
    from pypdf import PdfReader
    notes: list[str] = []
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")
            except Exception:
                ok = 0
            if not ok:
                raise ReadError("The PDF is protected by a password and cannot be read")
        pages = reader.pages
        total = len(pages)
    except ReadError:
        raise
    except Exception as exc:
        raise ReadError(f"The PDF could not be opened ({type(exc).__name__})") from None

    chunks: list[str] = []
    length = 0
    for n in range(min(total, PDF_MAX_PAGES)):
        try:
            t = pages[n].extract_text() or ""
        except Exception:
            t = ""
            notes.append(f"page {n + 1}: text could not be extracted")
        chunks.append(f"--- page {n + 1} ---\n{t.strip()}")
        length += len(t)
        if length > max_chars:
            break
    if total > PDF_MAX_PAGES:
        notes.append(f"only the first {PDF_MAX_PAGES} of {total} pages were read")
    text = "\n\n".join(chunks)

    images: list[tuple[bytes, str]] = []
    if len(re.sub(r"--- page \d+ ---|\s", "", text)) < 20:
        # Probably a scan: return the page images so that they can be looked at.
        notes.append("the PDF has almost no text layer (probably scanned); "
                     f"up to {PDF_SCAN_IMAGES} page images are returned instead")
        for n in range(min(total, PDF_MAX_PAGES)):
            try:
                for im in pages[n].images:
                    ctype = "image/" + (im.name.rsplit(".", 1)[-1].lower().replace("jpg", "jpeg")
                                        if "." in im.name else "png")
                    try:
                        images.append(prepare_image(im.data, ctype)[:2])
                    except ReadError:
                        continue
                    break  # one image per page
            except Exception:
                continue
            if len(images) >= PDF_SCAN_IMAGES:
                break
    return text, images, notes


_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def docx_text(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > DOCX_MAX_XML_BYTES:
                raise ReadError("The document is too large to read")
            xml = z.read(info)
    except ReadError:
        raise
    except Exception as exc:
        raise ReadError(f"The Word document could not be opened ({type(exc).__name__})") from None
    if b"<!DOCTYPE" in xml[:2000] or b"<!ENTITY" in xml[:20000]:
        raise ReadError("The Word document contains XML entity declarations and was refused")
    root = ElementTree.fromstring(xml)
    paras = []
    for p in root.iter(_W + "p"):
        bits = []
        for node in p.iter():
            if node.tag == _W + "t" and node.text:
                bits.append(node.text)
            elif node.tag == _W + "tab":
                bits.append("\t")
            elif node.tag in (_W + "br", _W + "cr"):
                bits.append("\n")
        paras.append("".join(bits))
    return "\n".join(paras).strip()


def read_part(part: email.message.Message, max_chars: int) -> PartContent:
    payload = part.get_payload(decode=True) or b""
    ctype = part.get_content_type()
    filename = part.get_filename() or "(unnamed)"
    ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
    pc = PartContent(meta={"filename": filename, "content_type": ctype,
                           "size_bytes": len(payload)})

    if ctype == "application/octet-stream" and ext:
        # Many mailers send everything as octet-stream; fall back to the extension.
        ctype = {".pdf": "application/pdf", ".docx": DOCX_TYPE, ".png": "image/png",
                 ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
                 ".webp": "image/webp"}.get(ext, "text/plain" if ext in TEXT_EXTENSIONS else ctype)

    if part.get_content_maintype() == "image" or ctype.startswith("image/"):
        if ctype in ("image/svg+xml",):
            pc.text = _decode_text(payload, part.get_content_charset())
            pc.notes.append("SVG is shown as its source text, not rendered")
        else:
            data, fmt, note = prepare_image(payload, ctype)
            pc.images.append((data, fmt))
            if note:
                pc.notes.append(note)
    elif ctype == "application/pdf":
        pc.text, pc.images, pc.notes = pdf_content(payload, max_chars)
    elif ctype == DOCX_TYPE:
        pc.text = docx_text(payload)
    elif ctype == "text/html" or ext in (".html", ".htm"):
        pc.text = html_to_text(_decode_text(payload, part.get_content_charset()))
    elif ctype.startswith("text/") or ctype in TEXT_TYPES or ext in TEXT_EXTENSIONS:
        pc.text = _decode_text(payload, part.get_content_charset())
    else:
        raise ReadError(f"Reading {ctype} files is not supported; supported are images, "
                        "PDF, Word (.docx), HTML and text formats such as CSV, JSON and ICS")

    if pc.text is not None and len(pc.text) > max_chars:
        pc.text = pc.text[:max_chars]
        pc.text_truncated = True
    return pc
