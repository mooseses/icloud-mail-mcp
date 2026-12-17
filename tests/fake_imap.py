"""An in-memory IMAP server behind imaplib's real client code, for offline tests.

``make_conn(server_module, store)`` returns a connection whose class is
``Fake(server.GuardedIMAP, FakeWire)``: every command goes through the
server's own guard first, then through imaplib's own high-level methods
(select, uid, append, expunge, ...), and only the network is replaced.
"""

from __future__ import annotations

import imaplib
import re


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        return s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


def _uids(text: str) -> list[int]:
    out: list[int] = []
    for piece in text.split(","):
        if ":" in piece:
            a, b = piece.split(":", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(piece))
    return out


class Store:
    """Mailboxes with messages: {name: {"flags": [...], "uidnext": n, "msgs": {uid: {...}}}}."""

    def __init__(self, boxes: dict[str, list[str]], caps: str = "IMAP4rev1 UIDPLUS MOVE"):
        self.boxes = {name: {"flags": list(flags), "uidnext": 1, "msgs": {}}
                      for name, flags in boxes.items()}
        self.caps = caps
        self.commands: list[tuple[str, tuple]] = []

    def add(self, box: str, raw: bytes, flags=()) -> int:
        b = self.boxes[box]
        uid = b["uidnext"]
        b["uidnext"] += 1
        b["msgs"][uid] = {"raw": raw, "flags": set(flags)}
        return uid

    def uids(self, box: str) -> list[int]:
        return sorted(self.boxes[box]["msgs"])

    def raw(self, box: str, uid: int) -> bytes:
        return self.boxes[box]["msgs"][uid]["raw"]


class FakeWire(imaplib.IMAP4):
    store: Store

    def __init__(self, *args, **kwargs):  # no network
        self.debug = 0
        self.state = "AUTH"
        self.literal = None
        self.tagged_commands = {}
        self.untagged_responses = {}
        self.continuation_response = ""
        self.is_readonly = False
        self.tagnum = 0
        self._tls_established = False
        self._encoding = "ascii"
        self.utf8_enabled = False
        self.capabilities = tuple(self.store.caps.upper().split())
        self._results: dict[str, tuple] = {}
        self.selected: str | None = None

    def shutdown(self):
        pass

    # imaplib calls _command, then _command_complete with the tag.
    def _command(self, name, *args):
        args = tuple(a for a in args if a is not None)
        self.store.commands.append((str(name).upper(), tuple(self._s(a) for a in args)))
        self.tagnum += 1
        tag = f"T{self.tagnum}"
        self._results[tag] = self._exec(str(name).upper(), [self._s(a) for a in args])
        return tag

    def _command_complete(self, name, tag):
        typ, data = self._results.pop(tag)
        if typ == "BAD":
            raise self.error(f"{name} command error: {typ} {data}")
        return typ, data

    @staticmethod
    def _s(a) -> str:
        return a.decode() if isinstance(a, (bytes, bytearray)) else str(a)

    def _put(self, key: str, value) -> None:
        self.untagged_responses.setdefault(key, []).append(value)

    # ------------------------------------------------------------------
    def _exec(self, cmd: str, args: list[str]) -> tuple:
        st = self.store
        if cmd in ("LOGOUT", "NOOP"):
            return "OK", [b"done"]
        if cmd == "CAPABILITY":
            self._put("CAPABILITY", st.caps.encode())
            return "OK", [b"done"]
        if cmd == "LIST":
            for name, b in st.boxes.items():
                self._put("LIST", f'({" ".join(b["flags"])}) "/" "{name}"'.encode())
            return "OK", [b"done"]
        if cmd in ("SELECT", "EXAMINE"):
            name = _unquote(args[0])
            if name not in st.boxes:
                return "NO", [b"no such mailbox"]
            self.selected = name
            self.ro = cmd == "EXAMINE"
            self._put("EXISTS", str(len(st.boxes[name]["msgs"])).encode())
            return "OK", [b"selected"]
        if cmd == "APPEND":
            name = _unquote(args[0])
            flags = args[1].strip("()").split() if len(args) > 1 and args[1].startswith("(") else []
            raw, self.literal = self.literal, None
            uid = st.add(name, bytes(raw), flags)
            if "UIDPLUS" in st.caps.upper():
                self._put("APPENDUID", f"1 {uid}".encode())
                return "OK", [f"[APPENDUID 1 {uid}] APPEND completed".encode()]
            return "OK", [b"APPEND completed"]
        if cmd == "EXPUNGE":
            self._need_rw()
            box = st.boxes[self.selected]["msgs"]
            for uid in [u for u, m in box.items() if "\\Deleted" in m["flags"]]:
                del box[uid]
            return "OK", [b"expunged"]
        if cmd == "UID":
            return self._uid(args[0].upper(), args[1:])
        return "BAD", [f"unknown {cmd}".encode()]

    def _need_rw(self):
        if self.selected is None or getattr(self, "ro", True):
            raise AssertionError("change attempted without a read-write SELECT")

    def _uid(self, sub: str, args: list[str]) -> tuple:
        st = self.store
        box = st.boxes[self.selected]["msgs"]
        if sub == "SEARCH":
            crit = [a for a in args]
            if crit[:2] == ["CHARSET", "UTF-8"]:
                crit = crit[2:]
            found = sorted(box)
            if "DELETED" in crit:
                found = [u for u in found if "\\Deleted" in box[u]["flags"]]
            if "HEADER" in crit:
                i = crit.index("HEADER")
                field, value = crit[i + 1], _unquote(crit[i + 2])
                found = [u for u in found
                         if re.search(rf"^{field}:\s*{re.escape(value)}\s*$",
                                      box[u]["raw"].decode(errors="replace"), re.I | re.M)]
            self._put("SEARCH", " ".join(map(str, found)).encode())
            return "OK", [b"done"]
        uids = [u for u in _uids(args[0]) if u in box]
        if sub == "FETCH":
            spec = args[1].upper()
            for u in uids:
                m = box[u]
                flags = " ".join(sorted(m["flags"]))
                if "HEADER.FIELDS" in spec:
                    head = m["raw"].split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                    self._put("FETCH", (f"1 (UID {u} FLAGS ({flags}) BODY[HEADER] {{{len(head)}}}".encode(), head))
                    self._put("FETCH", b")")
                elif "BODY.PEEK[]" in spec:
                    self._put("FETCH", (f"1 (UID {u} BODY[] {{{len(m['raw'])}}}".encode(), m["raw"]))
                    self._put("FETCH", b")")
                else:
                    self._put("FETCH", f"1 (UID {u} FLAGS ({flags}) RFC822.SIZE {len(m['raw'])})".encode())
            return "OK", [b"done"]
        if sub == "STORE":
            self._need_rw()
            flags = args[2].strip("()").split()
            for u in uids:
                box[u]["flags"].update(flags)
            return "OK", [b"stored"]
        if sub == "EXPUNGE":
            self._need_rw()
            for u in uids:
                if "\\Deleted" in box[u]["flags"]:
                    del box[u]
            return "OK", [b"expunged"]
        if sub in ("COPY", "MOVE"):
            if sub == "MOVE":
                self._need_rw()
            dest = _unquote(args[1])
            if dest not in st.boxes:
                return "NO", [b"no such mailbox"]
            new = [st.add(dest, box[u]["raw"], box[u]["flags"] - {"\\Deleted"}) for u in uids]
            if sub == "MOVE":
                for u in uids:
                    del box[u]
            if "UIDPLUS" in st.caps.upper() and uids:
                code = f"1 {','.join(map(str, uids))} {','.join(map(str, new))}"
                self._put("COPYUID", code.encode())
                if sub == "COPY":
                    return "OK", [f"[COPYUID {code}] COPY completed".encode()]
            return "OK", [b"done"]
        return "BAD", [f"unknown UID {sub}".encode()]


def make_conn(server_module, store: Store):
    # IMAP4_SSL.__init__ would open a socket, so FakeWire's runs instead.
    cls = type("Fake", (server_module.GuardedIMAP, FakeWire),
               {"store": store, "__init__": FakeWire.__init__})
    return cls()
