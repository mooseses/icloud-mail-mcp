"""The state of the login to the mail account, in one small file for the alert script of the NAS.

DATA_DIR/login-status contains one line: a state, a space and the time of the report (UTC). The file never contains an
address, a password or an answer of the server. The file is not reachable over HTTP.
"""

from __future__ import annotations

import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("login-status")

REPORT_SECONDS = 900  # An unchanged state is written again after this time, as a sign that the check is active.
STEP_SECONDS = 30


class LoginStatus:
    def __init__(self, folder: Path) -> None:
        self.path = folder / "login-status"
        self._last: tuple[str, float] | None = None

    def report(self, state: str) -> None:
        """Write the state if it changed or if the last report is older than REPORT_SECONDS."""
        now = time.monotonic()
        if self._last and self._last[0] == state and now - self._last[1] < REPORT_SECONDS:
            return
        line = f"{state} {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".login-status-")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(line)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        if self._last is None or self._last[0] != state:
            log.info("The state of the login is now: %s", state)
        self._last = (state, now)


def watch(folder: Path, state: Callable[[], str]) -> threading.Thread:
    """Report state() regularly from a daemon thread. An error in one round does not end the thread."""
    status = LoginStatus(folder)

    def run() -> None:
        failed = None
        while True:
            try:
                status.report(state())
                failed = None
            except Exception as exc:
                if failed != type(exc):
                    log.warning("The state of the login could not be reported: %s", type(exc).__name__)
                failed = type(exc)
            time.sleep(STEP_SECONDS)

    thread = threading.Thread(target=run, name="login-status", daemon=True)
    thread.start()
    return thread
