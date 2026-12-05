from __future__ import annotations

import fcntl
import os
import time

from .config import safe_name
from .errors import CODE_LOCKED, GuardError


class ProjectLock:
    """每项目一把非阻塞 flock；拿不到就显式返回 locked。"""

    def __init__(self, path: str, timeout: float = 0.0):
        self.path = path
        self.timeout = max(0.0, float(timeout))
        self._fd = None

    def acquire(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), mode=0o700, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.time() + self.timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._fd = fd
                return
            except BlockingIOError:
                if time.time() >= deadline:
                    os.close(fd)
                    raise GuardError(CODE_LOCKED, "项目正在被另一个重启请求占用")
                time.sleep(0.05)

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()
        return False


def project_lock_path(lock_dir: str, project_name: str) -> str:
    return os.path.join(lock_dir, "{}.lock".format(safe_name(project_name)))
