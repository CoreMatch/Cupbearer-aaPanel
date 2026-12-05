from __future__ import annotations

import errno
import os
import signal
import time
from typing import Callable, Dict, Iterable, List

from .discovery import read_process, same_process
from .errors import CODE_STOP_TIMEOUT, GuardError
from .models import ProcessInfo


def _alive(pid: int, info: ProcessInfo, proc_root: str) -> bool:
    current = read_process(pid, proc_root)
    if current is None:
        return False
    if current.state == "Z":
        # 已退出但尚未被父进程回收；不能算存活，否则会误判 stop_timeout。
        return False
    if current.start_time != info.start_time:
        # pid 已被复用，不再视为原项目进程，避免误杀。
        return False
    return True


def _send(kill: Callable[[int, int], None], pid: int, sig: int) -> None:
    try:
        kill(pid, sig)
    except ProcessLookupError:
        return
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return
        raise


def stop_processes(
    pids: Iterable[int],
    infos: Dict[int, ProcessInfo],
    timeout: float,
    kill: Callable[[int, int], None] = os.kill,
    proc_root: str = "/proc",
    poll_interval: float = 0.05,
) -> None:
    """SIGTERM -> 轮询 -> SIGKILL -> 仍未退出则 stop_timeout。"""
    timeout = max(0.0, float(timeout))
    targets: List[int] = [pid for pid in pids if pid in infos]
    for pid in targets:
        _send(kill, pid, signal.SIGTERM)

    deadline = time.time() + timeout
    survivors = [pid for pid in targets if _alive(pid, infos[pid], proc_root)]
    while survivors and time.time() < deadline:
        time.sleep(poll_interval)
        survivors = [pid for pid in targets if _alive(pid, infos[pid], proc_root)]

    if not survivors:
        return

    for pid in survivors:
        _send(kill, pid, signal.SIGKILL)

    kill_wait = min(2.0, max(0.2, timeout))
    deadline = time.time() + kill_wait
    survivors = [pid for pid in survivors if _alive(pid, infos[pid], proc_root)]
    while survivors and time.time() < deadline:
        time.sleep(poll_interval)
        survivors = [pid for pid in survivors if _alive(pid, infos[pid], proc_root)]

    if survivors:
        raise GuardError(
            CODE_STOP_TIMEOUT,
            "进程在 SIGTERM/SIGKILL 后仍未退出，拒绝启动新进程",
            detail={"survivors": sorted(survivors), "timeout": timeout},
        )
