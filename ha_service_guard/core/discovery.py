from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from .errors import (
    CODE_PID_AMBIGUOUS,
    CODE_PID_MISMATCH,
    GuardError,
)
from .models import DiscoveryResult, ProcessInfo, ProjectConfig

DELETED_SUFFIX = " (deleted)"


def strip_deleted(exe: str) -> str:
    if exe and exe.endswith(DELETED_SUFFIX):
        return exe[: -len(DELETED_SUFFIX)]
    return exe


def read_process(pid: int, proc_root: str = "/proc") -> Optional[ProcessInfo]:
    base = os.path.join(proc_root, str(pid))
    try:
        with open(os.path.join(base, "stat"), "r", encoding="utf-8", errors="replace") as fh:
            stat_line = fh.read()
    except OSError:
        return None
    right = stat_line.rfind(")")
    if right < 0:
        return None
    fields = stat_line[right + 2 :].split()
    try:
        state = str(fields[0])
        ppid = int(fields[1])
        start_time = int(fields[19])
    except (IndexError, ValueError):
        return None
    try:
        exe = os.readlink(os.path.join(base, "exe"))
    except OSError:
        exe = ""
    try:
        with open(os.path.join(base, "cmdline"), "rb") as fh:
            raw = fh.read()
        cmdline = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    except OSError:
        cmdline = []
    try:
        cwd = os.readlink(os.path.join(base, "cwd"))
    except OSError:
        cwd = ""
    return ProcessInfo(
        pid=int(pid),
        ppid=ppid,
        exe=exe,
        cmdline=cmdline,
        start_time=start_time,
        cwd=cwd,
        state=state,
    )


def list_processes(proc_root: str = "/proc") -> Dict[int, ProcessInfo]:
    result: Dict[int, ProcessInfo] = {}
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return result
    for entry in entries:
        if not entry.isdigit():
            continue
        info = read_process(int(entry), proc_root)
        if info is not None:
            result[info.pid] = info
    return result


def read_pid_file(path: Optional[str]) -> Tuple[Optional[int], str]:
    if not path:
        return None, "missing"
    if not os.path.exists(path):
        return None, "missing"
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read().strip()
    except OSError:
        return None, "invalid"
    if not raw:
        return None, "invalid"
    try:
        pid = int(raw.split()[0])
    except (IndexError, ValueError):
        return None, "invalid"
    if pid <= 0:
        return None, "invalid"
    return pid, "present"


def _release_executable(path: str, releases: str, binary: str) -> bool:
    version_dir, name = os.path.split(path)
    parent, version = os.path.split(version_dir)
    return parent == releases and version not in ("", ".", "..") and name == binary


def _managed_releases(configured: str, expected_real: str) -> Optional[str]:
    current, binary = os.path.split(configured)
    if os.path.basename(current) != "current":
        return None
    releases = os.path.join(os.path.realpath(os.path.dirname(current)), "releases")
    if _release_executable(expected_real, releases, binary):
        return releases
    return None


def owns_process(info: ProcessInfo, expected_real: str, releases: Optional[str]) -> bool:
    if not info.exe or info.state == "Z":
        return False
    executable = strip_deleted(info.exe)
    if executable == expected_real:
        return True
    # /proc/<pid>/exe retains its release path after current is switched.
    return releases is not None and _release_executable(executable, releases, os.path.basename(expected_real))


def _descendants(root: int, all_procs: Dict[int, ProcessInfo]) -> List[int]:
    children: Dict[int, List[int]] = {}
    for info in all_procs.values():
        children.setdefault(info.ppid, []).append(info.pid)
    result: List[int] = []
    stack = [root]
    seen = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        result.append(pid)
        for child in children.get(pid, []):
            if child not in seen:
                stack.append(child)
    return sorted(result)


def discover(
    project: ProjectConfig,
    proc_root: str = "/proc",
    snapshot: Optional[Dict[int, ProcessInfo]] = None,
) -> DiscoveryResult:
    expected_real = os.path.realpath(project.exe)
    releases = _managed_releases(project.exe, expected_real)
    all_procs = snapshot if snapshot is not None else list_processes(proc_root)
    pid_file_pid, pid_file_state = read_pid_file(project.pid_file)

    if pid_file_pid is not None:
        info = all_procs.get(pid_file_pid)
        if info is not None and info.state != "Z" and not owns_process(info, expected_real, releases):
            raise GuardError(
                CODE_PID_MISMATCH,
                "pid 文件指向的进程不属于项目，拒绝 kill",
                detail={
                    "pid": pid_file_pid,
                    "exe": info.exe,
                    "cmdline": info.cmdline,
                    "pid_file": project.pid_file,
                },
            )

    matched = {
        pid: info
        for pid, info in all_procs.items()
        if pid != os.getpid() and owns_process(info, expected_real, releases)
    }
    if pid_file_pid == os.getpid() and pid_file_pid in all_procs:
        raise GuardError(
            CODE_PID_MISMATCH,
            "pid 文件指向的进程无法确认归属",
            detail={"pid": pid_file_pid, "pid_file": project.pid_file},
        )

    roots = sorted(pid for pid, info in matched.items() if info.ppid not in matched)
    if len(roots) > 1:
        raise GuardError(
            CODE_PID_AMBIGUOUS,
            "发现多个独立的项目进程树，拒绝盲目停止/启动",
            detail={"roots": roots},
        )

    if roots:
        root = roots[0]
        pids = _descendants(root, all_procs)
        infos = {pid: all_procs[pid] for pid in pids if pid in all_procs}
    else:
        pids = []
        infos = {}

    stale = pid_file_state in ("missing", "invalid")
    if pid_file_pid is not None and pid_file_pid not in matched:
        stale = True
    reconciled = bool(pids) and (pid_file_pid is None or pid_file_pid not in matched)

    return DiscoveryResult(
        pids=pids,
        infos=infos,
        roots=roots,
        pid_file_pid=pid_file_pid,
        pid_file_state=pid_file_state,
        reconciled=reconciled,
        stale_pid_file=stale,
    )


def same_process(pid: int, start_time: int, proc_root: str = "/proc") -> bool:
    info = read_process(pid, proc_root)
    if info is None:
        return False
    return info.start_time == start_time


def remove_pid_file(path: Optional[str]) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    except OSError:
        return
