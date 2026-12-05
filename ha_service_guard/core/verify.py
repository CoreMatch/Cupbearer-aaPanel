from __future__ import annotations

import hashlib
import os
import time
import urllib.error
import urllib.request
from typing import Dict, Iterable, List, Optional, Set

from .discovery import discover, read_process
from .errors import (
    CODE_EXE_MISMATCH,
    CODE_HASH_MISMATCH,
    CODE_HEALTH_FAILED,
    CODE_PORT_NOT_OWNED,
    CODE_START_FAILED,
    GuardError,
)
from .models import DiscoveryResult, ProjectConfig

DELETED_SUFFIX = " (deleted)"


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_proc_exe(pid: int, proc_root: str = "/proc") -> str:
    path = os.path.join(proc_root, str(pid), "exe")
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        raise GuardError(CODE_START_FAILED, "无法读取 /proc/{}/exe: {}".format(pid, exc))


def verify_process(
    pid: int,
    expected_exe: str,
    expected_sha256: str,
    proc_root: str = "/proc",
):
    info = read_process(pid, proc_root)
    if info is None:
        raise GuardError(CODE_START_FAILED, "新进程不存在", detail={"pid": pid})
    if info.exe.endswith(DELETED_SUFFIX):
        raise GuardError(
            CODE_EXE_MISMATCH,
            "新进程的 exe 已被删除/替换",
            detail={"pid": pid, "exe": info.exe},
        )
    if os.path.realpath(info.exe) != os.path.realpath(expected_exe):
        raise GuardError(
            CODE_EXE_MISMATCH,
            "新进程 exe 路径与期望不一致",
            detail={"pid": pid, "exe": info.exe, "expected_exe": expected_exe},
        )
    actual = sha256_proc_exe(pid, proc_root)
    if actual.lower() != str(expected_sha256).lower():
        raise GuardError(
            CODE_HASH_MISMATCH,
            "新进程 exe 哈希与期望不一致",
            detail={"pid": pid, "actual": actual, "expected": expected_sha256},
        )
    return info


def _parse_proc_net(path: str, port: int) -> Set[str]:
    inodes: Set[str] = set()
    if not os.path.exists(path):
        return inodes
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return inodes
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        local = fields[1]
        state = fields[3]
        if state != "0A":
            continue
        if ":" not in local:
            continue
        try:
            local_port = int(local.rsplit(":", 1)[1], 16)
        except ValueError:
            continue
        if local_port == int(port):
            inodes.add(fields[9])
    return inodes


def listening_pids(port: int, proc_root: str = "/proc") -> Set[int]:
    inodes = set()
    for name in ("tcp", "tcp6"):
        inodes |= _parse_proc_net(os.path.join(proc_root, "net", name), port)
    if not inodes:
        return set()
    pids: Set[int] = set()
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return pids
    wanted = {"socket:[{}]".format(inode) for inode in inodes}
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target in wanted:
                pids.add(int(entry))
                break
    return pids


def verify_port(
    port: Optional[int],
    allowed_pids: Iterable[int],
    proc_root: str = "/proc",
    timeout: float = 0,
) -> List[int]:
    if not port:
        return []
    allowed = set(int(pid) for pid in allowed_pids)
    deadline = time.monotonic() + max(0, timeout)
    while True:
        owners = sorted(listening_pids(int(port), proc_root))
        if allowed.intersection(owners):
            return owners
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.1, remaining))
    raise GuardError(
        CODE_PORT_NOT_OWNED,
        "监听端口不属于新进程树",
        detail={"port": int(port), "owners": owners, "allowed": sorted(allowed)},
    )


def health_check(
    url: Optional[str],
    expected_status: int = 200,
    timeout: float = 10.0,
    poll_interval: float = 0.5,
) -> None:
    if not url:
        return
    deadline = time.monotonic() + max(0.0, float(timeout))
    last_error = ""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            with urllib.request.urlopen(url, timeout=min(2.0, remaining)) as response:
                code = int(getattr(response, "status", response.getcode()))
                if code == int(expected_status):
                    return
                last_error = "HTTP {}".format(code)
        except urllib.error.HTTPError as exc:
            if int(exc.code) == int(expected_status):
                return
            last_error = "HTTP {}".format(exc.code)
        except Exception as exc:  # noqa: BLE001 - 健康探测需要汇总网络错误
            last_error = str(exc)
        time.sleep(max(0.0, min(poll_interval, deadline - time.monotonic())))
    raise GuardError(
        CODE_HEALTH_FAILED,
        "健康探测失败",
        detail={"url": url, "expected_status": expected_status, "last_error": last_error},
    )


def wait_for_new_process(
    project: ProjectConfig,
    old_pids: Iterable[int],
    timeout: float,
    proc_root: str = "/proc",
    poll_interval: float = 0.1,
) -> DiscoveryResult:
    old = set(int(pid) for pid in old_pids)
    deadline = time.monotonic() + max(0.0, float(timeout))
    last_error: Optional[GuardError] = None
    while time.monotonic() < deadline:
        try:
            result = discover(project, proc_root)
        except GuardError as exc:
            last_error = exc
            time.sleep(poll_interval)
            continue
        if len(result.roots) > 1:
            raise GuardError(
                CODE_START_FAILED,
                "启动后出现多个独立进程树",
                detail={"roots": result.roots},
            )
        if result.roots and result.root_pid not in old:
            return result
        time.sleep(poll_interval)
    detail = {"timeout": timeout}
    if last_error is not None:
        detail["last_error"] = last_error.to_dict()
    raise GuardError(CODE_START_FAILED, "启动后未发现新进程", detail=detail)
