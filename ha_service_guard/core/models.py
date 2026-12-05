from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import parse_bool


def default_pid_file(project_name: str) -> str:
    return "/var/tmp/gopids/{}.pid".format(project_name)


@dataclass
class ProjectConfig:
    """从面板 Go 项目配置映射出来的最小运行视图。"""

    name: str
    exe: str
    cmd: str
    path: str
    run_user: str = "root"
    pid_file: Optional[str] = None
    port: Optional[int] = None
    env_file: Optional[str] = None
    env: Dict[str, str] = field(default_factory=dict)
    log_file: Optional[str] = None
    is_power_on: bool = False

    def __post_init__(self):
        if not self.pid_file:
            self.pid_file = default_pid_file(self.name)


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    exe: str
    cmdline: List[str]
    start_time: int
    cwd: str = ""
    state: str = ""


@dataclass
class DiscoveryResult:
    pids: List[int]
    infos: Dict[int, ProcessInfo]
    roots: List[int]
    pid_file_pid: Optional[int]
    pid_file_state: str
    reconciled: bool = False
    stale_pid_file: bool = False

    @property
    def root_pid(self) -> Optional[int]:
        return self.roots[0] if len(self.roots) == 1 else None


@dataclass
class RestartRequest:
    project: str
    expected_exe: str
    expected_sha256: str
    request_id: str
    stop_timeout_seconds: float = 15.0
    start_timeout_seconds: float = 20.0
    health_url: Optional[str] = None
    health_expect_status: int = 200
    dry_run: bool = False
    start_mode: str = "panel"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RestartRequest":
        return cls(
            project=str(data.get("project", "")),
            expected_exe=str(data.get("expected_exe", "")),
            expected_sha256=str(data.get("expected_sha256", "")),
            request_id=str(data.get("request_id", "")),
            stop_timeout_seconds=float(data.get("stop_timeout_seconds", 15.0)),
            start_timeout_seconds=float(data.get("start_timeout_seconds", 20.0)),
            health_url=(str(data["health_url"]) if data.get("health_url") else None),
            health_expect_status=int(data.get("health_expect_status", 200)),
            dry_run=parse_bool(data.get("dry_run", False)),
            start_mode=str(data.get("start_mode", "panel")),
        )


@dataclass
class Step:
    name: str
    ok: bool
    detail: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class RestartResult:
    status: bool
    code: str
    message: str
    data: Dict[str, Any] = field(default_factory=dict)

    def to_envelope(self) -> dict:
        payload = dict(self.data)
        payload["code"] = self.code
        return {"status": bool(self.status), "msg": self.message, "data": payload}

    def to_cache(self) -> dict:
        return {
            "status": bool(self.status),
            "code": self.code,
            "message": self.message,
            "data": self.data,
        }

    @classmethod
    def from_cache(cls, data: Dict[str, Any]) -> "RestartResult":
        return cls(
            status=bool(data.get("status")),
            code=str(data.get("code", "")),
            message=str(data.get("message", "")),
            data=dict(data.get("data") or {}),
        )


def project_exe_realpath(project: ProjectConfig) -> str:
    return os.path.realpath(project.exe)
