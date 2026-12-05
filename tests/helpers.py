from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from typing import List

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(TESTS_DIR), "ha_service_guard")
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

from core.config import PluginConfig, ensure_plugin_dirs  # noqa: E402
from core.errors import GuardError  # noqa: E402
from core.launchers import write_pid_file  # noqa: E402
from core.models import ProjectConfig  # noqa: E402
from core.verify import sha256_file  # noqa: E402


def copy_binary(tmpdir: str, name: str, source: str = None) -> str:
    source = source or shutil.which("sleep") or "/bin/sleep"
    target = os.path.join(tmpdir, name)
    shutil.copy2(source, target)
    os.chmod(target, 0o755)
    return target


def start_process(argv: List[str], cwd: str = None) -> subprocess.Popen:
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    deadline = time.time() + 5
    while time.time() < deadline:
        if os.path.exists("/proc/{}".format(proc.pid)):
            return proc
        time.sleep(0.02)
    raise RuntimeError("process did not start: {}".format(argv))


def kill_process(proc: subprocess.Popen) -> None:
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001
        pass


def write_pid(path: str, pid: int) -> None:
    write_pid_file(path, pid)


class StaticProvider:
    def __init__(self, project: ProjectConfig):
        self.project = project

    def get(self, name: str) -> ProjectConfig:
        if name != self.project.name:
            raise GuardError("not_found", "project not found")
        return self.project

    def list(self):
        return [self.project]

    def self_test(self):
        return {"ok": True, "projects": 1}


class SpyLauncher:
    def __init__(self):
        self.calls = 0
        self.error = None

    def start(self, project):
        self.calls += 1
        if self.error:
            raise self.error
        return None


def make_config(tmpdir: str, allowlist=None) -> PluginConfig:
    cfg = PluginConfig(
        http_enabled=False,
        ip_allowlist=["127.0.0.1"],
        project_allowlist=list(allowlist or ["demo"]),
        secret="test-secret",
        stop_timeout_seconds=1.0,
        start_timeout_seconds=2.0,
        run_dir=os.path.join(tmpdir, "run"),
        log_dir=os.path.join(tmpdir, "logs"),
    )
    ensure_plugin_dirs(cfg)
    return cfg


def make_project(tmpdir: str, exe: str, cmd: str = None, port=None) -> ProjectConfig:
    return ProjectConfig(
        name="demo",
        exe=exe,
        cmd=cmd or "{} 300".format(exe),
        path=tmpdir,
        run_user="root",
        pid_file=os.path.join(tmpdir, "demo.pid"),
        port=port,
    )


def unique_request_id() -> str:
    return "test-{}".format(uuid.uuid4().hex)


class TempDirMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name
        self._procs = []

    def tearDown(self):
        for proc in self._procs:
            kill_process(proc)
        self._tmp.cleanup()

    def spawn(self, argv, cwd=None):
        proc = start_process(argv, cwd=cwd)
        self._procs.append(proc)
        return proc
