from __future__ import annotations

import dataclasses
import os
import re
import time
from typing import Any, Dict, Optional

from .audit import AuditLog
from .config import PluginConfig, params_hash
from .discovery import discover, remove_pid_file, strip_deleted
from .errors import (
    CODE_ALREADY_CURRENT,
    CODE_EXE_MISMATCH,
    CODE_HASH_MISMATCH,
    CODE_INVALID_REQUEST,
    CODE_LOCKED,
    CODE_OK,
    CODE_PID_MISSING_RECONCILED,
    CODE_START_FAILED,
    GuardError,
)
from .launchers import NativeLauncher, PanelLauncher
from .lock import ProjectLock, project_lock_path
from .models import RestartRequest, RestartResult, Step
from .results import ResultCache
from .stopper import stop_processes
from .verify import (
    health_check,
    sha256_file,
    verify_port,
    verify_process,
    wait_for_new_process,
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class RestartOrchestrator:
    def __init__(
        self,
        provider,
        cfg: PluginConfig,
        launcher=None,
        proc_root: str = "/proc",
        audit: Optional[AuditLog] = None,
        cache: Optional[ResultCache] = None,
    ):
        self.provider = provider
        self.cfg = cfg
        self.launcher = launcher or PanelLauncher()
        self.proc_root = proc_root
        self.audit = audit or AuditLog(cfg.audit_path)
        self.cache = cache or ResultCache(cfg.result_dir)

    # 可注入点：测试替换为假进程/假 kill/假启动器。
    discover_fn = staticmethod(discover)
    stop_fn = staticmethod(stop_processes)
    verify_fn = staticmethod(verify_process)
    port_fn = staticmethod(verify_port)
    health_fn = staticmethod(health_check)
    wait_fn = staticmethod(wait_for_new_process)

    def restart(self, req: RestartRequest) -> RestartResult:
        return self._run(req, force=True, use_cache=True)

    def ensure(self, req: RestartRequest) -> RestartResult:
        return self._run(req, force=False, use_cache=True)

    def dry_run(self, req: RestartRequest) -> RestartResult:
        req.dry_run = True
        return self._run(req, force=False, use_cache=False)

    def list_projects(self) -> list:
        result = []
        projects = self.provider.list()
        for project in projects:
            item = {
                "name": project.name,
                "allowlisted": project.name in self.cfg.project_allowlist,
                "exe": project.exe,
                "port": project.port,
                "pid_file": project.pid_file,
            }
            try:
                found = self.discover_fn(project, self.proc_root)
                item.update(
                    {
                        "status": "running" if found.roots else "stopped",
                        "pids": found.pids,
                        "pid_file_state": found.pid_file_state,
                        "reconciled": found.reconciled,
                    }
                )
            except GuardError as exc:
                item.update({"status": "error", "code": exc.code, "message": exc.message})
            result.append(item)
        return result

    def _run(self, req: RestartRequest, force: bool, use_cache: bool) -> RestartResult:
        ctx: Dict[str, Any] = {
            "project": req.project,
            "request_id": req.request_id,
            "steps": [],
        }
        try:
            self._validate_request(req)
        except GuardError as exc:
            return self._failure(exc.code, exc.message, ctx, exc.detail, audit=True)

        ph = params_hash(dataclasses.asdict(req))
        if use_cache:
            try:
                cached = self.cache.get(req.request_id, ph)
            except GuardError as exc:
                return self._failure(exc.code, exc.message, ctx, exc.detail, audit=True)
            if cached:
                result = RestartResult.from_cache(cached)
                self._audit(req, result, cached=True)
                return result

        lock_path = project_lock_path(self.cfg.lock_dir, req.project)
        try:
            with ProjectLock(lock_path):
                if use_cache:
                    cached = self.cache.get(req.request_id, ph)
                    if cached:
                        result = RestartResult.from_cache(cached)
                        self._audit(req, result, cached=True)
                        return result
                result = self._execute_locked(req, force, ctx)
        except GuardError as exc:
            result = self._failure(exc.code, exc.message, ctx, exc.detail, audit=False)

        if use_cache and result.code != CODE_LOCKED:
            try:
                self.cache.put(req.request_id, ph, result.to_cache())
            except Exception:
                pass
        self._audit(req, result, cached=False)
        return result

    def _validate_request(self, req: RestartRequest) -> None:
        if not req.project or len(req.project) > 128:
            raise GuardError(CODE_INVALID_REQUEST, "project 非法")
        if not req.request_id or len(req.request_id) > 128:
            raise GuardError(CODE_INVALID_REQUEST, "request_id 必填且不能超过 128 字符")
        if not req.expected_exe or not os.path.isabs(req.expected_exe):
            raise GuardError(CODE_INVALID_REQUEST, "expected_exe 必须是绝对路径")
        if not _SHA256_RE.match(req.expected_sha256 or ""):
            raise GuardError(CODE_INVALID_REQUEST, "expected_sha256 必须是 64 位十六进制")
        if req.stop_timeout_seconds <= 0 or req.stop_timeout_seconds > 60:
            raise GuardError(CODE_INVALID_REQUEST, "stop_timeout_seconds 必须在 (0, 60] 内")
        if req.start_timeout_seconds <= 0 or req.start_timeout_seconds > 120:
            raise GuardError(CODE_INVALID_REQUEST, "start_timeout_seconds 必须在 (0, 120] 内")
        if req.start_mode not in ("panel", "native"):
            raise GuardError(CODE_INVALID_REQUEST, "start_mode 只能是 panel/native")
        if req.health_expect_status < 100 or req.health_expect_status > 599:
            raise GuardError(CODE_INVALID_REQUEST, "health_expect_status 非法")

    def _execute_locked(self, req: RestartRequest, force: bool, ctx: Dict[str, Any]) -> RestartResult:
        try:
            return self._execute(req, force, ctx)
        except GuardError as exc:
            return self._failure(exc.code, exc.message, ctx, exc.detail, audit=False)
        except Exception as exc:  # noqa: BLE001 - 未预期异常也要返回可信失败
            return self._failure(CODE_START_FAILED, "未预期异常: {}".format(exc), ctx, None, audit=False)

    def _execute(self, req: RestartRequest, force: bool, ctx: Dict[str, Any]) -> RestartResult:
        project = self.provider.get(req.project)
        ctx["pid_file"] = project.pid_file
        ctx["expected_exe"] = project.exe
        ctx["expected_sha256"] = req.expected_sha256.lower()

        expected_real = os.path.realpath(req.expected_exe)
        if expected_real != os.path.realpath(project.exe):
            raise GuardError(
                CODE_EXE_MISMATCH,
                "expected_exe 与面板项目 project_exe 不一致",
                detail={"expected_exe": req.expected_exe, "project_exe": project.exe},
            )
        if not os.path.isfile(expected_real):
            raise GuardError(CODE_EXE_MISMATCH, "expected_exe 不存在", detail={"path": expected_real})

        started = time.monotonic()
        actual_file_hash = sha256_file(expected_real)
        if actual_file_hash.lower() != req.expected_sha256.lower():
            raise GuardError(
                CODE_HASH_MISMATCH,
                "磁盘上的期望产物哈希与请求不一致，拒绝重启",
                detail={"path": expected_real, "actual": actual_file_hash, "expected": req.expected_sha256},
            )
        self._step(ctx, "precheck_hash", True, expected_real, started)

        started = time.monotonic()
        found = self.discover_fn(project, self.proc_root)
        ctx.update(
            {
                "old_pids": found.pids,
                "old_pid": found.root_pid,
                "pid_file_state": found.pid_file_state,
                "reconciled": found.reconciled,
            }
        )
        if found.root_pid is not None:
            info = found.infos.get(found.root_pid)
            if info is not None:
                deleted = info.exe.endswith(" (deleted)")
                ctx["old_exe_path"] = strip_deleted(info.exe)
                ctx["old_sha256"] = None if deleted else self._safe_hash(strip_deleted(info.exe))
        self._step(
            ctx,
            "discover",
            True,
            "pids={} reconciled={}".format(found.pids, found.reconciled),
            started,
        )

        if req.dry_run:
            code = CODE_PID_MISSING_RECONCILED if found.reconciled else CODE_OK
            ctx["would_restart"] = True
            return RestartResult(True, code, "dry-run 完成", ctx)

        if not force and found.roots:
            if self._is_current(project, found, req):
                ctx["new_pid"] = found.root_pid
                ctx["new_pids"] = found.pids
                ctx["new_exe_path"] = project.exe
                ctx["new_sha256"] = req.expected_sha256.lower()
                return RestartResult(True, CODE_ALREADY_CURRENT, "目标版本已在运行", ctx)

        if isinstance(self.launcher, PanelLauncher):
            self.launcher.validate()

        if found.pids:
            started = time.monotonic()
            self.stop_fn(
                found.pids,
                found.infos,
                req.stop_timeout_seconds,
                proc_root=self.proc_root,
            )
            remove_pid_file(project.pid_file)
            self._step(ctx, "stop", True, "pids={}".format(found.pids), started)

        started = time.monotonic()
        start_deadline = started + req.start_timeout_seconds
        try:
            self.launcher.start(project)
        except GuardError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise GuardError(CODE_START_FAILED, "启动器异常: {}".format(exc))
        self._step(ctx, "start", True, "mode={}".format(req.start_mode), started)

        started = time.monotonic()
        new_found = self.wait_fn(
            project,
            ctx.get("old_pids") or [],
            start_deadline - time.monotonic(),
            proc_root=self.proc_root,
        )
        new_pid = new_found.root_pid
        if new_pid is None:
            raise GuardError(CODE_START_FAILED, "启动后没有唯一的新进程")
        ctx["new_pid"] = new_pid
        ctx["new_pids"] = new_found.pids
        self._step(ctx, "wait_new_pid", True, "pid={}".format(new_pid), started)

        started = time.monotonic()
        self.verify_fn(new_pid, req.expected_exe, req.expected_sha256, proc_root=self.proc_root)
        ctx["new_exe_path"] = project.exe
        ctx["new_sha256"] = req.expected_sha256.lower()
        self._step(ctx, "verify_exe_hash", True, "pid={}".format(new_pid), started)

        started = time.monotonic()
        owners = self.port_fn(
            project.port,
            new_found.pids,
            proc_root=self.proc_root,
            timeout=start_deadline - time.monotonic(),
        )
        ctx["port_owner_pids"] = owners
        self._step(ctx, "verify_port", True, "owners={}".format(owners), started)

        started = time.monotonic()
        self.health_fn(req.health_url, req.health_expect_status, timeout=start_deadline - time.monotonic())
        self._step(ctx, "health", True, req.health_url or "skipped", started)

        return RestartResult(True, CODE_OK, "重启成功并已强验证", ctx)

    def _is_current(self, project, found, req: RestartRequest) -> bool:
        try:
            self.verify_fn(found.root_pid, req.expected_exe, req.expected_sha256, proc_root=self.proc_root)
            self.port_fn(project.port, found.pids, proc_root=self.proc_root)
            self.health_fn(req.health_url, req.health_expect_status, timeout=req.start_timeout_seconds)
            return True
        except GuardError:
            return False

    @staticmethod
    def _safe_hash(path: str) -> Optional[str]:
        try:
            if path and os.path.isfile(path) and not path.endswith(" (deleted)"):
                return sha256_file(path)
        except OSError:
            return None
        return None

    @staticmethod
    def _step(ctx: Dict[str, Any], name: str, ok: bool, detail: str, started: float) -> None:
        ctx.setdefault("steps", []).append(
            Step(
                name=name,
                ok=ok,
                detail=detail,
                duration_ms=int((time.monotonic() - started) * 1000),
            ).to_dict()
        )

    @staticmethod
    def _failure(
        code: str,
        message: str,
        ctx: Dict[str, Any],
        detail: Any,
        audit: bool,
    ) -> RestartResult:
        data = dict(ctx)
        if detail is not None:
            data["detail"] = detail
        return RestartResult(False, code, message, data)

    def _audit(self, req: RestartRequest, result: RestartResult, cached: bool) -> None:
        try:
            self.audit.write(
                {
                    "event": "restart" if not req.dry_run else "dry_run",
                    "request_id": req.request_id,
                    "project": req.project,
                    "code": result.code,
                    "status": result.status,
                    "cached": cached,
                    "data": result.data,
                }
            )
        except Exception:
            pass
