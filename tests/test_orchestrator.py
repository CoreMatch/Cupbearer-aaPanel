from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from core.errors import CODE_STOP_TIMEOUT, GuardError
from core.launchers import CallableLauncher, PanelLauncher
from core.lock import ProjectLock, project_lock_path
from core.models import RestartRequest
from core.orchestrator import RestartOrchestrator
from core.verify import sha256_file
from tests.helpers import (
    SpyLauncher,
    StaticProvider,
    TempDirMixin,
    copy_binary,
    make_config,
    make_project,
    unique_request_id,
    write_pid,
)


class OrchestratorTest(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.cfg = make_config(self.tmpdir)

    def _engine(self, project, launcher=None, stop_fn=None):
        provider = StaticProvider(project)
        engine = RestartOrchestrator(provider, self.cfg, launcher=launcher or SpyLauncher())
        if stop_fn is not None:
            engine.stop_fn = stop_fn
        return engine

    def _request(self, project, expected_sha=None, **kwargs):
        return RestartRequest(
            project=project.name,
            expected_exe=project.exe,
            expected_sha256=expected_sha or sha256_file(project.exe),
            request_id=kwargs.pop("request_id", unique_request_id()),
            stop_timeout_seconds=kwargs.pop("stop_timeout_seconds", 1.0),
            start_timeout_seconds=kwargs.pop("start_timeout_seconds", 2.0),
            **kwargs
        )

    def _launcher_that_starts(self, argv_builder=None):
        def _start(project):
            argv = argv_builder(project) if argv_builder else [project.exe, "300"]
            proc = self.spawn(argv, cwd=project.path)
            write_pid(project.pid_file, proc.pid)
            return proc.pid

        return CallableLauncher(_start)

    def test_pid_file_missing_unique_process_restarts_with_new_pid(self):
        exe = copy_binary(self.tmpdir, "svc")
        old = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        launcher = self._launcher_that_starts()
        engine = self._engine(project, launcher)

        result = engine.restart(self._request(project))

        self.assertTrue(result.status, result.to_envelope())
        self.assertEqual(result.code, "ok")
        self.assertEqual(launcher.calls, 1)
        # 测试里旧进程是当前进程的子进程，回收僵尸后才能看到 /proc 条目消失。
        self.assertIsNotNone(old.wait(timeout=5))
        self.assertFalse(os.path.exists("/proc/{}".format(old.pid)))
        self.assertTrue(os.path.exists("/proc/{}".format(result.data["new_pid"])))
        self.assertNotEqual(result.data["old_pid"], result.data["new_pid"])

    def test_pid_file_points_to_unrelated_process_does_not_stop_or_start(self):
        target = copy_binary(self.tmpdir, "target")
        other = copy_binary(self.tmpdir, "other")
        unrelated = self.spawn([other, "300"])
        project = make_project(self.tmpdir, target)
        write_pid(project.pid_file, unrelated.pid)
        spy = SpyLauncher()
        engine = self._engine(project, spy)

        result = engine.restart(self._request(project))

        self.assertFalse(result.status)
        self.assertEqual(result.code, "pid_mismatch")
        self.assertEqual(spy.calls, 0)
        self.assertIsNone(unrelated.poll())

    def test_pid_ambiguous_does_not_start(self):
        exe = copy_binary(self.tmpdir, "svc")
        self.spawn([exe, "300"])
        self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        spy = SpyLauncher()
        engine = self._engine(project, spy)

        result = engine.restart(self._request(project))

        self.assertFalse(result.status)
        self.assertEqual(result.code, "pid_ambiguous")
        self.assertEqual(spy.calls, 0)

    def test_stop_timeout_does_not_start(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        spy = SpyLauncher()

        def _stop_timeout(pids, infos, timeout, proc_root=None):
            raise GuardError(CODE_STOP_TIMEOUT, "fake stop timeout")

        engine = self._engine(project, spy, stop_fn=_stop_timeout)
        result = engine.restart(self._request(project))

        self.assertFalse(result.status)
        self.assertEqual(result.code, "stop_timeout")
        self.assertEqual(spy.calls, 0)
        self.assertIsNone(proc.poll(), "stop_timeout 后旧进程应仍存活，且不能启动新进程")

    def test_hash_mismatch_precheck_does_not_stop_or_start(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        spy = SpyLauncher()
        engine = self._engine(project, spy)

        result = engine.restart(self._request(project, expected_sha="0" * 64))

        self.assertFalse(result.status)
        self.assertEqual(result.code, "hash_mismatch")
        self.assertEqual(spy.calls, 0)
        self.assertIsNone(proc.poll(), "预检哈希失败时不能停止旧进程")

    def test_unavailable_panel_launcher_preserves_old_process(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        engine = self._engine(project, PanelLauncher())
        with patch.object(PanelLauncher, "validate", side_effect=GuardError("incompatible", "missing goModel")):
            result = engine.restart(self._request(project))

        self.assertEqual(result.code, "incompatible")
        self.assertIsNone(proc.poll())

    def test_new_process_hash_mismatch_is_reported(self):
        exe = copy_binary(self.tmpdir, "svc")
        expected = sha256_file(exe)
        project = make_project(self.tmpdir, exe)

        def _start_wrong_binary(project):
            # 不改变路径、仍可执行，但内容被追加字节，哈希与期望不同。
            with open(project.exe, "ab") as fh:
                fh.write(b"\n# tampered build\n")
            os.chmod(project.exe, 0o755)
            proc = self.spawn([project.exe, "300"], cwd=project.path)
            write_pid(project.pid_file, proc.pid)
            return proc.pid

        engine = self._engine(project, CallableLauncher(_start_wrong_binary))
        result = engine.restart(self._request(project, expected_sha=expected))

        self.assertFalse(result.status)
        self.assertEqual(result.code, "hash_mismatch")
        self.assertEqual(result.data.get("new_pid") is not None, True)

    def test_restart_waits_for_port_within_startup_budget(self):
        exe = copy_binary(self.tmpdir, "svc")
        project = make_project(self.tmpdir, exe, port=8080)
        engine = self._engine(project, self._launcher_that_starts())
        def listening(port, proc_root):
            if listen.call_count == 1:
                return set()
            with open(project.pid_file) as pid_file:
                return {int(pid_file.read())}

        with patch("core.verify.listening_pids", side_effect=listening) as listen:
            result = engine.restart(self._request(project))

        self.assertTrue(result.status, result.to_envelope())
        self.assertEqual(listen.call_count, 2)

    def test_ensure_already_current_does_not_restart(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        spy = SpyLauncher()
        engine = self._engine(project, spy)

        result = engine.ensure(self._request(project))

        self.assertTrue(result.status)
        self.assertEqual(result.code, "already_current")
        self.assertEqual(spy.calls, 0)
        self.assertIsNone(proc.poll())

    def test_concurrent_request_is_locked(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        spy = SpyLauncher()
        engine = self._engine(project, spy)
        lock = ProjectLock(project_lock_path(self.cfg.lock_dir, project.name))
        lock.acquire()
        try:
            result = engine.restart(self._request(project))
        finally:
            lock.release()

        self.assertFalse(result.status)
        self.assertEqual(result.code, "locked")
        self.assertEqual(spy.calls, 0)

    def test_dry_run_does_not_change_process(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, proc.pid)
        spy = SpyLauncher()
        engine = self._engine(project, spy)

        result = engine.dry_run(self._request(project))

        self.assertTrue(result.status)
        self.assertEqual(spy.calls, 0)
        self.assertIsNone(proc.poll())
        self.assertEqual(result.data["old_pid"], proc.pid)


if __name__ == "__main__":
    unittest.main()
