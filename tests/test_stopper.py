from __future__ import annotations

import os
import unittest

from core.discovery import read_process
from core.errors import GuardError
from core.stopper import stop_processes
from tests.helpers import TempDirMixin, copy_binary


class StopperTest(TempDirMixin, unittest.TestCase):
    def test_old_process_ignoring_sigterm_is_sigkilled(self):
        bash = copy_binary(self.tmpdir, "bash", source="/bin/bash")
        script = os.path.join(self.tmpdir, "ignore-term.sh")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("trap '' TERM\nwhile true; do sleep 1; done\n")
        proc = self.spawn([bash, script])
        info = read_process(proc.pid)
        self.assertIsNotNone(info)

        stop_processes([proc.pid], {proc.pid: info}, timeout=0.5)

        # 测试进程是子进程的父进程，需要回收僵尸后 /proc 条目才会消失。
        self.assertIsNotNone(proc.wait(timeout=5))
        self.assertFalse(os.path.exists("/proc/{}".format(proc.pid)))

    def test_stop_timeout_when_kill_has_no_effect(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        info = read_process(proc.pid)
        self.assertIsNotNone(info)

        with self.assertRaises(GuardError) as ctx:
            stop_processes(
                [proc.pid],
                {proc.pid: info},
                timeout=0.1,
                kill=lambda pid, sig: None,
            )

        self.assertEqual(ctx.exception.code, "stop_timeout")
        self.assertIsNone(proc.poll(), "stop_timeout 时进程应仍然存活，供上层显式失败")


if __name__ == "__main__":
    unittest.main()
