from __future__ import annotations

import os
import unittest

from core.discovery import discover
from core.errors import GuardError
from tests.helpers import TempDirMixin, copy_binary, make_project, write_pid


class DiscoveryTest(TempDirMixin, unittest.TestCase):
    def test_pid_file_missing_but_unique_process_is_reconciled(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)

        result = discover(project)

        self.assertEqual(result.roots, [proc.pid])
        self.assertTrue(result.reconciled)
        self.assertEqual(result.pid_file_state, "missing")
        self.assertIn(proc.pid, result.pids)

    def test_old_release_is_found_after_switch_with_or_without_pid_file(self):
        releases = os.path.join(self.tmpdir, "releases")
        old_dir = os.path.join(releases, "old")
        new_dir = os.path.join(releases, "new")
        os.makedirs(old_dir)
        os.makedirs(new_dir)
        old_exe = copy_binary(old_dir, "svc")
        copy_binary(new_dir, "svc")
        current = os.path.join(self.tmpdir, "current")
        os.symlink(new_dir, current)
        project = make_project(self.tmpdir, os.path.join(current, "svc"))
        proc = self.spawn([old_exe, "300"])

        self.assertEqual(discover(project).roots, [proc.pid])
        write_pid(project.pid_file, proc.pid)
        self.assertEqual(discover(project).roots, [proc.pid])

    def test_pid_file_points_to_unrelated_process(self):
        target = copy_binary(self.tmpdir, "target")
        other = copy_binary(self.tmpdir, "other")
        unrelated = self.spawn([other, "300"])
        project = make_project(self.tmpdir, target)
        write_pid(project.pid_file, unrelated.pid)

        with self.assertRaises(GuardError) as ctx:
            discover(project)

        self.assertEqual(ctx.exception.code, "pid_mismatch")
        self.assertIsNone(unrelated.poll(), "无关进程不应被 kill")

    def test_multiple_independent_process_trees_are_ambiguous(self):
        exe = copy_binary(self.tmpdir, "svc")
        self.spawn([exe, "300"])
        self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)

        with self.assertRaises(GuardError) as ctx:
            discover(project)

        self.assertEqual(ctx.exception.code, "pid_ambiguous")

    def test_stale_dead_pid_file_is_reconciled(self):
        exe = copy_binary(self.tmpdir, "svc")
        proc = self.spawn([exe, "300"])
        project = make_project(self.tmpdir, exe)
        write_pid(project.pid_file, 999999)

        result = discover(project)

        self.assertEqual(result.roots, [proc.pid])
        self.assertTrue(result.reconciled)
        self.assertTrue(result.stale_pid_file)


if __name__ == "__main__":
    unittest.main()
