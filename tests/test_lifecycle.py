from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ha_service_guard.core.config import PluginConfig
from ha_service_guard.core.errors import GuardError
from ha_service_guard.core.lifecycle import ProjectLifecycle
from ha_service_guard.core.panel_projects import PanelProjectProvider


class ProjectLifecycleTests(unittest.TestCase):
    def test_create_reconcile_and_remove_without_deleting_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "demo/releases/v1"
            release.mkdir(parents=True)
            (root / "demo/current").symlink_to(release, target_is_directory=True)
            binary = release / "binary"
            binary.write_text("artifact")
            binary.chmod(0o755)
            executable = str(root / "demo/current/binary")
            cfg = PluginConfig(secret="test", lifecycle_root=tmp, run_dir=str(root / "run"))
            provider = PanelProjectProvider()
            lifecycle = ProjectLifecycle(cfg, provider)
            rows = []

            def call(action, args):
                if action == "create_project":
                    rows.append(dict(id=42, name="demo", project_type="Go", ps=args["project_ps"], project_config=args))
                elif action == "remove_project":
                    rows.clear()

            with patch.object(provider, "_rows", return_value=rows), patch.object(lifecycle, "_call", side_effect=call) as panel:
                self.assertEqual(lifecycle.ensure("demo", executable, 9000, ["api.example.com"])["action"], "created")
                self.assertEqual(lifecycle.owned_projects(), ["demo"])
                self.assertEqual(lifecycle.ensure("demo", executable, 9000, ["api.example.com"])["action"], "unchanged")
                with self.assertRaises(GuardError):
                    lifecycle.remove("demo", executable, 41)
                rows[0]["ps"] = "unrelated manually created project"
                with self.assertRaises(GuardError):
                    lifecycle.remove("demo", executable, 42)
                rows[0]["ps"] = lifecycle._marker("demo", executable)
                rows[0]["project_config"]["pids"] = str(root / "demo.pid")
                self.assertEqual(lifecycle.remove("demo", executable, 42)["action"], "removed")
                self.assertEqual(lifecycle.remove("demo", executable, 42)["action"], "absent")
                self.assertEqual(panel.call_count, 2)
            self.assertEqual(binary.read_text(), "artifact")

    def test_rejects_install_symlink_that_escapes_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "managed"
            root.mkdir()
            (root / "demo").symlink_to(Path(tmp), target_is_directory=True)
            cfg = PluginConfig(secret="test", lifecycle_root=str(root))
            lifecycle = ProjectLifecycle(cfg, PanelProjectProvider())
            with self.assertRaises(GuardError):
                lifecycle.ensure("demo", str(root / "demo/current/bin"), 9000, [], dry_run=True)
