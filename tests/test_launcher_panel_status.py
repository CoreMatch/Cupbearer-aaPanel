from __future__ import annotations

import unittest

from core.launchers import PanelLauncher


class PanelLauncherResultTest(unittest.TestCase):
    """面板 7.x 用 status 布尔，8.x 用 status 整数（0=成功），两种都要认。"""

    def test_v2_zero_status_is_success(self):
        result = {"status": 0, "timestamp": 1796496378, "message": {"result": "Startup successful"}}
        self.assertTrue(PanelLauncher._succeeded(result))

    def test_v2_nonzero_status_is_failure(self):
        result = {"status": -1, "message": {"result": "Startup failed, please try switching the startup user"}}
        self.assertFalse(PanelLauncher._succeeded(result))
        self.assertIn("switching the startup user", PanelLauncher._failure_message(result))

    def test_v1_boolean_status_still_works(self):
        self.assertTrue(PanelLauncher._succeeded({"status": True}))
        self.assertFalse(PanelLauncher._succeeded({"status": False, "msg": "boom"}))

    def test_missing_or_non_dict_status_is_failure(self):
        self.assertFalse(PanelLauncher._succeeded({"message": "no status key"}))
        self.assertFalse(PanelLauncher._succeeded("not a dict"))


if __name__ == "__main__":
    unittest.main()
