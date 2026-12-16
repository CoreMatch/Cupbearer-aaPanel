import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from ha_service_guard.core import site_caps
from ha_service_guard.core.config import write_plugin_config
from ha_service_guard.core.errors import ALL_CODES
from ha_service_guard import cli

from tests.helpers import make_config


def runner_for(version_output, code=0):
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, code, stdout=version_output, stderr=b"")
    return run


APACHE_24 = b"Server version: Apache/2.4.52 (Unix)\nServer built:   Jan 1 2026\n"


class SiteCapsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.panel_root = self.root / "panel"
        (self.panel_root / "data").mkdir(parents=True)
        (self.panel_root / "data" / "webserver.pl").write_text("apache")
        self.proof_path = self.root / "ha_site_proof.json"
        self.write_proof()

    def tearDown(self):
        self._tmp.cleanup()

    def write_proof(self, **overrides):
        proof = {
            "panel_build": "9.0.0",
            "apache_version": "2.4.52",
            "plugin_revision": "1.2.0",
            "proven_actions": list(site_caps.SITE_ACTIONS),
        }
        proof.update(overrides)
        self.proof_path.write_text(json.dumps(proof))

    def caps(self, **kwargs):
        params = dict(
            panel_root=str(self.panel_root),
            panel_build="9.0.0",
            plugin_revision="1.2.0",
            proof_path=str(self.proof_path),
            runner=runner_for(APACHE_24),
        )
        params.update(kwargs)
        return site_caps.capabilities(**params)

    def test_proven_combination_enables_every_action(self):
        caps = self.caps()
        self.assertEqual(caps["schema_version"], 1)
        self.assertEqual(caps["server"], "apache")
        self.assertEqual(caps["apache_version"], "2.4.52")
        self.assertEqual(set(caps["actions"]), set(site_caps.SITE_ACTIONS))
        for action, state in caps["actions"].items():
            self.assertTrue(state["enabled"], action)
            self.assertEqual(state["reason"], "")

    def test_missing_proof_disables_all_actions(self):
        self.proof_path.unlink()
        caps = self.caps()
        for state in caps["actions"].values():
            self.assertFalse(state["enabled"])
            self.assertEqual(state["reason"], "proof_missing")

    def test_proof_must_match_build_revision_and_apache_version(self):
        for overrides in ({"panel_build": "8.0.0"}, {"plugin_revision": "0.9.0"},
                          {"apache_version": "2.4.41"}):
            self.write_proof(**overrides)
            caps = self.caps()
            for state in caps["actions"].values():
                self.assertFalse(state["enabled"])
                self.assertEqual(state["reason"], "proof_mismatch")
        self.write_proof()
        for kwargs in ({"panel_build": "8.0.0"}, {"plugin_revision": "0.9.0"},
                       {"runner": runner_for(b"Server version: Apache/2.4.41 (Unix)\n")}):
            caps = self.caps(**kwargs)
            self.assertFalse(any(s["enabled"] for s in caps["actions"].values()))

    def test_unproven_action_stays_disabled_individually(self):
        proven = [a for a in site_caps.SITE_ACTIONS if a != "site-remove"]
        self.write_proof(proven_actions=proven)
        caps = self.caps()
        self.assertFalse(caps["actions"]["site-remove"]["enabled"])
        self.assertEqual(caps["actions"]["site-remove"]["reason"], "action_unproven")
        self.assertTrue(caps["actions"]["site-inspect"]["enabled"])

    def test_nginx_server_disables_all_actions(self):
        (self.panel_root / "data" / "webserver.pl").write_text("nginx")
        caps = self.caps()
        self.assertEqual(caps["server"], "nginx")
        self.assertEqual(caps["apache_version"], "")
        for state in caps["actions"].values():
            self.assertFalse(state["enabled"])
            self.assertEqual(state["reason"], "server_unsupported")

    def test_go_only_panel_has_no_website_capabilities(self):
        (self.panel_root / "data" / "webserver.pl").unlink()
        caps = self.caps(apache_bins=(str(self.root / "no-apachectl"),),
                         nginx_bin=str(self.root / "no-nginx"))
        self.assertEqual(caps["server"], "other")
        for state in caps["actions"].values():
            self.assertFalse(state["enabled"])
            self.assertEqual(state["reason"], "panel_web_unsupported")

    def test_apache_22_is_unsupported(self):
        caps = self.caps(runner=runner_for(b"Server version: Apache/2.2.34 (Unix)\n"))
        self.assertEqual(caps["apache_version"], "2.2.34")
        for state in caps["actions"].values():
            self.assertFalse(state["enabled"])
            self.assertEqual(state["reason"], "apache_version_unsupported")

    def test_binary_fallback_detection(self):
        (self.panel_root / "data" / "webserver.pl").unlink()
        fake_bin = self.root / "apachectl"
        fake_bin.write_text("#!/bin/sh\n")
        caps = self.caps(apache_bins=(str(fake_bin),), nginx_bin=str(self.root / "no-nginx"))
        self.assertEqual(caps["server"], "apache")
        nginx_bin = self.root / "nginx"
        nginx_bin.write_text("#!/bin/sh\n")
        caps = self.caps(apache_bins=(str(self.root / "no-apachectl"),), nginx_bin=str(nginx_bin))
        self.assertEqual(caps["server"], "nginx")

    def test_site_error_codes_registered(self):
        for code in ("site_not_found", "site_capability_unsupported", "site_ownership_conflict",
                     "site_domain_conflict", "site_policy_denied", "site_approval_required",
                     "site_tls_invalid", "site_verify_failed", "site_recovery_failed",
                     "site_removal_unsafe", "site_producer_conflict", "site_busy"):
            self.assertIn(code, ALL_CODES)

    def test_ping_reports_capabilities_additively(self):
        cfg = make_config(str(self.root))
        config_path = str(self.root / "config.json")
        write_plugin_config(cfg, config_path)
        args = argparse.Namespace(config=config_path)
        provider = types.SimpleNamespace(self_test=lambda: {"ok": True})
        public = types.SimpleNamespace(get_panel_version=lambda: "9.0.0")
        caps = self.caps()
        buffer = io.StringIO()
        with patch.object(cli, "PanelProjectProvider", return_value=provider), \
                patch.object(cli, "site_capabilities", return_value=caps) as gate, \
                patch.dict(sys.modules, {"public": public}), \
                patch("sys.stdout", buffer):
            self.assertEqual(cli.cmd_ping(args), 0)
        payload = json.loads(buffer.getvalue())
        self.assertTrue(payload["status"])
        data = payload["data"]
        self.assertEqual(data["panel_version"], "9.0.0")
        self.assertEqual(data["plugin_version"], cli._plugin_version())
        self.assertEqual(data["site_capabilities"], caps)
        gate.assert_called_once_with(panel_build="9.0.0", plugin_revision=cli._plugin_version())
        # 既有 ping 字段保持不变
        for key in ("plugin_version", "panel_version", "http_enabled", "secret_fingerprint",
                    "project_allowlist", "panel", "panel_error"):
            self.assertIn(key, data)


if __name__ == "__main__":
    unittest.main()
