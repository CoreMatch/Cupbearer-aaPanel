from __future__ import annotations

import sys
import time
import unittest
import uuid

from types import SimpleNamespace
from unittest.mock import patch

from ha_service_guard import ha_service_guard_main as entrypoint

from core.auth import sign, verify_http_request
from core.config import PluginConfig, ensure_plugin_dirs
from tests.helpers import TempDirMixin


class AuthTest(TempDirMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.cfg = PluginConfig(
            http_enabled=True,
            ip_allowlist=["127.0.0.1"],
            secret="unit-test-secret",
            run_dir=self.tmpdir + "/run",
            log_dir=self.tmpdir + "/logs",
        )
        ensure_plugin_dirs(self.cfg)
        self.params = {
            "project": "demo",
            "expected_exe": "/www/wwwroot/demo/bin",
            "expected_sha256": "a" * 64,
            "request_id": "req-1",
        }
        self.path = "/ha_service_guard/restart.json"

    def _headers(self, ts=None, nonce=None, signature=None):
        ts = str(int(time.time())) if ts is None else str(ts)
        nonce = nonce or uuid.uuid4().hex
        sig = signature
        if sig is None:
            sig = sign(self.cfg.secret, "POST", self.path, ts, nonce, self.params)
        return {"X-HA-Ts": ts, "X-HA-Nonce": nonce, "X-HA-Signature": sig}

    def _verify(self, headers, remote="127.0.0.1", params=None):
        return verify_http_request(
            self.cfg,
            remote,
            "POST",
            self.path,
            headers,
            params or self.params,
        )

    def test_missing_token_is_rejected(self):
        result = self._verify({})
        self.assertFalse(result)
        self.assertEqual(result.code, "unauthorized")

    def test_bad_signature_is_rejected(self):
        headers = self._headers(signature="0" * 64)
        result = self._verify(headers)
        self.assertFalse(result)
        self.assertEqual(result.code, "unauthorized")

    def test_expired_timestamp_is_rejected(self):
        old_ts = int(time.time()) - 1000
        nonce = uuid.uuid4().hex
        headers = self._headers(ts=old_ts, nonce=nonce)
        result = self._verify(headers)
        self.assertFalse(result)
        self.assertEqual(result.code, "unauthorized")

    def test_nonce_replay_is_rejected(self):
        nonce = uuid.uuid4().hex
        headers = self._headers(nonce=nonce)
        first = self._verify(headers)
        second = self._verify(headers)
        self.assertTrue(first)
        self.assertFalse(second)
        self.assertEqual(second.code, "unauthorized")

    def test_ip_not_in_allowlist_is_rejected(self):
        headers = self._headers()
        result = self._verify(headers, remote="10.0.0.9")
        self.assertFalse(result)
        self.assertEqual(result.code, "forbidden")

    def test_http_disabled_is_rejected(self):
        self.cfg.http_enabled = False
        headers = self._headers()
        result = self._verify(headers)
        self.assertFalse(result)
        self.assertEqual(result.code, "unauthorized")

    def test_valid_signature_is_accepted(self):
        result = self._verify(self._headers())
        self.assertTrue(result)

    def test_route_hook_leaves_nonce_for_handler(self):
        request = SimpleNamespace(
            remote_addr="127.0.0.1", method="POST", path=self.path, headers=self._headers()
        )
        plugin = entrypoint.ha_service_guard_main()
        with patch.dict(sys.modules, {"flask": SimpleNamespace(request=request)}):
            with patch.object(entrypoint, "load_plugin_config", return_value=self.cfg):
                self.assertTrue(plugin._check(self.params))
                self.assertTrue(plugin._authorize(self.params))
                self.assertFalse(plugin._authorize(self.params))

    def test_params_change_invalidates_signature(self):
        headers = self._headers()
        changed = dict(self.params)
        changed["project"] = "other"
        result = self._verify(headers, params=changed)
        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
