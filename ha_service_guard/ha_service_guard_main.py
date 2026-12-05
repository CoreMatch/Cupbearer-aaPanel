#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import os
import sys

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

from core.auth import AuthResult, verify_http_request  # noqa: E402
from core.config import (  # noqa: E402
    ensure_plugin_dirs,
    load_plugin_config,
    secret_fingerprint,
)
from core.errors import CODE_INVALID_REQUEST, GuardError  # noqa: E402
from core.launchers import NativeLauncher, PanelLauncher  # noqa: E402
from core.models import RestartRequest  # noqa: E402
from core.orchestrator import RestartOrchestrator  # noqa: E402
from core.panel_projects import PanelProjectProvider  # noqa: E402
from core.selftest import run_self_test  # noqa: E402


def _args_dict(args) -> dict:
    if isinstance(args, dict):
        return dict(args)
    result = {}
    try:
        for key in args.keys():
            result[str(key)] = args[key]
    except Exception:  # noqa: BLE001
        pass
    return result


def _plugin_version() -> str:
    try:
        with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as fh:
            return str(json.load(fh).get("versions", ""))
    except Exception:  # noqa: BLE001
        return ""


def _panel_version() -> str:
    try:
        import public  # type: ignore

        return str(getattr(public, "get_panel_version", lambda: "")())
    except Exception:  # noqa: BLE001
        return ""


class ha_service_guard_main:
    """宝塔插件入口；所有 HTTP 方法都要求 HMAC 可信请求。"""

    def __init__(self):
        self.plugin_dir = PLUGIN_DIR

    # 路由钩子只校验签名，业务方法负责登记一次性 nonce。
    def _check(self, args):
        return bool(self._authorize(args, consume_nonce=False))

    def _authorize(self, args, *, consume_nonce: bool = True) -> AuthResult:
        cfg = load_plugin_config()
        if not cfg.http_enabled:
            return AuthResult(False, "unauthorized", "HTTP 模式未启用")
        try:
            from flask import request  # type: ignore
        except Exception:  # noqa: BLE001
            return AuthResult(False, "unauthorized", "缺少 Flask 请求上下文")
        return verify_http_request(
            cfg,
            request.remote_addr,
            request.method,
            request.path,
            request.headers,
            _args_dict(args),
            consume_nonce=consume_nonce,
        )

    def _auth_error(self, auth: AuthResult) -> dict:
        return {
            "status": False,
            "msg": auth.message or "未授权",
            "data": {"code": auth.code},
        }

    def _provider(self):
        cfg = load_plugin_config()
        return cfg, PanelProjectProvider(cfg.project_allowlist)

    def _orchestrator(self, start_mode: str = "panel"):
        cfg, provider = self._provider()
        ensure_plugin_dirs(cfg)
        launcher = NativeLauncher() if start_mode == "native" else PanelLauncher()
        return cfg, RestartOrchestrator(provider, cfg, launcher=launcher)

    def ping(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        cfg = load_plugin_config()
        data = {
            "plugin_version": _plugin_version(),
            "panel_version": _panel_version(),
            "http_enabled": cfg.http_enabled,
            "secret_fingerprint": secret_fingerprint(cfg.secret),
            "project_allowlist": list(cfg.project_allowlist),
            "panel": None,
            "panel_error": None,
        }
        try:
            data["panel"] = PanelProjectProvider(cfg.project_allowlist).self_test()
        except GuardError as exc:
            data["panel_error"] = {"code": exc.code, "message": exc.message}
        except Exception as exc:  # noqa: BLE001
            data["panel_error"] = {"code": "incompatible", "message": str(exc)}
        return {"status": True, "msg": "ok", "data": data}

    def self_test(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        cfg = load_plugin_config()
        params = _args_dict(args)
        start_mode = str(params.get("start_mode") or "panel")
        try:
            provider = PanelProjectProvider(cfg.project_allowlist)
        except Exception:  # noqa: BLE001
            provider = None
        result = run_self_test(cfg, provider=provider, launcher_mode=start_mode)
        return {"status": bool(result.get("ok")), "msg": "ok" if result.get("ok") else "self-test failed", "data": result}

    def dry_run(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        try:
            req = RestartRequest.from_dict(_args_dict(args))
            req.dry_run = True
            _, engine = self._orchestrator(req.start_mode)
            return engine.dry_run(req).to_envelope()
        except GuardError as exc:
            return self._guard_error(exc)
        except Exception as exc:  # noqa: BLE001
            return self._error(CODE_INVALID_REQUEST, str(exc))

    def restart(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        try:
            req = RestartRequest.from_dict(_args_dict(args))
            _, engine = self._orchestrator(req.start_mode)
            return engine.restart(req).to_envelope()
        except GuardError as exc:
            return self._guard_error(exc)
        except Exception as exc:  # noqa: BLE001
            return self._error(CODE_INVALID_REQUEST, str(exc))

    def ensure(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        try:
            req = RestartRequest.from_dict(_args_dict(args))
            _, engine = self._orchestrator(req.start_mode)
            return engine.ensure(req).to_envelope()
        except GuardError as exc:
            return self._guard_error(exc)
        except Exception as exc:  # noqa: BLE001
            return self._error(CODE_INVALID_REQUEST, str(exc))

    def list_projects(self, args):
        auth = self._authorize(args)
        if not auth:
            return self._auth_error(auth)
        try:
            _, engine = self._orchestrator()
            return {"status": True, "msg": "ok", "data": {"projects": engine.list_projects()}}
        except GuardError as exc:
            return self._guard_error(exc)
        except Exception as exc:  # noqa: BLE001
            return self._error(CODE_INVALID_REQUEST, str(exc))

    @staticmethod
    def _guard_error(exc: GuardError) -> dict:
        return {"status": False, "msg": exc.message, "data": {"code": exc.code, "detail": exc.detail}}

    @staticmethod
    def _error(code: str, message: str) -> dict:
        return {"status": False, "msg": message, "data": {"code": code}}
