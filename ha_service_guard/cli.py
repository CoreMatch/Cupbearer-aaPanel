#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

from core.config import (  # noqa: E402
    DEFAULT_CONFIG_PATH,
    PluginConfig,
    ensure_plugin_dirs,
    load_plugin_config,
    new_secret,
    secret_fingerprint,
    write_plugin_config,
)
from core.errors import GuardError  # noqa: E402
from core.launchers import NativeLauncher, PanelLauncher  # noqa: E402
from core.lifecycle import ProjectLifecycle  # noqa: E402
from core.models import RestartRequest  # noqa: E402
from core.orchestrator import RestartOrchestrator  # noqa: E402
from core.panel_projects import PanelProjectProvider  # noqa: E402
from core.selftest import run_self_test  # noqa: E402
from core.site_caps import capabilities as site_capabilities  # noqa: E402
from core.site_ops import SiteOps  # noqa: E402
from core.web import PanelWeb  # noqa: E402


def _plugin_version() -> str:
    try:
        with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as fh:
            return str(json.load(fh).get("versions", ""))
    except Exception:  # noqa: BLE001
        return ""


def _print(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _exit_for(payload) -> int:
    if isinstance(payload, dict):
        data = payload.get("data") or {}
        if payload.get("status") and (not isinstance(data, dict) or data.get("ok", True) is not False):
            return 0
    return 2


def _orchestrator(cfg, start_mode: str) -> RestartOrchestrator:
    ensure_plugin_dirs(cfg)
    provider = PanelProjectProvider(cfg.project_allowlist)
    provider.allowlist.extend(ProjectLifecycle(cfg, provider).owned_projects())
    launcher = NativeLauncher() if start_mode == "native" else PanelLauncher()
    return RestartOrchestrator(provider, cfg, launcher=launcher)


def _request_from_args(args) -> RestartRequest:
    request_id = args.request_id or str(uuid.uuid4())
    return RestartRequest(
        project=args.project,
        expected_exe=args.expected_exe,
        expected_sha256=args.expected_sha256,
        request_id=request_id,
        stop_timeout_seconds=float(args.stop_timeout),
        start_timeout_seconds=float(args.start_timeout),
        health_url=args.health_url,
        health_expect_status=int(args.health_status),
        start_mode=args.start_mode,
    )


def cmd_init_config(args) -> int:
    target = os.path.abspath(args.config)
    if os.path.exists(target):
        cfg = load_plugin_config(target)
        _print(
            {
                "status": True,
                "msg": "配置已存在，未覆盖",
                "data": {"config_path": target, "secret_fingerprint": secret_fingerprint(cfg.secret)},
            }
        )
        return 0
    cfg = PluginConfig(
        http_enabled=False,
        ip_allowlist=["127.0.0.1"],
        project_allowlist=[],
        secret=new_secret(),
        config_path=target,
    )
    ensure_plugin_dirs(cfg)
    write_plugin_config(cfg, target)
    _print(
        {
            "status": True,
            "msg": "配置已初始化；请把 secret 安全地配置到 Cupbearer",
            "data": {"config_path": target, "secret_fingerprint": secret_fingerprint(cfg.secret)},
        }
    )
    return 0


def cmd_ping(args) -> int:
    cfg = load_plugin_config(args.config)
    data = {
        "plugin_version": _plugin_version(),
        "panel_version": "",
        "http_enabled": cfg.http_enabled,
        "secret_fingerprint": secret_fingerprint(cfg.secret),
        "project_allowlist": list(cfg.project_allowlist),
        "panel": None,
        "panel_error": None,
    }
    try:
        data["panel"] = PanelProjectProvider(cfg.project_allowlist).self_test()
        import public

        version = getattr(public, "get_panel_version", None)
        if callable(version):
            data["panel_version"] = str(version())
    except GuardError as exc:
        data["panel_error"] = {"code": exc.code, "message": exc.message}
    except Exception as exc:  # noqa: BLE001
        data["panel_error"] = {"code": "incompatible", "message": str(exc)}
    try:
        data["site_capabilities"] = site_capabilities(
            panel_build=data["panel_version"], plugin_revision=data["plugin_version"]
        )
    except Exception:  # noqa: BLE001
        data["site_capabilities"] = None
    if data["panel_error"]:
        data["code"] = data["panel_error"]["code"]
        _print({"status": False, "msg": data["panel_error"]["message"], "data": data})
        return 2
    _print({"status": True, "msg": "ok", "data": data})
    return 0


def cmd_self_test(args) -> int:
    cfg = load_plugin_config(args.config)
    try:
        provider = PanelProjectProvider(cfg.project_allowlist)
    except Exception:  # noqa: BLE001
        provider = None
    result = run_self_test(cfg, provider=provider, launcher_mode=args.start_mode)
    _print({"status": bool(result.get("ok")), "msg": "ok" if result.get("ok") else "self-test failed", "data": result})
    return 0 if result.get("ok") else 2


def cmd_list_projects(args) -> int:
    cfg = load_plugin_config(args.config)
    try:
        _print(
            {
                "status": True,
                "msg": "ok",
                "data": {"projects": _orchestrator(cfg, args.start_mode).list_projects()},
            }
        )
        return 0
    except GuardError as exc:
        _print({"status": False, "msg": exc.message, "data": {"code": exc.code, "detail": exc.detail}})
        return 2
    except Exception as exc:  # noqa: BLE001
        _print({"status": False, "msg": str(exc), "data": {"code": "incompatible"}})
        return 2


def _cmd_engine(args, action: str) -> int:
    cfg = load_plugin_config(args.config)
    req = _request_from_args(args)
    try:
        engine = _orchestrator(cfg, req.start_mode)
        if action == "dry-run":
            result = engine.dry_run(req)
        elif action == "ensure":
            result = engine.ensure(req)
        else:
            result = engine.restart(req)
        payload = result.to_envelope()
        _print(payload)
        return 0 if result.status else 2
    except GuardError as exc:
        _print({"status": False, "msg": exc.message, "data": {"code": exc.code, "detail": exc.detail}})
        return 2
    except Exception as exc:  # noqa: BLE001
        _print({"status": False, "msg": str(exc), "data": {"code": "incompatible"}})
        return 2


def cmd_dry_run(args) -> int:
    return _cmd_engine(args, "dry-run")


def cmd_restart(args) -> int:
    return _cmd_engine(args, "restart")


def cmd_ensure(args) -> int:
    return _cmd_engine(args, "ensure")


def cmd_project_lifecycle(args) -> int:
    try:
        cfg = load_plugin_config(args.config)
        lifecycle = ProjectLifecycle(cfg, PanelProjectProvider())
        if args.command == "remove-project":
            data = lifecycle.remove(args.project, args.expected_exe, args.panel_id)
        else:
            data = lifecycle.ensure(args.project, args.expected_exe, args.port, args.domain, args.dry_run)
        _print({"status": True, "msg": "ok", "data": data})
        return 0
    except GuardError as exc:
        _print({"status": False, "msg": exc.message, "data": {"code": exc.code, "detail": exc.detail}})
        return 2
    except Exception as exc:  # noqa: BLE001
        _print({"status": False, "msg": str(exc), "data": {"code": "incompatible"}})
        return 2


def cmd_web(args) -> int:
    try:
        cfg = load_plugin_config(args.config)
        payload = sys.stdin.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise ValueError()
        plan = json.loads(payload)
        if not isinstance(plan, dict):
            raise ValueError()
        ensure_plugin_dirs(cfg)
        data = PanelWeb(cfg, PanelProjectProvider()).apply(plan, args.phase)
        _print({"status": True, "msg": "ok", "data": data})
        return 0
    except GuardError as exc:
        _print({"status": False, "msg": exc.message, "data": {"code": exc.code}})
    except (KeyError, TypeError, ValueError):
        _print({"status": False, "msg": "无效的站点或证书计划", "data": {"code": "invalid_request"}})
    except Exception:
        _print({"status": False, "msg": "无法完成面板站点操作", "data": {"code": "incompatible"}})
    return 2


def cmd_site(args) -> int:
    try:
        cfg = load_plugin_config(args.config)
        raw = sys.stdin.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError()
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError()
        ensure_plugin_dirs(cfg)
        try:
            import public

            panel_build = str(public.get_panel_version())
        except Exception:  # noqa: BLE001
            panel_build = ""
        ops = SiteOps(cfg, PanelProjectProvider(), panel_build=panel_build,
                      plugin_revision=_plugin_version())
        data = ops.run(args.op, payload)
        _print({"status": True, "msg": "ok", "data": data})
        return _exit_for({"status": True, "data": data})
    except GuardError as exc:
        _print({"status": False, "msg": exc.message, "data": {"code": exc.code, "detail": exc.detail}})
    except (KeyError, TypeError, ValueError):
        _print({"status": False, "msg": "无效的站点操作请求", "data": {"code": "invalid_request"}})
    except Exception:  # noqa: BLE001
        _print({"status": False, "msg": "无法完成站点操作", "data": {"code": "incompatible"}})
    return 2


def _add_engine_args(parser) -> None:
    parser.add_argument("--project", required=True)
    parser.add_argument("--expected-exe", required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--request-id", default=None)
    parser.add_argument("--stop-timeout", type=float, default=15.0)
    parser.add_argument("--start-timeout", type=float, default=20.0)
    parser.add_argument("--health-url", default=None)
    parser.add_argument("--health-status", type=int, default=200)
    parser.add_argument("--start-mode", choices=("panel", "native"), default="panel")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="HA 服务守卫：面板 Go 项目强校验重启")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="插件配置文件路径")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-config", help="初始化插件配置与 secret")
    p.set_defaults(func=cmd_init_config)

    p = sub.add_parser("ping", help="只读探活")
    p.set_defaults(func=cmd_ping)

    p = sub.add_parser("self-test", help="只读自检")
    p.add_argument("--start-mode", choices=("panel", "native"), default="panel")
    p.set_defaults(func=cmd_self_test)

    p = sub.add_parser("list-projects", help="列出面板 Go 项目及进程状态")
    p.add_argument("--start-mode", choices=("panel", "native"), default="panel")
    p.set_defaults(func=cmd_list_projects)

    p = sub.add_parser("dry-run", help="只读预检，不停止/启动")
    _add_engine_args(p)
    p.set_defaults(func=cmd_dry_run)

    p = sub.add_parser("restart", help="强校验重启")
    _add_engine_args(p)
    p.set_defaults(func=cmd_restart)

    p = sub.add_parser("ensure", help="幂等确保目标版本在运行")
    _add_engine_args(p)
    p.set_defaults(func=cmd_ensure)
    p = sub.add_parser("ensure-project", help="在面板登记 Cupbearer 管理的 Go 项目")
    p.add_argument("--project", required=True)
    p.add_argument("--expected-exe", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--domain", action="append", default=[])
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_project_lifecycle)

    p = sub.add_parser("remove-project", help="移除 Cupbearer 管理的面板项目并保留产物")
    p.add_argument("--project", required=True)
    p.add_argument("--expected-exe", required=True)
    p.add_argument("--panel-id", type=int, required=True)
    p.set_defaults(func=cmd_project_lifecycle)
    p = sub.add_parser("apply-web", help="通过 stdin 接收本机静态站点和证书计划")
    p.add_argument("--phase", choices=("check", "sites", "certificates"), required=True)
    p.set_defaults(func=cmd_web)
    p = sub.add_parser("site", help="通过 stdin 接收签名的 Apache 静态站点 typed 操作")
    p.add_argument("--op", required=True)
    p.set_defaults(func=cmd_site)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.config = os.path.abspath(args.config)
    panel_root = "/www/server/panel"
    panel_classes = os.path.join(panel_root, "class")
    if args.command != "init-config" and os.path.isdir(panel_classes):
        # Standalone CLI does not inherit the panel daemon's cwd or import paths.
        os.chdir(panel_root)
        paths = [panel_classes, panel_root]
        # 面板 8.x 把项目模型挪到了 class_v2/projectModelV2/。
        classes_v2 = os.path.join(panel_root, "class_v2")
        if os.path.isdir(classes_v2):
            paths.append(classes_v2)
        sys.path[1:1] = paths
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
