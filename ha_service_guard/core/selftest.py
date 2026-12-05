from __future__ import annotations

import os
import tempfile

from .config import PluginConfig
from .discovery import read_process
from .errors import GuardError


def _check(name: str, ok: bool, detail: str = "") -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail}


def run_self_test(cfg: PluginConfig, provider=None, launcher_mode: str = "panel") -> dict:
    checks = []

    checks.append(
        _check(
            "config",
            os.path.exists(cfg.config_path),
            cfg.config_path if os.path.exists(cfg.config_path) else "配置文件不存在，将使用默认值",
        )
    )
    if cfg.http_enabled:
        checks.append(_check("secret", bool(cfg.secret), "HTTP 模式必须配置 secret"))
        checks.append(
            _check(
                "ip_allowlist",
                bool(cfg.ip_allowlist),
                "HTTP 模式必须配置 IP 白名单",
            )
        )

    for name, path in (
        ("run_dir", cfg.run_dir),
        ("log_dir", cfg.log_dir),
        ("nonce_dir", cfg.nonce_dir),
        ("result_dir", cfg.result_dir),
        ("lock_dir", cfg.lock_dir),
    ):
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            fd, probe = tempfile.mkstemp(prefix=".self-test-", dir=path)
            os.close(fd)
            os.unlink(probe)
            checks.append(_check(name, True, path))
        except Exception as exc:  # noqa: BLE001
            checks.append(_check(name, False, "{}: {}".format(path, exc)))

    try:
        info = read_process(os.getpid())
        checks.append(_check("proc", info is not None, "/proc 可读"))
    except Exception as exc:  # noqa: BLE001
        checks.append(_check("proc", False, str(exc)))

    pid_dir = os.path.dirname("/var/tmp/gopids/self-test.pid")
    checks.append(
        _check(
            "pid_dir",
            os.path.isdir(pid_dir) and os.access(pid_dir, os.W_OK) or os.access(os.path.dirname(pid_dir), os.W_OK),
            pid_dir,
        )
    )

    if provider is not None:
        try:
            result = provider.self_test()
            checks.append(_check("panel_projects", True, str(result)))
        except GuardError as exc:
            checks.append(_check("panel_projects", False, "{}: {}".format(exc.code, exc.message)))
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("panel_projects", False, str(exc)))

    if launcher_mode == "panel":
        try:
            import public  # noqa: F401
            from projectModel.goModel import main  # noqa: F401

            checks.append(_check("panel_launcher", True, "goModel 可导入"))
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("panel_launcher", False, str(exc)))
    else:
        checks.append(_check("native_launcher", True, "使用 native 启动器"))

    ok = all(item["ok"] for item in checks)
    return {"ok": ok, "checks": checks}
