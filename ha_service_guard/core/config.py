from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .errors import CODE_INCOMPATIBLE, GuardError

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG_PATH = os.path.join(PLUGIN_ROOT, "config.json")
DEFAULT_RUN_DIR = os.path.join(PLUGIN_ROOT, "run")
DEFAULT_LOG_DIR = os.path.join(PLUGIN_ROOT, "logs")


@dataclass
class PluginConfig:
    http_enabled: bool = False
    ip_allowlist: List[str] = field(default_factory=list)
    project_allowlist: List[str] = field(default_factory=list)
    secret: str = ""
    stop_timeout_seconds: float = 15.0
    start_timeout_seconds: float = 20.0
    max_tested_panel_version: str = ""
    nonce_ttl_seconds: int = 600
    run_dir: str = DEFAULT_RUN_DIR
    log_dir: str = DEFAULT_LOG_DIR
    config_path: str = DEFAULT_CONFIG_PATH
    lifecycle_root: str = ""

    @property
    def nonce_dir(self) -> str:
        return os.path.join(self.run_dir, "nonces")

    @property
    def result_dir(self) -> str:
        return os.path.join(self.run_dir, "results")

    @property
    def lock_dir(self) -> str:
        return os.path.join(self.run_dir, "locks")

    @property
    def audit_path(self) -> str:
        return os.path.join(self.log_dir, "restart.log")


def _as_float(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def load_plugin_config(path: Optional[str] = None) -> PluginConfig:
    config_path = os.path.abspath(path or DEFAULT_CONFIG_PATH)
    cfg = PluginConfig(config_path=config_path)
    if not os.path.exists(config_path):
        return cfg
    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception as exc:
        raise GuardError(CODE_INCOMPATIBLE, "无法读取插件配置: {}".format(exc))
    if not isinstance(raw, dict):
        raise GuardError(CODE_INCOMPATIBLE, "插件配置必须是 JSON 对象")

    cfg.http_enabled = bool(raw.get("http_enabled", False))
    cfg.ip_allowlist = [str(x) for x in (raw.get("ip_allowlist") or [])]
    cfg.project_allowlist = [str(x) for x in (raw.get("project_allowlist") or [])]
    cfg.secret = str(raw.get("secret") or "")
    cfg.lifecycle_root = str(raw.get("lifecycle_root") or "")
    cfg.stop_timeout_seconds = _as_float(raw.get("stop_timeout_seconds"), 15.0)
    cfg.start_timeout_seconds = _as_float(raw.get("start_timeout_seconds"), 20.0)
    cfg.max_tested_panel_version = str(raw.get("max_tested_panel_version") or "")
    cfg.nonce_ttl_seconds = int(raw.get("nonce_ttl_seconds") or 600)
    if raw.get("run_dir"):
        cfg.run_dir = os.path.abspath(str(raw["run_dir"]))
    if raw.get("log_dir"):
        cfg.log_dir = os.path.abspath(str(raw["log_dir"]))
    return cfg


def ensure_plugin_dirs(cfg: PluginConfig) -> None:
    for path in (cfg.run_dir, cfg.nonce_dir, cfg.result_dir, cfg.lock_dir, cfg.log_dir):
        os.makedirs(path, mode=0o700, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def atomic_write_json(path: str, payload: Any, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def write_plugin_config(cfg: PluginConfig, path: Optional[str] = None) -> str:
    target = os.path.abspath(path or cfg.config_path)
    payload = {
        "http_enabled": cfg.http_enabled,
        "lifecycle_root": cfg.lifecycle_root,
        "ip_allowlist": cfg.ip_allowlist,
        "project_allowlist": cfg.project_allowlist,
        "secret": cfg.secret,
        "stop_timeout_seconds": cfg.stop_timeout_seconds,
        "start_timeout_seconds": cfg.start_timeout_seconds,
        "max_tested_panel_version": cfg.max_tested_panel_version,
        "nonce_ttl_seconds": cfg.nonce_ttl_seconds,
    }
    atomic_write_json(target, payload, mode=0o600)
    cfg.config_path = target
    return target


def new_secret() -> str:
    return secrets.token_hex(32)


def secret_fingerprint(secret: str) -> str:
    if not secret:
        return ""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]


def safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", value or "")
    return cleaned.strip("._") or "default"


def canonical_params(params: Dict[str, Any]) -> str:
    ignored = {"signature", "sig", "ts", "nonce", "x_ha_ts", "x_ha_nonce"}
    items = []
    for key in sorted(params.keys()):
        if str(key).lower() in ignored:
            continue
        value = params[key]
        if value is None:
            value = ""
        items.append("{}={}".format(key, value))
    return "&".join(items)


def params_hash(params: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_params(params).encode("utf-8")).hexdigest()


def parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def parse_env_file(path: Optional[str]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return result
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not key:
                continue
            result[key] = value.strip().strip('"').strip("'")
    return result
