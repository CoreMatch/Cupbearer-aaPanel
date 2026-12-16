from __future__ import annotations

import json
import os
import re
import subprocess

from .config import PLUGIN_ROOT

# 版本化能力发现：每个 action 只有在证明文件匹配当前面板 build、
# Apache 版本和插件 revision 且被逐项验证过时才 enabled。
CAPS_SCHEMA_VERSION = 1
SITE_ACTIONS = (
    "site-inspect",
    "site-create",
    "site-bind",
    "site-configure",
    "site-cert",
    "site-verify",
    "site-restore",
    "site-remove",
)
DEFAULT_PROOF_PATH = os.path.join(PLUGIN_ROOT, "data", "ha_site_proof.json")
DEFAULT_PANEL_ROOT = "/www/server/panel"
DEFAULT_APACHECTL = "/www/server/apache/bin/apachectl"
DEFAULT_HTTPD = "/www/server/apache/bin/httpd"
DEFAULT_NGINX = "/www/server/nginx/sbin/nginx"


def detect_server(panel_root=DEFAULT_PANEL_ROOT, apache_bins=(DEFAULT_APACHECTL, DEFAULT_HTTPD),
                  nginx_bin=DEFAULT_NGINX):
    """只读检测面板 Web 服务器：apache / nginx / other（仅 Go 支持的面板）。"""
    marker = os.path.join(panel_root, "data", "webserver.pl")
    try:
        with open(marker, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(256).strip().lower()
        if "apache" in text:
            return "apache"
        if "nginx" in text:
            return "nginx"
    except OSError:
        pass
    if any(os.path.isfile(path) for path in apache_bins):
        return "apache"
    if os.path.isfile(nginx_bin):
        return "nginx"
    return "other"


def apache_version(apachectl=DEFAULT_APACHECTL, runner=subprocess.run):
    try:
        out = runner([apachectl, "-v"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    if out.returncode != 0:
        return ""
    match = re.search(rb"Apache/(\d+\.\d+\.\d+)", out.stdout or b"")
    return match.group(1).decode("ascii") if match else ""


def load_proof(path=DEFAULT_PROOF_PATH):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def capabilities(*, panel_root=DEFAULT_PANEL_ROOT, panel_build="", plugin_revision="",
                 apachectl=DEFAULT_APACHECTL, apache_bins=(DEFAULT_APACHECTL, DEFAULT_HTTPD),
                 nginx_bin=DEFAULT_NGINX, proof_path=DEFAULT_PROOF_PATH, runner=subprocess.run):
    server = detect_server(panel_root, apache_bins, nginx_bin)
    version = apache_version(apachectl, runner) if server == "apache" else ""
    proof = load_proof(proof_path)
    actions = {}
    for action in SITE_ACTIONS:
        reason = ""
        if server == "other":
            reason = "panel_web_unsupported"
        elif server != "apache":
            reason = "server_unsupported"
        elif not version.startswith("2.4."):
            reason = "apache_version_unsupported"
        elif proof is None:
            reason = "proof_missing"
        elif (str(proof.get("panel_build", "")) != str(panel_build)
              or str(proof.get("plugin_revision", "")) != str(plugin_revision)
              or str(proof.get("apache_version", "")) != version):
            reason = "proof_mismatch"
        elif action not in (proof.get("proven_actions") or []):
            reason = "action_unproven"
        actions[action] = {"enabled": not reason, "reason": reason}
    return {
        "schema_version": CAPS_SCHEMA_VERSION,
        "server": server,
        "apache_version": version,
        "panel_build": str(panel_build),
        "plugin_revision": str(plugin_revision),
        "actions": actions,
    }
