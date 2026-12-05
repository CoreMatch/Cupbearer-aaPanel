from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

from .config import PluginConfig, canonical_params

AUTH_SKEW_SECONDS = 300
_NONCE_RE = re.compile(r"^[A-Za-z0-9_.:-]{8,128}$")
HEADER_TS = "x-ha-ts"
HEADER_NONCE = "x-ha-nonce"
HEADER_SIGNATURE = "x-ha-signature"


@dataclass
class AuthResult:
    ok: bool
    code: str
    message: str = ""

    def __bool__(self) -> bool:
        return bool(self.ok)


def _header(headers: Mapping[str, Any], name: str) -> str:
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return str(value)
    return ""


def _normalize_ip(value: str):
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def ip_allowed(remote_addr: str, allowlist) -> bool:
    if not remote_addr:
        return False
    try:
        ip = _normalize_ip(remote_addr)
    except ValueError:
        return False
    for item in allowlist or []:
        item = str(item).strip()
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
            if ip in network:
                return True
        except ValueError:
            try:
                if ip == _normalize_ip(item):
                    return True
            except ValueError:
                continue
    return False


class NonceStore:
    """基于文件 O_EXCL 的 nonce 防重放；多面板 worker 之间也共享。"""

    def __init__(self, directory: str, ttl_seconds: int = 600):
        self.directory = directory
        self.ttl_seconds = max(1, int(ttl_seconds))
        os.makedirs(self.directory, mode=0o700, exist_ok=True)

    def check_and_store(self, nonce: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        name = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        path = os.path.join(self.directory, name)
        for _ in range(2):
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.write(fd, str(int(now)).encode("ascii"))
                finally:
                    os.close(fd)
                return True
            except FileExistsError:
                try:
                    age = now - os.path.getmtime(path)
                except OSError:
                    continue
                if age > self.ttl_seconds:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                    continue
                return False
        return False


def canonical_string(method: str, path: str, ts: str, nonce: str, params: Dict[str, Any]) -> str:
    return "\n".join(
        [
            str(method).upper(),
            str(path),
            str(ts),
            str(nonce),
            canonical_params(params),
        ]
    )


def sign(secret: str, method: str, path: str, ts: str, nonce: str, params: Dict[str, Any]) -> str:
    payload = canonical_string(method, path, ts, nonce, params).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_http_request(
    cfg: PluginConfig,
    remote_addr: str,
    method: str,
    path: str,
    headers: Mapping[str, Any],
    params: Dict[str, Any],
    now: Optional[float] = None,
    *,
    consume_nonce: bool = True,
) -> AuthResult:
    if not cfg.http_enabled:
        return AuthResult(False, "unauthorized", "HTTP 模式未启用")
    if not cfg.secret:
        return AuthResult(False, "unauthorized", "插件密钥未配置")
    if not ip_allowed(remote_addr, cfg.ip_allowlist):
        return AuthResult(False, "forbidden", "来源 IP 不在白名单")

    ts_raw = _header(headers, HEADER_TS).strip()
    nonce = _header(headers, HEADER_NONCE).strip()
    signature = _header(headers, HEADER_SIGNATURE).strip()
    if not ts_raw or not nonce or not signature:
        return AuthResult(False, "unauthorized", "缺少 HMAC 认证头")
    if not _NONCE_RE.match(nonce):
        return AuthResult(False, "unauthorized", "nonce 非法")
    try:
        ts_int = int(ts_raw)
    except ValueError:
        return AuthResult(False, "unauthorized", "时间戳非法")

    current = time.time() if now is None else now
    if abs(current - ts_int) > AUTH_SKEW_SECONDS:
        return AuthResult(False, "unauthorized", "时间戳超出允许窗口")

    expected = sign(cfg.secret, method, path, ts_raw, nonce, params)
    if not hmac.compare_digest(expected, signature):
        return AuthResult(False, "unauthorized", "签名不匹配")

    if consume_nonce:
        store = NonceStore(cfg.nonce_dir, cfg.nonce_ttl_seconds)
        if not store.check_and_store(nonce, now=current):
            return AuthResult(False, "unauthorized", "nonce 重放")
    return AuthResult(True, "ok", "")
