from __future__ import annotations

import hashlib
import json
import os
import tempfile
from typing import Any, Dict, Optional

from .errors import CODE_INVALID_REQUEST, GuardError


class ResultCache:
    """按 request_id 缓存终态结果；重复请求返回同一份可信结果。"""

    def __init__(self, directory: str):
        self.directory = directory
        os.makedirs(self.directory, mode=0o700, exist_ok=True)

    def _path(self, request_id: str) -> str:
        digest = hashlib.sha256(request_id.encode("utf-8")).hexdigest()
        return os.path.join(self.directory, "{}.json".format(digest))

    def get(self, request_id: str, expected_params_hash: str) -> Optional[Dict[str, Any]]:
        path = self._path(request_id)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except Exception as exc:
            raise GuardError(CODE_INVALID_REQUEST, "幂等缓存损坏: {}".format(exc))
        if payload.get("params_hash") != expected_params_hash:
            raise GuardError(CODE_INVALID_REQUEST, "request_id 已用于不同的请求参数")
        return dict(payload.get("result") or {})

    def put(self, request_id: str, expected_params_hash: str, result: Dict[str, Any]) -> None:
        payload = {"request_id": request_id, "params_hash": expected_params_hash, "result": result}
        path = self._path(request_id)
        parent = os.path.dirname(path)
        fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
