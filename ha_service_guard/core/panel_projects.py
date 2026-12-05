from __future__ import annotations

import json
import os
from typing import Dict, List, Optional

from .errors import CODE_INCOMPATIBLE, CODE_NOT_FOUND, GuardError
from .models import ProjectConfig, default_pid_file


class PanelProjectProvider:
    """只读读取面板 Go 项目配置；不在 core 里直接依赖面板。"""

    def __init__(self, allowlist: Optional[List[str]] = None):
        self.allowlist = list(allowlist or [])

    def _public(self):
        try:
            import public  # type: ignore
        except Exception as exc:  # noqa: BLE001
            raise GuardError(CODE_INCOMPATIBLE, "当前不是面板 Python 环境: {}".format(exc))
        return public

    def _rows(self) -> List[dict]:
        public = self._public()
        try:
            rows = public.M("sites").select()
        except Exception as exc:  # noqa: BLE001
            raise GuardError(CODE_INCOMPATIBLE, "读取面板 sites 表失败: {}".format(exc))
        return list(rows or [])

    @staticmethod
    def _parse_config(row: dict) -> dict:
        raw = row.get("project_config")
        if isinstance(raw, dict):
            return dict(raw)
        if isinstance(raw, str) and raw.strip():
            try:
                value = json.loads(raw)
                return value if isinstance(value, dict) else {}
            except ValueError:
                return {}
        return {}

    @staticmethod
    def _as_int(value) -> Optional[int]:
        try:
            number = int(value)
        except (TypeError, ValueError):
            return None
        return number if number > 0 else None

    def _to_project(self, row: dict, cfg: dict) -> ProjectConfig:
        name = str(cfg.get("project_name") or row.get("name") or "")
        path = str(cfg.get("project_path") or cfg.get("path") or row.get("path") or "")
        exe = str(cfg.get("project_exe") or cfg.get("exe") or "")
        if exe and not os.path.isabs(exe):
            exe = os.path.abspath(os.path.join(path, exe))
        cmd = str(cfg.get("project_cmd") or cfg.get("cmd") or exe)
        env = {}
        raw_env = cfg.get("env_list") or cfg.get("env") or {}
        if isinstance(raw_env, dict):
            env = {str(k): str(v) for k, v in raw_env.items()}
        elif isinstance(raw_env, list):
            for item in raw_env:
                if isinstance(item, dict) and "name" in item:
                    env[str(item["name"])] = str(item.get("value", ""))
        return ProjectConfig(
            name=name,
            exe=exe,
            cmd=cmd,
            path=path,
            run_user=str(cfg.get("run_user") or "www"),
            pid_file=str(cfg.get("pids") or cfg.get("pid_file") or default_pid_file(name)),
            port=self._as_int(cfg.get("port")),
            env_file=(str(cfg["env_file"]) if cfg.get("env_file") else None),
            env=env,
            log_file=(str(cfg.get("logs") or cfg.get("log_file")) if (cfg.get("logs") or cfg.get("log_file")) else None),
            is_power_on=bool(cfg.get("is_power_on")),
        )

    def list(self) -> List[ProjectConfig]:
        result = []
        for row in self._rows():
            if str(row.get("project_type", "")).lower() not in ("go", "golang"):
                continue
            cfg = self._parse_config(row)
            project = self._to_project(row, cfg)
            if project.name and project.exe:
                result.append(project)
        return result

    def get(self, name: str) -> ProjectConfig:
        if name not in self.allowlist:
            raise GuardError(CODE_NOT_FOUND, "项目不在插件 allowlist 中", detail={"project": name})
        for row in self._rows():
            if str(row.get("project_type", "")).lower() not in ("go", "golang"):
                continue
            cfg = self._parse_config(row)
            row_name = str(cfg.get("project_name") or row.get("name") or "")
            if row_name == name:
                project = self._to_project(row, cfg)
                if not project.exe:
                    raise GuardError(CODE_INCOMPATIBLE, "面板项目缺少 project_exe", detail={"project": name})
                return project
        raise GuardError(CODE_NOT_FOUND, "面板中找不到 Go 项目", detail={"project": name})

    def self_test(self) -> dict:
        rows = self._rows()
        go_rows = [r for r in rows if str(r.get("project_type", "")).lower() in ("go", "golang")]
        return {
            "ok": True,
            "sites": len(rows),
            "go_projects": len(go_rows),
            "allowlist": list(self.allowlist),
        }
