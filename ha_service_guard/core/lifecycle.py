from __future__ import annotations

import hashlib
import hmac
import os
import re
import sys
from contextlib import redirect_stdout

from .discovery import discover, remove_pid_file
from .errors import CODE_INCOMPATIBLE, CODE_INVALID_REQUEST, GuardError
from .launchers import PanelLauncher
from .lock import ProjectLock, project_lock_path
from .stopper import stop_processes


class ProjectLifecycle:
    def __init__(self, config, provider):
        self.config = config
        self.provider = provider

    def _validate(self, name, executable):
        if not os.path.isabs(self.config.lifecycle_root) or not self.config.secret:
            raise GuardError(CODE_INCOMPATIBLE, "面板项目增删未启用")
        if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", name):
            raise GuardError(CODE_INVALID_REQUEST, "无效的面板项目名")
        if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", executable) or os.path.normpath(executable) != executable:
            raise GuardError(CODE_INVALID_REQUEST, "无效的项目可执行文件路径")
        root = os.path.realpath(self.config.lifecycle_root)
        install_root = os.path.realpath(os.path.dirname(os.path.dirname(executable)))
        resolved = os.path.realpath(executable)
        if (root == "/" or os.path.basename(os.path.dirname(executable)) != "current"
                or os.path.commonpath((root, install_root)) != root
                or os.path.commonpath((install_root, resolved)) != install_root):
            raise GuardError(CODE_INVALID_REQUEST, "项目路径必须位于已配置的部署根目录下")

    @staticmethod
    def _command(executable):
        install_root = os.path.dirname(os.path.dirname(executable))
        return "env -C {} {}".format(install_root, executable)

    def _marker(self, name, executable):
        value = "{}\n{}".format(name, executable)
        digest = hmac.new(self.config.secret.encode(), value.encode(), hashlib.sha256).hexdigest()
        return "Cupbearer " + digest

    def _lookup(self, name, executable):
        rows = [row for row in self.provider._rows() if row.get("name") == name]
        if not rows:
            return None
        row = rows[0]
        if (len(rows) != 1 or str(row.get("project_type")).lower() not in ("go", "golang")
                or not hmac.compare_digest(str(row.get("ps", "")), self._marker(name, executable))):
            raise GuardError(CODE_INVALID_REQUEST, "同名项目已存在，且未由 Cupbearer 创建")
        project = self.provider._to_project(row, self.provider._parse_config(row))
        if project.exe != executable or project.cmd not in (self._command(executable), executable):
            raise GuardError(CODE_INVALID_REQUEST, "面板项目的启动配置已变更")
        return row, project

    @staticmethod
    def _call(action, fields):
        public, model = PanelLauncher._dependencies()
        method = getattr(model, action, None)
        if not callable(method):
            raise GuardError(CODE_INCOMPATIBLE, "当前面板缺少 Go 项目增删接口")
        to_args = getattr(public, "to_dict_obj", None)
        with redirect_stdout(sys.stderr):
            args = to_args(fields) if callable(to_args) else public.dict_obj()
            if not callable(to_args):
                for key, value in fields.items():
                    setattr(args, key, value)
            result = method(model(), args)
        if not PanelLauncher._succeeded(result):
            raise GuardError(CODE_INCOMPATIBLE, "面板拒绝项目操作: " + PanelLauncher._failure_message(result))

    def _check_config(self, existing, port, domains):
        row, project = existing
        actual_domains = self.provider._parse_config(row).get("domains") or []
        expected_domains = {domain + ":80" for domain in domains}
        normalized = {value if ":" in value else value + ":80" for value in actual_domains}
        if project.port != port or normalized != expected_domains:
            raise GuardError(CODE_INVALID_REQUEST, "面板项目的端口或域名与请求不符")

    def owned_projects(self):
        if not self.config.lifecycle_root:
            return []
        owned = []
        for project in self.provider.list():
            try:
                self._validate(project.name, project.exe)
                if self._lookup(project.name, project.exe):
                    owned.append(project.name)
            except GuardError:
                continue
        return owned

    def ensure(self, name, executable, port, domains, dry_run=False):
        self._validate(name, executable)
        if not 10 <= port <= 65535 or len(set(domains)) != len(domains):
            raise GuardError(CODE_INVALID_REQUEST, "无效的端口或重复的域名")
        for domain in domains:
            labels = domain.split(".")
            if len(domain) > 253 or len(labels) < 2 or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
            ):
                raise GuardError(CODE_INVALID_REQUEST, "无效的域名")

        with ProjectLock(project_lock_path(self.config.lock_dir, name)):
            existing = self._lookup(name, executable)
            if existing:
                self._check_config(existing, port, domains)
                return {"action": "unchanged", "panel_id": existing[0]["id"]}
            if dry_run:
                _, model = PanelLauncher._dependencies()
                if not callable(getattr(model, "create_project", None)):
                    raise GuardError(CODE_INCOMPATIBLE, "当前面板缺少 Go 项目创建接口")
                return {"action": "create"}
            if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
                raise GuardError(CODE_INVALID_REQUEST, "项目可执行文件尚未就绪")
            self._call("create_project", {
                "project_name": name, "project_exe": executable, "project_cmd": self._command(executable),
                "project_ps": self._marker(name, executable), "port": port, "run_user": "www",
                "domains": [domain + ":80" for domain in domains], "bind_extranet": int(bool(domains)),
                "is_power_on": 1, "release_firewall": 0,
            })
            created = self._lookup(name, executable)
            if not created:
                raise GuardError(CODE_INCOMPATIBLE, "面板未登记新项目")
            self._check_config(created, port, domains)
            return {"action": "created", "panel_id": created[0]["id"]}

    def remove(self, name, executable, panel_id):
        self._validate(name, executable)
        if panel_id <= 0:
            raise GuardError(CODE_INVALID_REQUEST, "缺少有效的面板项目 ID")
        with ProjectLock(project_lock_path(self.config.lock_dir, name)):
            existing = self._lookup(name, executable)
            if not existing:
                return {"action": "absent"}
            row, project = existing
            if int(row["id"]) != panel_id:
                raise GuardError(CODE_INVALID_REQUEST, "面板项目 ID 已变更")
            processes = discover(project)
            stop_processes(processes.pids, processes.infos, self.config.stop_timeout_seconds)
            remove_pid_file(project.pid_file)
            self._call("remove_project", {"project_name": name})
            if self._lookup(name, executable):
                raise GuardError(CODE_INCOMPATIBLE, "面板尚未移除项目")
            return {"action": "removed", "panel_id": panel_id}
